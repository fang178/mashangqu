// mashangqu — 码上取 (Cloudflare Pages + R2 + KV)
// 公开取件页(5位数字码) + 管理控制台(/admin) + 多空间 + 有效期/限次分享
// 部署: 单个 _worker.js,绑定 R2(BUCKET)与 KV(KV),见 pages_deploy_aisou.py

const SESSION_COOKIE = 'aisou_session';
const SESSION_TTL = 7 * 24 * 3600; // 7 天
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024; // 经 Functions 中转上传上限 50MB

// ---------------- 工具 ----------------
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders },
  });
}
function err(message, status = 400) { return json({ success: false, error: message }, status); }

async function sha256hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randCode() {
  // 5 位数字取件码,允许前导 0
  let s = '';
  const a = new Uint8Array(5);
  crypto.getRandomValues(a);
  for (const b of a) s += String(b % 10);
  return s;
}
function newId() { return Date.now().toString(36) + randHex(4); }
function getCookie(req, name) {
  const h = req.headers.get('Cookie') || '';
  const m = h.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : null;
}
function fmtSize(n) {
  if (n == null) return '-';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
}
function fmtTime(ts) {
  if (!ts) return '永久';
  const d = new Date(ts);
  const p = x => String(x).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}
function sanitizeName(name) {
  return (name || 'file').replace(/[\\/:*?"<>|]/g, '_').slice(0, 120);
}
function normFolder(f) {
  // 统一成 "a/b" 或 ""(根目录)
  f = (f || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  return f;
}

// ---------------- KV 存取 ----------------
async function kvGet(env, key) {
  const v = await env.KV.get(key);
  if (!v) return null;
  try { return JSON.parse(v); } catch { return null; }
}
async function kvPut(env, key, obj, ttl) {
  const opt = ttl ? { expirationTtl: ttl } : undefined;
  await env.KV.put(key, JSON.stringify(obj), opt);
}
async function kvListAll(env, prefix) {
  let out = [], cursor;
  do {
    const r = await env.KV.list({ prefix, cursor, limit: 1000 });
    out = out.concat(r.keys.map(k => k.name));
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  return out;
}
async function getSpaces(env) {
  let spaces = await kvGet(env, 'config:spaces');
  if (!spaces || !Array.isArray(spaces) || !spaces.length) {
    spaces = [{ id: 'default', name: '默认空间', prefix: 'default/' }];
    await kvPut(env, 'config:spaces', spaces);
  }
  return spaces;
}
async function findSpace(env, id) {
  const spaces = await getSpaces(env);
  return spaces.find(s => s.id === id) || spaces[0];
}

// ---------------- 会话 ----------------
async function getSession(env, req) {
  const token = getCookie(req, SESSION_COOKIE);
  if (!token) return null;
  const sess = await kvGet(env, 'sess:' + token);
  if (!sess) return null;
  if (sess.exp && Date.now() > sess.exp) { await env.KV.delete('sess:' + token); return null; }
  return sess;
}
async function requireAuth(env, req) {
  const sess = await getSession(env, req);
  if (!sess) return null;
  return sess;
}
function sessionCookie(token) {
  return SESSION_COOKIE + '=' + token + '; Path=/; Max-Age=' + SESSION_TTL +
    '; HttpOnly; Secure; SameSite=Lax';
}

// ---------------- 取件码 ----------------
async function getCode(env, code) {
  return kvGet(env, 'code:' + code);
}
function codeStatus(codeRec) {
  if (!codeRec) return '不存在';
  if (codeRec.expiresAt && Date.now() > codeRec.expiresAt) return '已过期';
  if (codeRec.maxUses && codeRec.uses >= codeRec.maxUses) return '已取完';
  return '有效';
}
async function newUniqueCode(env) {
  for (let i = 0; i < 20; i++) {
    const c = randCode();
    if (!(await getCode(env, c))) return c;
  }
  throw new Error('取件码生成失败,请重试');
}

// ---------------- R2 用量 ----------------
async function r2Usage(env, prefix) {
  let total = 0, count = 0, cursor;
  do {
    const r = await env.BUCKET.list({ prefix, limit: 1000, cursor });
    for (const o of r.objects) { total += o.size || 0; count++; }
    cursor = r.truncated ? r.cursor : null;
  } while (cursor);
  return { bytes: total, count };
}

// ---------------- API: 认证 ----------------
async function apiLogin(env, req) {
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const admin = await kvGet(env, 'config:admin');
  if (!admin || !admin.passwordHash) return err('未初始化管理密码', 500);
  const hash = await sha256hex(String(body.password || ''));
  if (hash !== admin.passwordHash) return err('密码错误', 401);
  const token = randHex(24);
  await kvPut(env, 'sess:' + token, { createdAt: Date.now(), exp: Date.now() + SESSION_TTL * 1000 }, SESSION_TTL);
  return json({ success: true }, 200, { 'Set-Cookie': sessionCookie(token) });
}
async function apiLogout(env, req) {
  const token = getCookie(req, SESSION_COOKIE);
  if (token) await env.KV.delete('sess:' + token);
  return json({ success: true }, 200, { 'Set-Cookie': SESSION_COOKIE + '=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax' });
}
async function apiChangePassword(env, req) {
  const sess = await requireAuth(env, req);
  if (!sess) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const admin = await kvGet(env, 'config:admin');
  const oldHash = await sha256hex(String(body.oldPassword || ''));
  if (!admin || oldHash !== admin.passwordHash) return err('原密码错误', 401);
  const np = String(body.newPassword || '');
  if (np.length < 6) return err('新密码至少 6 位');
  await kvPut(env, 'config:admin', { passwordHash: await sha256hex(np), createdAt: admin.createdAt, updatedAt: Date.now() });
  // 其它会话全部失效
  for (const k of await kvListAll(env, 'sess:')) await env.KV.delete(k);
  const token = randHex(24);
  await kvPut(env, 'sess:' + token, { createdAt: Date.now(), exp: Date.now() + SESSION_TTL * 1000 }, SESSION_TTL);
  return json({ success: true }, 200, { 'Set-Cookie': sessionCookie(token) });
}

// ---------------- API: 空间 ----------------
async function apiSpaces(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  return json({ success: true, spaces: await getSpaces(env) });
}
async function apiCreateSpace(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const name = String(body.name || '').trim();
  if (!name) return err('空间名不能为空');
  if (name.length > 20) return err('空间名太长');
  const spaces = await getSpaces(env);
  const id = 'sp' + randHex(3);
  spaces.push({ id, name, prefix: id + '/' });
  await kvPut(env, 'config:spaces', spaces);
  return json({ success: true, space: { id, name, prefix: id + '/' } });
}

// ---------------- API: 文件 ----------------
async function apiListFiles(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  const url = new URL(req.url);
  const spaceId = url.searchParams.get('space') || 'default';
  const folder = normFolder(url.searchParams.get('folder') || '');
  const space = await findSpace(env, spaceId);
  const keys = await kvListAll(env, 'file:');
  const files = [];
  const folderSet = new Set();
  for (const k of keys) {
    const rec = await kvGet(env, k);
    if (!rec || rec.space !== space.id) continue;
    const f = normFolder(rec.folder || '');
    if (f === folder) {
      files.push({ id: rec.id, name: rec.name, size: rec.size, type: rec.type, folder: f, createdAt: rec.createdAt });
    } else if (f.startsWith(folder ? folder + '/' : '')) {
      // 子文件夹:取当前层级的下一段
      const rest = folder ? f.slice(folder.length + 1) : f;
      const seg = rest.split('/')[0];
      if (seg) folderSet.add(seg);
    }
  }
  // 显式创建的空文件夹
  const fkeys = await kvListAll(env, 'folder:' + space.id + ':');
  for (const k of fkeys) {
    const rec = await kvGet(env, k);
    if (!rec) continue;
    const p = normFolder(rec.path || '');
    if (folder === '') {
      const seg = p.split('/')[0];
      if (seg) folderSet.add(seg);
    } else if (p.startsWith(folder + '/')) {
      const rest = p.slice(folder.length + 1);
      const seg = rest.split('/')[0];
      if (seg && !rest.includes('/')) folderSet.add(seg);
      else if (seg) folderSet.add(seg);
    }
  }
  files.sort((a, b) => b.createdAt - a.createdAt);
  return json({ success: true, space: { id: space.id, name: space.name }, folder, files, folders: [...folderSet].sort() });
}
async function apiCreateFolder(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const space = await findSpace(env, String(body.space || 'default'));
  const parent = normFolder(body.parent || '');
  const name = sanitizeName(String(body.name || '').trim());
  if (!name) return err('文件夹名不能为空');
  const path = parent ? parent + '/' + name : name;
  await kvPut(env, 'folder:' + space.id + ':' + path, { space: space.id, path, createdAt: Date.now() });
  return json({ success: true, path });
}
async function apiUpload(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let form;
  try { form = await req.formData(); } catch { return err('上传解析失败'); }
  const file = form.get('file');
  if (!file || typeof file === 'string') return err('请选择文件');
  if (file.size > MAX_UPLOAD_BYTES) return err('单个文件不能超过 50MB(经 Functions 中转上限)', 413);
  if (file.size <= 0) return err('文件为空');
  const space = await findSpace(env, String(form.get('space') || 'default'));
  const folder = normFolder(String(form.get('folder') || ''));
  const name = sanitizeName(file.name || '未命名文件');
  const id = newId();
  const key = space.prefix + (folder ? folder + '/' : '') + id;
  await env.BUCKET.put(key, file, {
    httpMetadata: { contentType: file.type || 'application/octet-stream' },
    customMetadata: { filename: name },
  });
  const rec = { id, name, size: file.size, type: file.type || '', space: space.id, folder, key, createdAt: Date.now() };
  await kvPut(env, 'file:' + id, rec);
  return json({ success: true, file: { id, name, size: file.size, folder, createdAt: rec.createdAt } });
}
async function apiDeleteFile(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const rec = await kvGet(env, 'file:' + String(body.id || ''));
  if (!rec) return err('文件不存在', 404);
  await env.BUCKET.delete(rec.key);
  await env.KV.delete('file:' + rec.id);
  // 关联取件码一并失效
  for (const k of await kvListAll(env, 'code:')) {
    const c = await kvGet(env, k);
    if (c && c.fileId === rec.id) await env.KV.delete(k);
  }
  return json({ success: true });
}

// ---------------- API: 下载(流式,支持 Range) ----------------
function parseRange(header, size) {
  if (!header || !header.startsWith('bytes=')) return null;
  const m = header.slice(6).match(/^(\d*)-(\d*)$/);
  if (!m) return null;
  let start = m[1] === '' ? null : parseInt(m[1], 10);
  let end = m[2] === '' ? null : parseInt(m[2], 10);
  if (start === null && end === null) return null;
  if (start === null) { start = Math.max(0, size - end); end = size - 1; }
  if (end === null || end >= size) end = size - 1;
  if (start >= size || start > end) return null;
  return { offset: start, length: end - start + 1, start, end };
}
async function streamR2Object(env, rec, req) {
  const range = parseRange(req.headers.get('Range'), rec.size);
  const obj = range
    ? await env.BUCKET.get(rec.key, { range: { offset: range.offset, length: range.length } })
    : await env.BUCKET.get(rec.key);
  if (!obj) return err('文件已不在存储中', 404);
  const disp = "attachment; filename*=UTF-8''" + encodeURIComponent(rec.name);
  const headers = {
    'Content-Type': rec.type || 'application/octet-stream',
    'Content-Disposition': disp,
    'Accept-Ranges': 'bytes',
  };
  if (range) {
    headers['Content-Length'] = String(range.length);
    headers['Content-Range'] = 'bytes ' + range.start + '-' + range.end + '/' + rec.size;
    return new Response(obj.body, { status: 206, headers });
  }
  headers['Content-Length'] = String(obj.size);
  return new Response(obj.body, { status: 200, headers });
}
async function apiDownloadById(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  const id = new URL(req.url).searchParams.get('id') || '';
  const rec = await kvGet(env, 'file:' + id);
  if (!rec) return err('文件不存在', 404);
  return streamR2Object(env, rec, req);
}

// ---------------- API: 取件码 ----------------
async function apiShare(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  const rec = await kvGet(env, 'file:' + String(body.fileId || ''));
  if (!rec) return err('文件不存在', 404);
  const expiresIn = body.expiresIn ? parseInt(body.expiresIn, 10) : 0; // 秒,0=永久
  const maxUses = body.maxUses ? parseInt(body.maxUses, 10) : 0; // 0=不限
  if (expiresIn && (expiresIn < 60 || expiresIn > 365 * 86400)) return err('有效期须在 1 分钟到 1 年之间');
  if (maxUses && (maxUses < 1 || maxUses > 10000)) return err('限次须在 1 到 10000 之间');
  const code = await newUniqueCode(env);
  const codeRec = {
    code, fileId: rec.id, space: rec.space, createdAt: Date.now(),
    expiresAt: expiresIn ? Date.now() + expiresIn * 1000 : null,
    maxUses: maxUses || null, uses: 0,
  };
  await kvPut(env, 'code:' + code, codeRec);
  // 分享链接不带取件码：只给公开取件页，取件码单独传达
  return json({ success: true, code, url: '/', expiresAt: codeRec.expiresAt, maxUses: codeRec.maxUses });
}
async function apiListCodes(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  const fileId = new URL(req.url).searchParams.get('fileId') || '';
  const out = [];
  for (const k of await kvListAll(env, 'code:')) {
    const c = await kvGet(env, k);
    if (!c) continue;
    if (fileId && c.fileId !== fileId) continue;
    const rec = await kvGet(env, 'file:' + c.fileId);
    out.push({ ...c, fileName: rec ? rec.name : '(已删除)', status: codeStatus(c) });
  }
  out.sort((a, b) => b.createdAt - a.createdAt);
  return json({ success: true, codes: out.slice(0, 200) });
}
async function apiDeleteCode(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  let body;
  try { body = await req.json(); } catch { return err('请求格式错误'); }
  await env.KV.delete('code:' + String(body.code || ''));
  return json({ success: true });
}
async function apiPickupInfo(env, req) {
  // 公开接口,不需要登录
  const code = (new URL(req.url).searchParams.get('code') || '').trim();
  if (!/^\d{5}$/.test(code)) return err('取件码须为 5 位数字');
  const c = await getCode(env, code);
  const st = codeStatus(c);
  if (st !== '有效') return err(st === '不存在' ? '取件码不存在' : '取件码' + st, 404);
  const rec = await kvGet(env, 'file:' + c.fileId);
  if (!rec) return err('文件已删除', 404);
  return json({
    success: true,
    file: { name: rec.name, size: rec.size, type: rec.type },
    expiresAt: c.expiresAt, maxUses: c.maxUses, uses: c.uses,
  });
}
async function apiDownloadByCode(env, req) {
  // 公开接口,不需要登录;计次仅对完整下载的首次请求计(带 Range 且起点不为 0 的续传不重复计)
  const code = (new URL(req.url).searchParams.get('code') || '').trim();
  if (!/^\d{5}$/.test(code)) return err('取件码须为 5 位数字');
  const c = await getCode(env, code);
  const st = codeStatus(c);
  if (st !== '有效') return err(st === '不存在' ? '取件码不存在' : '取件码' + st, 404);
  const rec = await kvGet(env, 'file:' + c.fileId);
  if (!rec) return err('文件已删除', 404);
  const range = parseRange(req.headers.get('Range'), rec.size);
  const countThis = !range || range.offset === 0;
  if (countThis) {
    c.uses = (c.uses || 0) + 1;
    await kvPut(env, 'code:' + code, c);
  }
  return streamR2Object(env, rec, req);
}
async function apiStorageUsage(env, req) {
  if (!(await requireAuth(env, req))) return err('未登录', 401);
  const spaces = await getSpaces(env);
  const per = [];
  let totalBytes = 0, totalCount = 0;
  for (const s of spaces) {
    const u = await r2Usage(env, s.prefix);
    per.push({ id: s.id, name: s.name, bytes: u.bytes, count: u.count });
    totalBytes += u.bytes; totalCount += u.count;
  }
  return json({ success: true, totalBytes, totalCount, spaces: per });
}

// ---------------- 前端页面 ----------------
const CSS_COMMON = `
*{box-sizing:border-box;margin:0;padding:0}
body{background:#070b14;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;min-height:100vh}
a{color:#818cf8}
button{cursor:pointer}
.muted{color:#9ca3af}
.panel{background:#111827;border:1px solid #1f2937;border-radius:20px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;background:#6366f1;color:#fff;border:none;border-radius:12px;padding:13px 20px;font-size:16px;font-weight:600;width:100%}
.btn:hover{background:#5457e5}
.btn:disabled{background:#374151;cursor:not-allowed}
.btn.ghost{background:transparent;border:1px solid #374151;color:#d1d5db;width:auto;padding:8px 14px;font-size:14px;border-radius:9px}
.btn.danger{background:#b91c1c;width:auto;padding:8px 14px;font-size:14px;border-radius:9px}
.btn.small{width:auto;padding:7px 12px;font-size:13px;border-radius:8px}
input,select{width:100%;background:#0b1220;border:1px solid #374151;color:#e5e7eb;border-radius:12px;padding:12px 14px;font-size:15px;outline:none}
input:focus,select:focus{border-color:#6366f1}
label{display:block;color:#d1d5db;font-size:14px;margin:14px 0 6px}
`;

const INDEX_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>码上取 · 文件提取</title>
<meta name="description" content="码上取:输入 5 位数字取件码即可极速提取文件,支持有效期与限次安全分享。">
<style>${CSS_COMMON}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.wrap{width:100%;max-width:460px}
.card{padding:36px 32px;text-align:center}
.logo{width:64px;height:64px;border-radius:18px;background:#6366f1;display:flex;align-items:center;justify-content:center;margin:0 auto 22px;box-shadow:0 8px 30px rgba(99,102,241,.45)}
.logo svg{width:34px;height:34px;stroke:#fff}
.eyebrow{color:#818cf8;font-size:14px;letter-spacing:1px;margin-bottom:10px}
h1{font-size:30px;margin-bottom:8px}
.sub{color:#9ca3af;font-size:15px;margin-bottom:26px}
.code-grid{display:flex;gap:10px;justify-content:center;margin-bottom:14px}
.code-grid input{width:52px;height:60px;text-align:center;font-size:26px;font-weight:700;padding:0;border-radius:12px}
.code-grid input.is-filled{border-color:#6366f1}
.code-grid.is-shake{animation:shake .3s}
@keyframes shake{0%,100%{transform:translateX(0)}25%{transform:translateX(-6px)}75%{transform:translateX(6px)}}
.helper{color:#9ca3af;font-size:13px;min-height:20px;margin-bottom:18px}
.helper button{background:none;border:none;color:#818cf8;font-size:13px}
.admin-link{position:fixed;top:18px;right:20px;color:#9ca3af;font-size:13px;text-decoration:none;display:flex;gap:6px;align-items:center}
.foot{margin-top:22px;color:#6b7280;font-size:12px}
</style></head>
<body>
<a class="admin-link" href="/admin">&#128274; 管理控制台</a>
<div class="wrap"><div class="panel card">
<div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 19h14"/></svg></div>
<p class="eyebrow">● 码上取 · 极速提取</p>
<h1>提取文件</h1>
<p class="sub">请输入 5 位数字取件码,支持直接粘贴分享文案</p>
<form id="pickupForm" novalidate>
<div class="code-grid" id="codeGrid">
<input inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="取件码第 1 位" autocomplete="one-time-code" autofocus>
<input inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="取件码第 2 位" autocomplete="off">
<input inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="取件码第 3 位" autocomplete="off">
<input inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="取件码第 4 位" autocomplete="off">
<input inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="取件码第 5 位" autocomplete="off">
</div>
<div class="helper"><span id="codeHelper">可直接粘贴取件链接或 5 位数字</span> <button type="button" id="clearCode" hidden>清空</button></div>
<button type="submit" id="pickupButton" class="btn" disabled><span id="pickupButtonText">立即提取</span> →</button>
</form>
<p class="foot">全链路加密传输 · 独立对象存储隔离</p>
</div></div>
<script>
(function(){
var boxes=[].slice.call(document.querySelectorAll('.code-grid input'));
var button=document.getElementById('pickupButton'),buttonText=document.getElementById('pickupButtonText');
var helper=document.getElementById('codeHelper'),clearButton=document.getElementById('clearCode');
var grid=document.getElementById('codeGrid'),form=document.getElementById('pickupForm');
function currentCode(){return boxes.map(function(i){return i.value.trim();}).join('');}
function sync(){var n=0;boxes.forEach(function(i){var f=!!i.value.trim();i.classList.toggle('is-filled',f);if(f)n++;});
button.disabled=n!==5;clearButton.hidden=n===0;
helper.textContent=n===5?'已输入 5 位取件码,按回车或点击按钮提取':(n>0?('已输入 '+n+' / 5 位数字'):'可直接粘贴取件链接或 5 位数字');}
function extractCode(text){var raw=String(text||'');var m=raw.match(/(?:pickup\\/|[?&]code=|取件码[：:\\s]*)(\\d{5})/);if(m)return m[1];
var s=raw.match(/(?:^|\\D)(\\d{5})(?:\\D|$)/);if(s)return s[1];return raw.replace(/\\D/g,'').slice(0,5);}
function fill(text){var d=extractCode(text);if(!d){shake();return;}
boxes.forEach(function(b,i){b.value=d[i]||'';});boxes[Math.min(d.length,4)].focus();sync();}
function shake(){grid.classList.remove('is-shake');void grid.offsetWidth;grid.classList.add('is-shake');}
function submitCode(){var c=currentCode();if(!/^\\d{5}$/.test(c)){shake();var f=boxes.find(function(b){return !b.value.trim();})||boxes[0];f.focus();return;}
button.disabled=true;buttonText.textContent='正在前往取件页…';location.href='/pickup/'+c;}
boxes.forEach(function(box,i){
box.addEventListener('input',function(){var v=box.value.replace(/\\D/g,'');if(v.length>1){fill(v);return;}
box.value=v.slice(-1);if(box.value&&i<4)boxes[i+1].focus();sync();});
box.addEventListener('focus',function(){box.select();});
box.addEventListener('keydown',function(e){
if(e.key==='Backspace'){if(!box.value&&i>0){boxes[i-1].value='';boxes[i-1].focus();sync();e.preventDefault();}return;}
if(e.key==='ArrowLeft'&&i>0){boxes[i-1].focus();e.preventDefault();}
else if(e.key==='ArrowRight'&&i<4){boxes[i+1].focus();e.preventDefault();}
else if(e.key==='Home'){boxes[0].focus();e.preventDefault();}
else if(e.key==='End'){boxes[4].focus();e.preventDefault();}
else if(e.key==='Enter'&&currentCode().length===5){e.preventDefault();submitCode();}});
box.addEventListener('paste',function(e){e.preventDefault();fill(e.clipboardData?e.clipboardData.getData('text'):'');});});
clearButton.addEventListener('click',function(){boxes.forEach(function(b){b.value='';});sync();boxes[0].focus();});
form.addEventListener('submit',function(e){e.preventDefault();submitCode();});
})();
</script></body></html>`;

const PICKUP_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>提取文件 · 码上取</title>
<style>${CSS_COMMON}
body{display:flex;align-items:center;justify-content:center;padding:20px}
.wrap{width:100%;max-width:520px}
.card{padding:34px 30px}
h1{font-size:24px;margin:14px 0 6px}
.filebox{background:#0b1220;border:1px solid #1f2937;border-radius:14px;padding:18px;margin:20px 0}
.fname{font-size:17px;font-weight:600;word-break:break-all}
.fmeta{color:#9ca3af;font-size:13px;margin-top:8px;line-height:1.8}
.back{color:#9ca3af;text-decoration:none;font-size:14px}
.err{color:#f87171;text-align:center;padding:20px 0}
</style></head>
<body>
<div class="wrap"><div class="panel card">
<a class="back" href="/">← 返回取件页</a>
<div id="box"><p class="muted" style="text-align:center;padding:30px 0">正在查询取件码…</p></div>
</div></div>
<script>
(function(){
var code=location.pathname.split('/').pop();
var box=document.getElementById('box');
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function fmtSize(n){var u=['B','KB','MB','GB','TB'],i=0,v=n;while(v>=1024&&i<u.length-1){v/=1024;i++;}return (v>=100||i===0?Math.round(v):v.toFixed(1))+' '+u[i];}
function fmtTime(ts){if(!ts)return '永久';var d=new Date(ts);function p(x){return String(x).padStart(2,'0');}return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes());}
fetch('/api/pickup?code='+encodeURIComponent(code)).then(function(r){return r.json();}).then(function(d){
if(!d.success){box.innerHTML='<p class="err">'+esc(d.error||'取件失败')+'</p><p class="muted" style="text-align:center;font-size:14px">取件码不存在、已过期或已取完,请向分享者确认。</p>';return;}
var f=d.file,meta='大小 '+fmtSize(f.size)+' · 有效期 '+(d.expiresAt?fmtTime(d.expiresAt):'永久');
if(d.maxUses)meta+=' · 可取 ' + d.maxUses + ' 次,已取 ' + d.uses + ' 次';
box.innerHTML='<h1>提取文件</h1><p class="muted">取件码 '+esc(code)+'</p><div class="filebox"><div class="fname">📄 '+esc(f.name)+'</div><div class="fmeta">'+meta+'</div></div><a class="btn" style="text-decoration:none" href="/api/download?code='+encodeURIComponent(code)+'">⬇ 下载文件</a>';
}).catch(function(){box.innerHTML='<p class="err">网络错误,请稍后重试</p>';});
})();
</script></body></html>`;

const ADMIN_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>文件管理 · 码上取</title>
<style>${CSS_COMMON}
body{padding:0}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:16px 22px;border-bottom:1px solid #1f2937;flex-wrap:wrap;gap:10px}
.topbar h1{font-size:19px}
.main{max-width:980px;margin:0 auto;padding:20px}
.spaces{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;align-items:center}
.space-tab{padding:8px 16px;border-radius:20px;border:1px solid #374151;background:transparent;color:#d1d5db;font-size:14px}
.space-tab.active{background:#6366f1;border-color:#6366f1;color:#fff}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.crumb{color:#9ca3af;font-size:14px;margin-bottom:12px}
.crumb a{color:#818cf8;text-decoration:none;cursor:pointer}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:11px 8px;border-bottom:1px solid #1f2937;text-align:left;vertical-align:middle}
th{color:#9ca3af;font-weight:500}
td.name{word-break:break-all}
.file-table td.actions{white-space:nowrap}
@media (max-width:640px){
.file-table thead{display:none}
.file-table,.file-table tbody,.file-table tr,.file-table td{display:block;width:100%}
.file-table tr{border:1px solid #1f2937;border-radius:12px;padding:10px 14px;margin-bottom:10px;background:#0b1220}
.file-table td{padding:4px 0;border-bottom:none}
.file-table td.name{font-size:15px;word-break:break-word;overflow-wrap:anywhere}
.file-table td.meta{color:#9ca3af;font-size:13px}
.file-table td.meta::before{content:attr(data-label)'：';color:#6b7280}
.file-table td.dash{display:none}
.file-table td.actions{display:flex;flex-wrap:wrap;gap:2px;white-space:normal;margin-top:6px}
.file-table td.actions .rowbtn{padding:6px 10px}
}
.rowbtn{background:none;border:none;color:#818cf8;font-size:13px;padding:4px 7px}
.rowbtn.red{color:#f87171}
.empty{text-align:center;color:#6b7280;padding:34px 0}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.65);display:none;align-items:center;justify-content:center;padding:18px;z-index:10}
.modal.open{display:flex}
.modal .panel{width:100%;max-width:440px;padding:24px}
.modal h2{font-size:18px;margin-bottom:6px}
.usage{color:#9ca3af;font-size:13px;margin-left:auto}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:420px;padding:36px 30px}
.auth-card h1{font-size:26px;margin:10px 0 8px}
#err{color:#f87171;font-size:13px;min-height:18px;margin-top:10px}
.progress{height:6px;background:#1f2937;border-radius:3px;margin-top:12px;overflow:hidden;display:none}
.progress>div{height:100%;background:#6366f1;width:0%}
.codetext{font-size:30px;letter-spacing:10px;font-weight:700;text-align:center;margin:16px 0 6px}
.sharelink{word-break:break-all;background:#0b1220;border:1px solid #1f2937;border-radius:10px;padding:10px;font-size:13px;color:#d1d5db;margin-top:10px}
</style></head>
<body>
<div id="app"></div>
<div class="modal" id="modal"><div class="panel" id="modalBody"></div></div>
<script>
(function(){
var app=document.getElementById('app');
var modal=document.getElementById('modal'),modalBody=document.getElementById('modalBody');
var state={loggedIn:false,spaces:[],spaceId:'default',folder:'',files:[],folders:[],usage:null};
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function fmtSize(n){var u=['B','KB','MB','GB','TB'],i=0,v=n;while(v>=1024&&i<u.length-1){v/=1024;i++;}return (v>=100||i===0?Math.round(v):v.toFixed(1))+' '+u[i];}
function fmtTime(ts){if(!ts)return '—';var d=new Date(ts);function p(x){return String(x).padStart(2,'0');}return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes());}
function api(path,opt){opt=opt||{};opt.credentials='same-origin';return fetch(path,opt).then(function(r){return r.json();});}
function openModal(html){modalBody.innerHTML=html;modal.classList.add('open');}
function closeModal(){modal.classList.remove('open');}
modal.addEventListener('click',function(e){if(e.target===modal)closeModal();});

// ---------- 登录 ----------
function renderLogin(){
app.innerHTML='<div class="auth-wrap"><div class="panel auth-card">'
+'<p style="color:#818cf8;font-size:14px">码上取 · 云端存储控制台</p>'
+'<h1>欢迎回来</h1><p class="muted" style="font-size:14px">验证管理员身份后管理多空间对象文件与取件码</p>'
+'<form id="loginForm"><label>管理密码</label><input id="password" type="password" placeholder="请输入管理密码" autocomplete="current-password" required>'
+'<div id="err"></div><div style="height:14px"></div><button class="btn" type="submit">进入控制台</button></form>'
+'<p style="margin-top:18px"><a href="/" style="color:#9ca3af;text-decoration:none;font-size:14px">← 返回公开取件页</a></p>'
+'</div></div>';
document.getElementById('loginForm').addEventListener('submit',function(e){
e.preventDefault();
var pw=document.getElementById('password').value;
api('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})}).then(function(d){
if(d.success){state.loggedIn=true;loadAll();}
else document.getElementById('err').textContent=d.error||'登录失败';
}).catch(function(){document.getElementById('err').textContent='网络错误';});
});
}

// ---------- 控制台 ----------
function renderMain(){
var sp=state.spaces.filter(function(s){return s.id===state.spaceId;})[0]||state.spaces[0]||{id:'default',name:'默认空间'};
var crumbs='<a data-f="">全部文件</a>';
if(state.folder){var parts=state.folder.split('/'),acc='';parts.forEach(function(p,i){acc+= (i?'/':'')+p;crumbs+=' / <a data-f="'+esc(acc)+'">'+esc(p)+'</a>';});}
var rows='';
state.folders.forEach(function(f){
rows+='<tr><td class="name">📁 <a style="cursor:pointer" data-nav="'+esc(state.folder?state.folder+'/'+f:f)+'">'+esc(f)+'</a></td><td class="meta dash">—</td><td class="meta dash">—</td><td class="actions"></td></tr>';
});
state.files.forEach(function(f){
rows+='<tr><td class="name">📄 '+esc(f.name)+'</td><td class="meta" data-label="大小">'+fmtSize(f.size)+'</td><td class="meta" data-label="上传时间">'+fmtTime(f.createdAt)+'</td>'
+'<td class="actions"><button class="rowbtn" data-share="'+f.id+'">分享</button>'
+'<button class="rowbtn" data-codes="'+f.id+'">取件码</button>'
+'<a class="rowbtn" style="text-decoration:none" href="/api/download?id='+f.id+'">下载</a>'
+'<button class="rowbtn red" data-del="'+f.id+'" data-name="'+esc(f.name)+'">删除</button></td></tr>';
});
if(!rows)rows='<tr><td colspan="4"><div class="empty">这个文件夹是空的,点「上传文件」添加</div></td></tr>';
var tabs='';
state.spaces.forEach(function(s){tabs+='<button class="space-tab'+(s.id===state.spaceId?' active':'')+'" data-space="'+s.id+'">'+esc(s.name)+'</button>';});
var usageTxt=state.usage?('总用量 '+fmtSize(state.usage.totalBytes)+' · '+state.usage.totalCount+' 个对象'):'';
app.innerHTML='<div class="topbar"><h1>☁️ 码上取 · 文件管理</h1><div>'
+'<button class="btn ghost" id="chgPwBtn">改密码</button> '
+'<button class="btn ghost" id="logoutBtn">退出登录</button></div></div>'
+'<div class="main"><div class="spaces">'+tabs+'<button class="space-tab" id="newSpaceBtn">＋ 新建空间</button>'
+'<span class="usage">'+usageTxt+'</span></div>'
+'<div class="toolbar"><label class="btn small" style="margin:0">📤 上传文件<input id="fileInput" type="file" multiple style="display:none"></label>'
+'<button class="btn ghost" id="newFolderBtn">📁 新建文件夹</button>'
+'<button class="btn ghost" id="refreshBtn">↻ 刷新</button></div>'
+'<div class="progress" id="upProg"><div></div></div>'
+'<div class="crumb">'+crumbs+'</div>'
+'<div class="panel" style="padding:6px 16px"><table class="file-table"><thead><tr><th>名称</th><th>大小</th><th>上传时间</th><th>操作</th></tr></thead><tbody>'+rows+'</tbody></table></div>'
+'<p class="muted" style="font-size:12px;margin-top:16px">单文件上传上限 50MB(经 Functions 中转);下载走 R2 流式传输,支持断点续传。</p></div>';

app.querySelectorAll('[data-space]').forEach(function(b){b.addEventListener('click',function(){state.spaceId=b.getAttribute('data-space');state.folder='';loadFiles();});});
app.querySelectorAll('[data-f]').forEach(function(a){a.addEventListener('click',function(){state.folder=a.getAttribute('data-f');loadFiles();});});
app.querySelectorAll('[data-nav]').forEach(function(a){a.addEventListener('click',function(){state.folder=a.getAttribute('data-nav');loadFiles();});});
app.querySelectorAll('[data-del]').forEach(function(b){b.addEventListener('click',function(){
if(!confirm('确定删除「'+b.getAttribute('data-name')+'」吗?关联取件码会一并失效。'))return;
api('/api/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:b.getAttribute('data-del')})}).then(function(d){if(d.success)loadFiles();else alert(d.error||'删除失败');});
});});
app.querySelectorAll('[data-share]').forEach(function(b){b.addEventListener('click',function(){showShare(b.getAttribute('data-share'));});});
app.querySelectorAll('[data-codes]').forEach(function(b){b.addEventListener('click',function(){showCodes(b.getAttribute('data-codes'));});});
document.getElementById('logoutBtn').addEventListener('click',function(){api('/api/auth/logout',{method:'POST'}).then(function(){state.loggedIn=false;renderLogin();});});
document.getElementById('chgPwBtn').addEventListener('click',showChangePw);
document.getElementById('newSpaceBtn').addEventListener('click',function(){
var name=prompt('新空间名称:');if(!name)return;
api('/api/spaces',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name})}).then(function(d){if(d.success){state.spaceId=d.space.id;state.folder='';loadAll();}else alert(d.error||'创建失败');});
});
document.getElementById('newFolderBtn').addEventListener('click',function(){
var name=prompt('文件夹名称:');if(!name)return;
api('/api/folder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({space:state.spaceId,parent:state.folder,name:name})}).then(function(d){if(d.success)loadFiles();else alert(d.error||'创建失败');});
});
document.getElementById('refreshBtn').addEventListener('click',loadFiles);
document.getElementById('fileInput').addEventListener('change',function(e){
var files=e.target.files;if(!files.length)return;
uploadFiles(files);e.target.value='';
});
}
function uploadFiles(files){
var prog=document.getElementById('upProg');prog.style.display='block';
var bar=prog.firstElementChild;var idx=0;
function next(){
if(idx>=files.length){prog.style.display='none';loadFiles();return;}
var f=files[idx];var fd=new FormData();fd.append('file',f);fd.append('space',state.spaceId);fd.append('folder',state.folder);
var xhr=new XMLHttpRequest();
xhr.open('POST','/api/upload',true);
xhr.upload.onprogress=function(e){if(e.lengthComputable){bar.style.width=Math.round(((idx+e.loaded/e.total)/files.length)*100)+'%';}};
xhr.onload=function(){idx++;if(xhr.status!==200){try{var d=JSON.parse(xhr.responseText);alert('上传失败: '+(d.error||xhr.status));}catch(e){alert('上传失败: '+xhr.status);}}next();};
xhr.onerror=function(){alert('上传网络错误');idx++;next();};
xhr.send(fd);
}
next();
}
function showShare(fileId){
openModal('<h2>生成取件码</h2><p class="muted" style="font-size:14px">对方凭 5 位取件码在公开页提取文件。</p>'
+'<label>有效期</label><select id="expSel"><option value="0">永久</option><option value="3600">1 小时</option><option value="86400" selected>1 天</option><option value="604800">7 天</option><option value="2592000">30 天</option></select>'
+'<label>限取次数</label><select id="useSel"><option value="0">不限</option><option value="1" selected>1 次</option><option value="5">5 次</option><option value="10">10 次</option></select>'
+'<div style="height:16px"></div><button class="btn" id="genBtn">生成取件码</button><div id="shareOut"></div>');
document.getElementById('genBtn').addEventListener('click',function(){
api('/api/share',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({fileId:fileId,expiresIn:parseInt(document.getElementById('expSel').value,10),maxUses:parseInt(document.getElementById('useSel').value,10)})}).then(function(d){
if(!d.success){alert(d.error||'生成失败');return;}
var link=location.origin+d.url;
document.getElementById('shareOut').innerHTML='<div class="codetext">'+d.code+'</div>'
+'<p style="text-align:center;color:#9ca3af;font-size:13px">取件码 · 有效期 '+(d.expiresAt?fmtTime(d.expiresAt):'永久')+(d.maxUses?' · 限取 '+d.maxUses+' 次':'')+'</p>'
+'<div class="sharelink">'+esc(link)+'</div>'
+'<div style="height:12px"></div><button class="btn" id="copyBtn">复制取件链接</button>';
document.getElementById('copyBtn').addEventListener('click',function(){navigator.clipboard&&navigator.clipboard.writeText(link+' 取件码:'+d.code);this.textContent='已复制';});
});
});
}
function showCodes(fileId){
api('/api/codes?fileId='+encodeURIComponent(fileId)).then(function(d){
if(!d.success){alert(d.error||'查询失败');return;}
var rows=d.codes.map(function(c){
return '<tr><td style="font-size:18px;letter-spacing:4px">'+c.code+'</td><td>'+c.status+'</td><td>'+(c.expiresAt?fmtTime(c.expiresAt):'永久')+'</td><td>'+(c.maxUses?c.uses+'/'+c.maxUses:'已取 '+c.uses+' 次')+'</td><td><button class="rowbtn red" data-revoke="'+c.code+'">作废</button></td></tr>';
}).join('');
if(!rows)rows='<tr><td colspan="5"><div class="empty">暂无取件码</div></td></tr>';
openModal('<h2>取件码</h2><table><thead><tr><th>取件码</th><th>状态</th><th>有效期</th><th>次数</th><th></th></tr></thead><tbody>'+rows+'</tbody></table>'
+'<div style="height:14px"></div><button class="btn ghost" id="closeBtn">关闭</button>');
document.getElementById('closeBtn').addEventListener('click',closeModal);
modalBody.querySelectorAll('[data-revoke]').forEach(function(b){b.addEventListener('click',function(){
api('/api/codes/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:b.getAttribute('data-revoke')})}).then(function(){closeModal();});
});});
});
}
function showChangePw(){
openModal('<h2>修改管理密码</h2>'
+'<label>原密码</label><input id="oldPw" type="password">'
+'<label>新密码</label><input id="newPw" type="password" placeholder="至少 6 位">'
+'<div id="pwErr" style="color:#f87171;font-size:13px;min-height:18px;margin-top:8px"></div>'
+'<div style="height:10px"></div><button class="btn" id="pwBtn">保存新密码</button>');
document.getElementById('pwBtn').addEventListener('click',function(){
var o=document.getElementById('oldPw').value,n=document.getElementById('newPw').value;
api('/api/auth/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({oldPassword:o,newPassword:n})}).then(function(d){
if(d.success){closeModal();alert('密码已修改,其它会话已失效。');}
else document.getElementById('pwErr').textContent=d.error||'修改失败';
});
});
}
function loadFiles(){
api('/api/files?space='+encodeURIComponent(state.spaceId)+'&folder='+encodeURIComponent(state.folder)).then(function(d){
if(!d.success){if(d.error==='未登录'){state.loggedIn=false;renderLogin();}return;}
state.files=d.files;state.folders=d.folders;renderMain();
});
}
function loadAll(){
api('/api/auth/status').then(function(s){
if(!s.loggedIn){state.loggedIn=false;renderLogin();return;}
state.loggedIn=true;
api('/api/spaces').then(function(d){state.spaces=d.spaces||[];
if(!state.spaces.some(function(x){return x.id===state.spaceId;}))state.spaceId=(state.spaces[0]||{}).id||'default';
api('/api/storage-usage').then(function(u){state.usage=u.success?u:null;loadFiles();});
});
});
}
loadAll();
})();
</script></body></html>`;

// ---------------- 路由 ----------------
function htmlResp(html) {
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    try {
      // 静态页
      if (method === 'GET' && (path === '/' || path === '/index.html')) return htmlResp(INDEX_HTML);
      if (method === 'GET' && path.startsWith('/pickup/')) return htmlResp(PICKUP_HTML);
      if (method === 'GET' && (path === '/admin' || path === '/admin.html')) return htmlResp(ADMIN_HTML);

      // API
      if (path === '/api/auth/login' && method === 'POST') return apiLogin(env, req);
      if (path === '/api/auth/logout' && method === 'POST') return apiLogout(env, req);
      if (path === '/api/auth/change-password' && method === 'POST') return apiChangePassword(env, req);
      if (path === '/api/auth/status' && method === 'GET') {
        const s = await getSession(env, req);
        return json({ success: true, loggedIn: !!s });
      }
      if (path === '/api/spaces' && method === 'GET') return apiSpaces(env, req);
      if (path === '/api/spaces' && method === 'POST') return apiCreateSpace(env, req);
      if (path === '/api/files' && method === 'GET') return apiListFiles(env, req);
      if (path === '/api/folder' && method === 'POST') return apiCreateFolder(env, req);
      if (path === '/api/upload' && method === 'POST') return apiUpload(env, req);
      if (path === '/api/delete' && method === 'POST') return apiDeleteFile(env, req);
      if (path === '/api/share' && method === 'POST') return apiShare(env, req);
      if (path === '/api/codes' && method === 'GET') return apiListCodes(env, req);
      if (path === '/api/codes/delete' && method === 'POST') return apiDeleteCode(env, req);
      if (path === '/api/storage-usage' && method === 'GET') return apiStorageUsage(env, req);
      if (path === '/api/pickup' && method === 'GET') return apiPickupInfo(env, req);
      if (path === '/api/download' && method === 'GET') {
        if (url.searchParams.get('code')) return apiDownloadByCode(env, req);
        if (url.searchParams.get('id')) return apiDownloadById(env, req);
        return err('缺少参数');
      }

      return err('未找到', 404);
    } catch (e) {
      return json({ success: false, error: '服务器错误: ' + (e && e.message ? e.message : 'unknown') }, 500);
    }
  },
};
