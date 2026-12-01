'use strict';
/* server-dash: HostSailor 本机监控面板（零依赖）
 * 监听 127.0.0.1:8899，仅本地访问；对外经 NPM + Anubis。
 * 数据全部来自本机实时命令；单管理员密码 + session cookie 鉴权。
 * 所有命令均为固定字符串，绝不把任何用户输入拼进 shell。
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const net = require('net');

const CONFIG_PATH = path.join(__dirname, 'config.json');
const HOST = '127.0.0.1';
const PORT = 8899;
const CACHE_TTL_MS = 20000;
const CMD_TIMEOUT_MS = 5000;
const SESSION_TTL_MS = 7 * 24 * 3600 * 1000;
const COOKIE_NAME = 'dash_session';
const AUDIT_LOG = path.join(__dirname, 'actions.log');
const SERVER_PUBLIC_IP = '185.82.202.123';
const FAIL2BAN_LOCAL = process.env.DASH_FAIL2BAN_LOCAL || '/etc/fail2ban/jail.d/server-dash.local';
const MUT_TIMEOUT_MS = 15000;

let config;
try {
  config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
} catch (e) {
  console.error('cannot read config.json:', e.message);
  process.exit(1);
}
if (!config || typeof config.password !== 'string' || config.password.length < 12) {
  console.error('config.json must contain a password of at least 12 chars');
  process.exit(1);
}
const PASSWORD_HASH = crypto.createHash('sha256').update(config.password).digest();

/* ---------- 命令执行：固定参数，无 shell；有输出即视为成功 ---------- */
function run(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: CMD_TIMEOUT_MS, maxBuffer: 1024 * 1024 }, (err, stdout) => {
      const out = String(stdout || '');
      if (out.trim() !== '') return resolve({ ok: true, stdout: out });
      resolve({ ok: false, stdout: '', error: err ? (err.code || String(err.message || err)) : 'empty' });
    });
  });
}

/* ---------- 变更命令：按退出码判定；参数一律用数组传给 execFile ---------- */
function runCode(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs || MUT_TIMEOUT_MS, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (!err) return resolve({ ok: true, code: 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
      const code = (err && typeof err.code === 'number') ? err.code : String((err && err.message) || err);
      resolve({ ok: false, code, stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

/* ---------- 审计日志：所有修改操作记一条 ---------- */
function audit(action, params, result) {
  const line = JSON.stringify({ at: new Date().toISOString(), action, params, result }) + '\n';
  try { fs.appendFileSync(AUDIT_LOG, line); } catch (e) { console.error('audit log failed:', e.message); }
}

/* ---------- 输入校验 ---------- */
function toInt(v) { const n = Number(v); return Number.isInteger(n) ? n : null; }
function validPort(p) { return Number.isInteger(p) && p >= 1 && p <= 65535; }
function validProto(p) { return p === 'tcp' || p === 'udp'; }
function validAction(a) { return a === 'allow' || a === 'deny'; }
function validIpOrCidr(s) {
  if (typeof s !== 'string' || s.length === 0) return false;
  if (net.isIP(s)) return true;
  const m = s.match(/^(.+)\/(\d+)$/);
  if (!m) return false;
  const v = net.isIP(m[1]);
  if (!v) return false;
  const n = parseInt(m[2], 10);
  return v === 4 ? (n >= 0 && n <= 32) : (n >= 0 && n <= 128);
}
function isForbiddenBanIp(ip) {
  if (net.isIP(ip) === 4) {
    if (parseInt(ip.split('.')[0], 10) === 127) return true;
    if (ip === SERVER_PUBLIC_IP) return true;
  }
  if (ip === '::1') return true;
  return false;
}
function validJailName(j) { return typeof j === 'string' && /^[A-Za-z0-9_-]+$/.test(j); }

/* ---------- 概览 ---------- */
function getOverview() {
  try {
    const up = parseFloat(fs.readFileSync('/proc/uptime', 'utf8').split(' ')[0]);
    const load = fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/).slice(0, 3);
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
    const total = parseInt((meminfo.match(/MemTotal:\s*(\d+)/) || [])[1] || '0', 10);
    const avail = parseInt((meminfo.match(/MemAvailable:\s*(\d+)/) || [])[1] || '0', 10);
    let disk = null;
    try {
      const st = fs.statfsSync('/');
      disk = { total: st.blocks * st.bsize, free: st.bfree * st.bsize, avail: st.bavail * st.bsize };
    } catch (e) { disk = null; }
    return { available: true, uptimeSec: up, load, memTotalKB: total, memAvailKB: avail, disk };
  } catch (e) {
    return { available: false, error: String((e && e.message) || e) };
  }
}

/* ---------- 服务 ---------- */
async function getServices() {
  const out = { docker: [], dockerOk: false, systemd: [], systemdOk: false };
  const r = await run('docker', ['ps', '--format', '{{json .}}']);
  if (r.ok) {
    out.dockerOk = true;
    for (const line of r.stdout.split('\n')) {
      const t = line.trim();
      if (!t) continue;
      try {
        const j = JSON.parse(t);
        out.docker.push({ name: j.Names || '', image: j.Image || '', status: j.Status || '', ports: j.Ports || '' });
      } catch (e) { /* 跳过坏行 */ }
    }
  }
  const units = ['docker', 'fail2ban', 'ufw', 'sshd', 'emos-sub', 'cron'];
  const s = await run('systemctl', ['is-active'].concat(units));
  if (s.ok) {
    out.systemdOk = true;
    const states = s.stdout.split('\n').map((x) => x.trim()).filter(Boolean);
    units.forEach((u, i) => out.systemd.push({ unit: u, active: states[i] || 'unknown' }));
  } else {
    units.forEach((u) => out.systemd.push({ unit: u, active: 'unknown' }));
  }
  return out;
}

/* ---------- 端口 ---------- */
function parseSs(text, proto) {
  const rows = [];
  const lines = text.split('\n');
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    // ss 只指定一种协议时不输出 Netid 列；同时兼容带 Netid 列的输出
    let state;
    let local;
    let proc;
    if (/^(tcp|udp|tcp6|udp6|raw|unix|packet|netlink)$/.test(parts[0])) {
      if (parts.length < 6) continue;
      state = parts[1];
      local = parts[4];
      proc = parts.slice(6).join(' ') || '';
    } else {
      if (parts.length < 5) continue;
      state = parts[0];
      local = parts[3];
      proc = parts.slice(5).join(' ') || '';
    }
    const idx = local.lastIndexOf(':');
    const addr = idx >= 0 ? local.slice(0, idx) : local;
    const port = idx >= 0 ? local.slice(idx + 1) : '';
    let scope = 'other';
    if (addr === '127.0.0.1' || addr === '[::1]' || addr === '::1') scope = 'local';
    else if (addr === '0.0.0.0' || addr === '*' || addr === '[::]' || addr === '::') scope = 'public';
    rows.push({ proto, state, local, addr, port, process: proc, scope });
  }
  return rows;
}

/* ---------- UFW ---------- */
function parseUfwNumbered(text) {
  const rules = [];
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY)\s+(IN|OUT)\s+(.+?)\s*$/);
    if (!m) continue;
    let to = m[2].trim();
    const v6 = /\(v6\)\s*$/.test(to);
    to = to.replace(/\s*\(v6\)\s*$/, '').trim();
    rules.push({ number: parseInt(m[1], 10), to, action: m[3], dir: m[4], from: m[5].trim(), v6 });
  }
  return rules;
}
/* 端口规格是否覆盖 22（单个端口 / 列表 / 区间 / Anywhere）；无法识别时按覆盖处理（fail closed） */
function portSpecCovers22(to) {
  const t = String(to || '').trim();
  if (t === 'Anywhere') return true;
  const m = t.match(/^([0-9,:]+)(?:\/(tcp|udp))?$/);
  if (!m) return true;
  for (const part of m[1].split(',')) {
    if (/^\d+$/.test(part)) { if (parseInt(part, 10) === 22) return true; }
    else {
      const r = part.match(/^(\d+):(\d+)$/);
      if (r) {
        const a = parseInt(r[1], 10), b = parseInt(r[2], 10);
        if (a <= 22 && 22 <= b) return true;
      }
    }
  }
  return false;
}
function ruleAllows22(rule) {
  return rule.action === 'ALLOW' && rule.dir === 'IN' && portSpecCovers22(rule.to);
}
async function getUfwRules() {
  const r = await run('ufw', ['status', 'numbered']);
  if (!r.ok) return null;
  return parseUfwNumbered(r.stdout);
}
async function getUfw() {
  const r = await run('ufw', ['status', 'verbose']);
  if (!r.ok) return { available: false };
  const m = r.stdout.match(/Status:\s*(\w+)/);
  const rules = await getUfwRules();
  return { available: true, status: m ? m[1] : 'unknown', raw: r.stdout, rules: rules || [] };
}

/* ---------- fail2ban ---------- */
async function getFail2ban() {
  const r = await run('fail2ban-client', ['status']);
  if (!r.ok) return { available: false };
  const m = r.stdout.match(/Jail list:\s*(.*)/);
  const jails = m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
  const details = [];
  for (const jail of jails) {
    const st = await run('fail2ban-client', ['status', jail]);
    let cur = null;
    let tot = null;
    let bannedIps = [];
    if (st.ok) {
      const cm = st.stdout.match(/Currently banned:\s*(\d+)/);
      const tm = st.stdout.match(/Total banned:\s*(\d+)/);
      cur = cm ? parseInt(cm[1], 10) : null;
      tot = tm ? parseInt(tm[1], 10) : null;
      const bm = st.stdout.match(/Banned IP list:\s*(.*)/);
      if (bm) bannedIps = bm[1].trim().split(/\s+/).filter(Boolean).filter((x) => net.isIP(x));
    }
    const cfg = {};
    for (const key of ['maxretry', 'findtime', 'bantime']) {
      const g = await run('fail2ban-client', ['get', jail, key]);
      cfg[key] = g.ok ? g.stdout.trim() : null;
    }
    details.push({ jail, currentlyBanned: cur, totalBanned: tot, bannedIps, maxretry: cfg.maxretry, findtime: cfg.findtime, bantime: cfg.bantime });
  }
  return { available: true, jails: details };
}

/* 当场读 fail2ban 的真实 jail 名（不写死） */
async function liveJails() {
  const r = await run('fail2ban-client', ['status']);
  if (!r.ok) return null;
  const m = r.stdout.match(/Jail list:\s*(.*)/);
  return m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
}

/* 阈值持久化：写到 jail.d/server-dash.local 的 [jail] 段（只改这一项，保留其余内容） */
function writeFail2banLocal(jail, key, value) {
  let content = '';
  try { content = fs.readFileSync(FAIL2BAN_LOCAL, 'utf8'); } catch (e) { content = ''; }
  const lines = content ? content.split('\n') : [];
  const out = [];
  let inSection = false;
  let keyWritten = false;
  let sectionSeen = false;
  for (const raw of lines) {
    const sec = raw.match(/^\s*\[([^\]]+)\]\s*$/);
    if (sec) {
      if (inSection && !keyWritten) { out.push(key + ' = ' + value); keyWritten = true; }
      inSection = (sec[1].trim() === jail);
      if (inSection) sectionSeen = true;
      out.push(raw);
      continue;
    }
    if (inSection) {
      const kv = raw.match(/^\s*([A-Za-z0-9_]+)\s*=/);
      if (kv && kv[1] === key) { out.push(key + ' = ' + value); keyWritten = true; continue; }
    }
    out.push(raw);
  }
  if (inSection && !keyWritten) { out.push(key + ' = ' + value); keyWritten = true; }
  if (!sectionSeen) {
    if (out.length && out[out.length - 1].trim() !== '') out.push('');
    out.push('[' + jail + ']');
    out.push(key + ' = ' + value);
  }
  const text = out.join('\n');
  fs.mkdirSync(path.dirname(FAIL2BAN_LOCAL), { recursive: true });
  fs.writeFileSync(FAIL2BAN_LOCAL, text.endsWith('\n') ? text : text + '\n', { mode: 0o644 });
}

/* ---------- 状态收集（20 秒缓存） ---------- */
let cache = { at: 0, data: null };
async function collectStatus() {
  const now = Date.now();
  if (cache.data && now - cache.at < CACHE_TTL_MS) return cache.data;
  const results = await Promise.all([
    Promise.resolve(getOverview()),
    getServices(),
    run('ss', ['-tlnp']).then((r) => (r.ok ? { available: true, rows: parseSs(r.stdout, 'tcp') } : { available: false, rows: [] })),
    run('ss', ['-ulnp']).then((r) => (r.ok ? { available: true, rows: parseSs(r.stdout, 'udp') } : { available: false, rows: [] })),
    getUfw(),
    getFail2ban(),
  ]);
  const data = {
    generatedAt: new Date().toISOString(),
    overview: results[0],
    services: results[1],
    ports: { tcp: results[2], udp: results[3] },
    ufw: results[4],
    fail2ban: results[5],
  };
  cache = { at: Date.now(), data };
  return data;
}

/* ---------- 会话 ---------- */
const sessions = new Map(); // token -> createdAt
function newSession() {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, Date.now());
  return token;
}
function validSession(req) {
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/(?:^|;\s*)dash_session=([0-9a-f]{64})/);
  if (!m) return false;
  const created = sessions.get(m[1]);
  if (!created) return false;
  if (Date.now() - created > SESSION_TTL_MS) { sessions.delete(m[1]); return false; }
  return true;
}
function dropSession(req) {
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/(?:^|;\s*)dash_session=([0-9a-f]{64})/);
  if (m) sessions.delete(m[1]);
}
setInterval(() => {
  const now = Date.now();
  for (const [t, c] of sessions) if (now - c > SESSION_TTL_MS) sessions.delete(t);
}, 3600 * 1000).unref();

/* ---------- 登录限流：5 次失败锁 60 秒 ---------- */
const loginFails = new Map(); // ip -> {count, blockedUntil}
function loginBlocked(ip) {
  const e = loginFails.get(ip);
  return !!(e && e.blockedUntil && Date.now() < e.blockedUntil);
}
function recordLoginFail(ip) {
  const e = loginFails.get(ip) || { count: 0, blockedUntil: 0 };
  e.count += 1;
  if (e.count >= 5) { e.blockedUntil = Date.now() + 60000; e.count = 0; }
  loginFails.set(ip, e);
}

/* ---------- HTTP ---------- */
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 4096) { req.destroy(); reject(new Error('body too large')); }
      else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(body);
}
function sendHtml(res, code, html) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(html);
}
function setSessionCookie(res, token) {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  res.setHeader('Set-Cookie', COOKIE_NAME + '=' + token + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' + maxAge);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', COOKIE_NAME + '=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
}

async function parseJsonBody(req, res) {
  try { return JSON.parse(await readBody(req)); }
  catch (e) { sendJson(res, 400, { ok: false, error: 'bad json' }); return null; }
}
async function freshStatus() {
  cache = { at: 0, data: null };
  return collectStatus();
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    const ip = req.socket.remoteAddress || 'unknown';
    if (req.method === 'GET' && url.pathname === '/') {
      return sendHtml(res, 200, validSession(req) ? DASH_HTML : LOGIN_HTML);
    }
    if (req.method === 'GET' && url.pathname === '/api/status') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const data = await collectStatus();
      return sendJson(res, 200, Object.assign({ ok: true }, data));
    }
    if (req.method === 'POST' && url.pathname === '/api/login') {
      if (loginBlocked(ip)) return sendJson(res, 429, { ok: false, error: 'too many attempts, try later' });
      let body = {};
      try { body = JSON.parse(await readBody(req)); } catch (e) { return sendJson(res, 400, { ok: false, error: 'bad json' }); }
      const a = crypto.createHash('sha256').update(String(body.password || '')).digest();
      if (a.length === PASSWORD_HASH.length && crypto.timingSafeEqual(a, PASSWORD_HASH)) {
        loginFails.delete(ip);
        setSessionCookie(res, newSession());
        return sendJson(res, 200, { ok: true });
      }
      recordLoginFail(ip);
      return sendJson(res, 401, { ok: false, error: 'wrong password' });
    }
    if (req.method === 'POST' && url.pathname === '/api/logout') {
      dropSession(req);
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }
    /* ---------- UFW 修改：全部走 execFile 参数数组 ---------- */
    if (req.method === 'POST' && url.pathname === '/api/ufw/add') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const action = String(body.action || '');
      const proto = String(body.proto || '');
      const port = toInt(body.port);
      const from = (body.from === undefined || body.from === null) ? '' : String(body.from).trim();
      if (!validAction(action)) return sendJson(res, 400, { ok: false, error: 'action must be allow or deny' });
      if (!validProto(proto)) return sendJson(res, 400, { ok: false, error: 'proto must be tcp or udp' });
      if (!validPort(port)) return sendJson(res, 400, { ok: false, error: 'port must be an integer 1-65535' });
      if (from && !validIpOrCidr(from)) return sendJson(res, 400, { ok: false, error: 'from must be a valid IP or CIDR' });
      if (action === 'deny' && port === 22) {
        audit('ufw.add', { action, port, proto, from }, 'rejected: deny port 22');
        return sendJson(res, 400, { ok: false, error: 'refusing to deny port 22 (SSH)' });
      }
      const args = [action];
      if (from) args.push('from', from);
      args.push('to', 'any', 'port', String(port), 'proto', proto);
      const r = await runCode('ufw', args);
      audit('ufw.add', { action, port, proto, from }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'ufw failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    if (req.method === 'POST' && url.pathname === '/api/ufw/delete') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const number = toInt(body.number);
      if (!Number.isInteger(number) || number < 1) return sendJson(res, 400, { ok: false, error: 'number must be a positive integer' });
      const rules = await getUfwRules();
      if (!rules) return sendJson(res, 500, { ok: false, error: 'cannot read ufw rules' });
      const rule = rules.find((x) => x.number === number);
      if (!rule) return sendJson(res, 400, { ok: false, error: 'rule number does not exist' });
      if (ruleAllows22(rule)) {
        audit('ufw.delete', { number }, 'rejected: rule allows port 22');
        return sendJson(res, 400, { ok: false, error: 'refusing to delete a rule that allows port 22 (SSH)' });
      }
      const r = await runCode('ufw', ['--force', 'delete', String(number)]);
      audit('ufw.delete', { number, rule }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'ufw failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    if (req.method === 'POST' && url.pathname === '/api/ufw/toggle') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const enable = body.enable === true || body.enable === 'true';
      if (body.enable !== true && body.enable !== false && body.enable !== 'true' && body.enable !== 'false') {
        return sendJson(res, 400, { ok: false, error: 'enable must be true or false' });
      }
      const r = await runCode('ufw', enable ? ['--force', 'enable'] : ['disable']);
      audit('ufw.toggle', { enable }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'ufw failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    /* ---------- fail2ban 修改：全部走 execFile 参数数组 ---------- */
    if (req.method === 'POST' && url.pathname === '/api/fail2ban/ban') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const jail = String(body.jail || '');
      const ip = String(body.ip || '').trim();
      if (!net.isIP(ip)) return sendJson(res, 400, { ok: false, error: 'ip must be a valid IP address' });
      if (!validJailName(jail)) return sendJson(res, 400, { ok: false, error: 'invalid jail name' });
      const jails = await liveJails();
      if (!jails) return sendJson(res, 500, { ok: false, error: 'cannot read fail2ban jails' });
      if (!jails.includes(jail)) return sendJson(res, 400, { ok: false, error: 'unknown jail' });
      if (isForbiddenBanIp(ip)) {
        audit('fail2ban.ban', { jail, ip }, 'rejected: loopback or server IP');
        return sendJson(res, 400, { ok: false, error: 'refusing to ban loopback or server IP' });
      }
      const r = await runCode('fail2ban-client', ['set', jail, 'banip', ip]);
      audit('fail2ban.ban', { jail, ip }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'fail2ban failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    if (req.method === 'POST' && url.pathname === '/api/fail2ban/unban') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const jail = String(body.jail || '');
      const ip = String(body.ip || '').trim();
      if (!net.isIP(ip)) return sendJson(res, 400, { ok: false, error: 'ip must be a valid IP address' });
      if (!validJailName(jail)) return sendJson(res, 400, { ok: false, error: 'invalid jail name' });
      const jails = await liveJails();
      if (!jails) return sendJson(res, 500, { ok: false, error: 'cannot read fail2ban jails' });
      if (!jails.includes(jail)) return sendJson(res, 400, { ok: false, error: 'unknown jail' });
      const r = await runCode('fail2ban-client', ['set', jail, 'unbanip', ip]);
      audit('fail2ban.unban', { jail, ip }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'fail2ban failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    if (req.method === 'POST' && url.pathname === '/api/fail2ban/set') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const jail = String(body.jail || '');
      const key = String(body.key || '');
      const value = toInt(body.value);
      const RANGES = { maxretry: [1, 100], findtime: [60, 86400], bantime: [60, 31536000] };
      if (!Object.prototype.hasOwnProperty.call(RANGES, key)) return sendJson(res, 400, { ok: false, error: 'key must be maxretry, findtime or bantime' });
      if (value === null || value < RANGES[key][0] || value > RANGES[key][1]) {
        return sendJson(res, 400, { ok: false, error: key + ' must be an integer ' + RANGES[key][0] + '-' + RANGES[key][1] });
      }
      if (!validJailName(jail)) return sendJson(res, 400, { ok: false, error: 'invalid jail name' });
      const jails = await liveJails();
      if (!jails) return sendJson(res, 500, { ok: false, error: 'cannot read fail2ban jails' });
      if (!jails.includes(jail)) return sendJson(res, 400, { ok: false, error: 'unknown jail' });
      const r = await runCode('fail2ban-client', ['set', jail, key, String(value)]);
      if (!r.ok) {
        audit('fail2ban.set', { jail, key, value }, 'failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code));
        return sendJson(res, 500, { ok: false, error: 'fail2ban failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      }
      let persisted = false;
      try {
        writeFail2banLocal(jail, key, value);
        const rel = await runCode('fail2ban-client', ['reload', jail]);
        const ver = await run('fail2ban-client', ['get', jail, key]);
        if (rel.ok && ver.ok && ver.stdout.trim() === String(value)) persisted = true;
        else await runCode('fail2ban-client', ['set', jail, key, String(value)]);
      } catch (e) { persisted = false; }
      audit('fail2ban.set', { jail, key, value, persisted }, persisted ? 'ok+persisted' : 'ok runtime-only');
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, persisted, status, message: persisted ? '已保存并持久化，重启后仍生效' : '已生效（仅运行时），fail2ban 重启后失效' });
    }
    if (req.method === 'POST' && url.pathname === '/api/fail2ban/reload') {
      if (!validSession(req)) return sendJson(res, 401, { ok: false, error: 'unauthorized' });
      const body = await parseJsonBody(req, res);
      if (!body) return;
      const jail = (body.jail === undefined || body.jail === null) ? '' : String(body.jail);
      let args = ['reload'];
      if (jail) {
        if (!validJailName(jail)) return sendJson(res, 400, { ok: false, error: 'invalid jail name' });
        const jails = await liveJails();
        if (!jails) return sendJson(res, 500, { ok: false, error: 'cannot read fail2ban jails' });
        if (!jails.includes(jail)) return sendJson(res, 400, { ok: false, error: 'unknown jail' });
        args = ['reload', jail];
      }
      const r = await runCode('fail2ban-client', args);
      audit('fail2ban.reload', { jail }, r.ok ? 'ok' : ('failed: ' + (r.stderr.trim() || r.stdout.trim() || r.code)));
      if (!r.ok) return sendJson(res, 500, { ok: false, error: 'fail2ban failed: ' + (r.stderr.trim() || r.stdout.trim() || 'unknown error') });
      const status = await freshStatus();
      return sendJson(res, 200, { ok: true, status });
    }
    return sendJson(res, 404, { ok: false, error: 'not found' });
  } catch (e) {
    console.error('request error:', (e && e.message) || e);
    try { sendJson(res, 500, { ok: false, error: 'internal error' }); } catch (e2) { /* socket 已关 */ }
  }
});

server.listen(PORT, HOST, () => {
  console.log('server-dash listening on ' + HOST + ':' + PORT);
});

/* ---------- 页面：全部用 textContent 渲染，不拼 HTML 字符串 ---------- */
const LOGIN_HTML = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
  + '<title>服务器监控 - 登录</title><style>'
  + ':root{--bg:#0e1013;--surface:#171a20;--input:#10131a;--border:#262c38;--border-strong:#343b49;'
  + '--text:#e8eaf0;--text2:#9aa3b2;--muted:#828a99;--accent:#2f81f7;--accent-hover:#1f6feb;--accent-soft:rgba(47,129,247,.14);'
  + '--danger:#f47067;--r-lg:16px;--r-md:10px}'
  + '*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}'
  + 'body{margin:0;min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:20px;'
  + 'background:radial-gradient(640px 420px at 50% 18%,rgba(47,129,247,.13),transparent 70%),var(--bg);'
  + 'color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;'
  + '-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}'
  + '.box{width:360px;max-width:100%;background:var(--surface);border:1px solid var(--border);border-radius:var(--r-lg);'
  + 'padding:32px 28px 28px;box-shadow:0 1px 2px rgba(0,0,0,.4),0 16px 40px rgba(0,0,0,.35)}'
  + '.mark{width:44px;height:44px;border-radius:12px;background:var(--accent-soft);display:flex;align-items:center;justify-content:center;margin-bottom:16px;color:var(--accent)}'
  + 'h1{font-size:20px;line-height:1.25;font-weight:650;letter-spacing:-.01em;margin:0 0 6px}'
  + '.sub{color:var(--text2);font-size:13px;line-height:1.55;margin:0 0 22px}'
  + 'label{display:block;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-bottom:8px}'
  + 'input{width:100%;box-sizing:border-box;padding:12px 14px;border-radius:var(--r-md);border:1px solid var(--border-strong);'
  + 'background:var(--input);color:var(--text);font-size:16px;line-height:1.4;outline:none}'
  + 'input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(47,129,247,.35)}'
  + 'input.invalid{border-color:var(--danger)}'
  + 'button{width:100%;margin-top:16px;padding:12px;border:0;border-radius:var(--r-md);background:var(--accent);color:#fff;'
  + 'font-size:15px;font-weight:600;line-height:1.4;cursor:pointer}'
  + '@media(hover:hover){button:hover{background:var(--accent-hover)}}'
  + 'button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}'
  + '.err{color:var(--danger);font-size:13px;line-height:1.5;min-height:20px;margin-top:12px}'
  + '.foot{color:var(--muted);font-size:12px;text-align:center;margin:20px 0 0}'
  + '</style></head><body><div class="box">'
  + '<div class="mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg></div>'
  + '<h1>服务器监控</h1><p class="sub">HostSailor · 185.82.202.123<br>请输入管理员密码继续</p>'
  + '<form id="f"><label for="pw">管理员密码</label><input id="pw" type="password" placeholder="请输入密码" autocomplete="current-password" autofocus>'
  + '<button type="submit">登录</button><div class="err" id="err"></div></form>'
  + '<p class="foot">仅管理员可访问 · 会话有效期 7 天</p>'
  + '<script>document.getElementById("f").addEventListener("submit",function(e){e.preventDefault();'
  + 'var pw=document.getElementById("pw");'
  + 'fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:pw.value})})'
  + '.then(function(r){if(r.ok){location.reload()}else{pw.classList.add("invalid");document.getElementById("err").textContent="密码错误，请重试"}})'
  + '.catch(function(){document.getElementById("err").textContent="请求失败，请重试"})});</script>'
  + '</div></body></html>';

const DASH_HTML = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
  + '<title>服务器监控 - HostSailor</title><style>'
  + ':root{--bg:#0e1013;--surface:#171a20;--elevated:#1d2129;--input:#10131a;--hover:#20242e;'
  + '--border:#262c38;--border-strong:#343b49;'
  + '--text:#e8eaf0;--text2:#9aa3b2;--muted:#828a99;'
  + '--accent:#2f81f7;--accent-hover:#1f6feb;--accent-soft:rgba(47,129,247,.14);'
  + '--ok:#3fb27f;--ok-bg:rgba(63,178,127,.13);--ok-text:#7ee2ae;'
  + '--bad:#f47067;--bad-bg:rgba(244,114,103,.13);--bad-text:#ffb4ab;'
  + '--warn:#e3a008;--warn-bg:rgba(227,160,8,.14);--warn-text:#ffd479;'
  + '--r-lg:16px;--r-md:12px;--r-sm:8px;'
  + '--shadow:0 1px 2px rgba(0,0,0,.35),0 8px 24px rgba(0,0,0,.28)}'
  + '*{box-sizing:border-box}html{-webkit-text-size-adjust:100%;scroll-padding-top:72px}'
  + 'body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.55;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}'
  + 'header{position:sticky;top:0;z-index:10;background:rgba(14,16,19,.88);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}'
  + '.head{max-width:1120px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}'
  + '.brand{display:flex;align-items:center;gap:10px;min-width:0}'
  + '.mark{width:34px;height:34px;border-radius:9px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center;flex:none}'
  + 'header h1{font-size:17px;line-height:1.3;font-weight:650;letter-spacing:-.01em;margin:0}'
  + 'header .meta{color:var(--muted);font-size:12.5px;line-height:1.4;font-variant-numeric:tabular-nums}'
  + 'header .sp{flex:1}'
  + 'button{font:inherit;cursor:pointer;border-radius:var(--r-sm);padding:8px 14px;font-size:13.5px;font-weight:600;line-height:1.4;border:1px solid transparent}'
  + 'button.primary{background:var(--accent);color:#fff}'
  + 'button.ghost{background:transparent;color:var(--text);border-color:var(--border-strong)}'
  + '@media(hover:hover){button.primary:hover{background:var(--accent-hover)}button.ghost:hover{background:var(--hover)}}'
  + 'button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}'
  + 'main{max-width:1120px;margin:0 auto;padding:24px 20px 32px}'
  + 'section{background:var(--surface);border:1px solid var(--border);border-radius:var(--r-lg);padding:20px;margin-bottom:24px;box-shadow:var(--shadow)}'
  + 'section:last-child{margin-bottom:0}'
  + 'h2{font-size:15px;line-height:1.3;font-weight:650;letter-spacing:-.01em;margin:0 0 16px;display:flex;align-items:center;gap:8px}'
  + 'h2 svg{color:var(--muted);flex:none}'
  + 'h3{font-size:12px;line-height:1.4;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin:20px 0 8px}'
  + 'h3:first-child{margin-top:0}'
  + '.summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}'
  + '.sum .k{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}'
  + '.sum .v{font-size:20px;line-height:1.3;font-weight:650;margin-top:6px;font-variant-numeric:tabular-nums}'
  + '.sum .v.good{color:var(--ok-text)}.sum .v.bad{color:var(--bad-text)}.sum .v.warn{color:var(--warn-text)}'
  + '.sum .s{color:var(--muted);font-size:12px;margin-top:4px;font-variant-numeric:tabular-nums}'
  + '.ov-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}'
  + '.card{background:var(--elevated);border:1px solid var(--border);border-radius:var(--r-md);padding:14px 16px;min-width:0}'
  + '.card .k{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}'
  + '.card .v{font-size:20px;line-height:1.3;font-weight:650;margin-top:6px;font-variant-numeric:tabular-nums;overflow-wrap:break-word}'
  + '.card .s{color:var(--text2);font-size:12px;margin-top:4px;font-variant-numeric:tabular-nums}'
  + '.bar{height:6px;border-radius:999px;background:var(--border);margin-top:12px;overflow:hidden}'
  + '.bar>i{display:block;height:100%;border-radius:999px;background:var(--accent)}'
  + '.bar>i.hot{background:var(--warn)}'
  + '.table-scroll{overflow-x:auto;margin:0 -4px;padding:0 4px}'
  + 'table{width:100%;border-collapse:collapse;font-size:13px;line-height:1.5}'
  + 'th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top;white-space:nowrap}'
  + 'th{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}'
  + 'tbody tr:last-child td{border-bottom:0}'
  + 'td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}'
  + '@media(hover:hover){tbody tr:hover td{background:var(--hover)}}'
  + '.badge{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;line-height:1.5;white-space:nowrap;background:var(--hover);color:var(--text2)}'
  + '.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}'
  + '.badge.ok{background:var(--ok-bg);color:var(--ok-text)}'
  + '.badge.bad{background:var(--bad-bg);color:var(--bad-text)}'
  + '.badge.warn{background:var(--warn-bg);color:var(--warn-text)}'
  + '.svc{display:flex;align-items:center;gap:10px;padding:9px 2px;border-bottom:1px solid var(--border)}'
  + '.svc:last-child{border-bottom:0}'
  + '.svc .unit{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}'
  + '.svc .badge{margin-left:auto}'
  + '.ufw-head{display:flex;align-items:center;gap:10px}'
  + 'pre{background:var(--input);border:1px solid var(--border);border-radius:var(--r-sm);padding:14px;overflow:auto;font-size:12px;line-height:1.65;margin:12px 0 0;white-space:pre-wrap;overflow-wrap:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}'
  + '.note{color:var(--muted);font-size:13px}.err{color:var(--bad-text);font-size:13px}'
  + '.jails{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}'
  + '.jail{background:var(--elevated);border:1px solid var(--border);border-radius:var(--r-md);padding:14px 16px}'
  + '.jail .name{display:flex;align-items:center;justify-content:space-between;gap:10px;font-weight:650;font-size:14px;margin-bottom:10px}'
  + '.jail .row{display:flex;justify-content:space-between;gap:12px;font-size:13px;padding:3px 0}'
  + '.jail .row span:first-child{color:var(--muted)}'
  + '.jail .row span:last-child{font-variant-numeric:tabular-nums}'
  + '.foot{color:var(--muted);font-size:12px;text-align:center;margin-top:8px}'
  + 'input,select{box-sizing:border-box;padding:8px 10px;border-radius:var(--r-sm);border:1px solid var(--border-strong);background:var(--input);color:var(--text);font-size:13.5px;line-height:1.4;outline:none}'
  + 'input:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(47,129,247,.35)}'
  + 'input[type=number]{width:110px}input.wide{width:200px}'
  + '.form-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}'
  + '.form-row label{font-size:12px;color:var(--muted)}'
  + 'button.small{padding:5px 10px;font-size:12.5px}'
  + 'button.danger{background:var(--bad-bg);color:var(--bad-text)}'
  + '#toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--elevated);border:1px solid var(--border-strong);color:var(--text);padding:10px 16px;border-radius:999px;font-size:13.5px;box-shadow:var(--shadow);opacity:0;pointer-events:none;transition:opacity .2s;z-index:50;max-width:90vw}'
  + '#toast.show{opacity:1}'
  + '#toast.err{border-color:var(--bad);color:var(--bad-text)}'
  + '.ban-list{display:flex;flex-direction:column;gap:6px;margin-top:8px}'
  + '.ban-item{display:flex;align-items:center;gap:8px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}'
  + '@media(max-width:900px){.summary,.ov-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}'
  + '@media(max-width:640px){main{padding:16px 12px 24px}section{padding:16px;margin-bottom:16px}.head{padding:10px 12px}}'
  + '@media(max-width:480px){.summary,.ov-grid{grid-template-columns:1fr}}'
  + '</style></head><body>'
  + '<header><div class="head"><div class="brand"><div class="mark"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg></div><div><h1>服务器监控</h1><div class="meta">HostSailor · 185.82.202.123</div></div></div>'
  + '<span class="meta" id="updated"></span><span class="sp"></span>'
  + '<button class="primary" id="refresh">刷新</button><button class="ghost" id="logout">退出</button></div></header>'
  + '<main>'
  + '<section aria-label="健康摘要"><div class="summary" id="summary"></div></section>'
  + '<section><h2><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 19a9 9 0 1 1 16 0"/><path d="M12 13l3.5-3.5"/><circle cx="12" cy="13" r="1" fill="currentColor" stroke="none"/></svg>系统概览</h2><div class="ov-grid" id="overview"></div></section>'
  + '<section><h2><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/></svg>服务</h2><div id="services"></div></section>'
  + '<section><h2><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="5" cy="12" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="19" cy="18" r="2"/><path d="M6.8 10.8l10.4-3.6M6.8 13.2l10.4 3.6"/></svg>端口占用</h2><div id="ports"></div></section>'
  + '<section><h2><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>UFW 状态</h2><div id="ufw"></div></section>'
  + '<section><h2><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M5.5 5.5l13 13"/></svg>fail2ban</h2><div id="fail2ban"></div></section>'
  + '<p class="foot">数据每 30 秒自动刷新 · 采集自本机命令</p>'
  + '</main><div id="toast" role="status"></div>'
  + '<script>'
  + 'function el(t,x,c){var e=document.createElement(t);if(x!==undefined&&x!==null)e.textContent=x;if(c)e.className=c;return e}'
  + 'function fmtUp(s){s=Math.floor(s);var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);var o="";if(d>0)o+=d+"天";if(h>0||d>0)o+=h+"小时";o+=m+"分";return o}'
  + 'function fmtGB(b){return (b/1073741824).toFixed(1)+" GB"}'
  + 'function badge(x,cls){return el("span",x,"badge "+(cls||""))}'
  + 'function bar(frac){var b=el("div",null,"bar");var f=el("i");f.style.width=Math.max(0,Math.min(100,frac*100)).toFixed(1)+"%";if(frac>0.85)f.className="hot";b.appendChild(f);return b}'
  + 'function card(k,v,s,frac){var c=el("div",null,"card");c.appendChild(el("div",k,"k"));c.appendChild(el("div",v,"v"));if(s)c.appendChild(el("div",s,"s"));if(typeof frac==="number")c.appendChild(bar(frac));return c}'
  + 'function table(heads,rows){var w=el("div",null,"table-scroll");var t=el("table");var tr=el("tr");heads.forEach(function(h){tr.appendChild(el("th",h))});var th=el("thead");th.appendChild(tr);t.appendChild(th);'
  + 'var tb=el("tbody");rows.forEach(function(r){var row=el("tr");r.forEach(function(cell){var td=el("td");if(cell&&cell.nodeType){td.appendChild(cell)}else{td.textContent=(cell===null||cell===undefined)?"-":String(cell)}row.appendChild(td)});tb.appendChild(row)});t.appendChild(tb);w.appendChild(t);return w}'
  + 'function renderSummary(d){var s=document.getElementById("summary");s.textContent="";'
  + 'var dk=(d.services&&d.services.docker)||[];'
  + 'var up=dk.filter(function(c){return /^Up/.test(c.status||"")}).length;'
  + 'var ufOk=d.ufw&&d.ufw.available&&d.ufw.status==="active";'
  + 'var cur=0,tot=0;if(d.fail2ban&&d.fail2ban.available){d.fail2ban.jails.forEach(function(j){cur+=j.currentlyBanned||0;tot+=j.totalBanned||0})}'
  + 'var pub=0,loc=0;if(d.ports&&d.ports.tcp&&d.ports.tcp.available){d.ports.tcp.rows.forEach(function(r){if(r.scope==="public")pub++;else if(r.scope==="local")loc++})}'
  + 'var item=function(k,v,sub,cls){var b=el("div",null,"sum");b.appendChild(el("div",k,"k"));var vv=el("div",null,"v"+(cls?" "+cls:""));vv.textContent=v;b.appendChild(vv);if(sub)b.appendChild(el("div",sub,"s"));s.appendChild(b)};'
  + 'item("容器运行",up+" / "+dk.length,up===dk.length?"全部运行":"有 "+(dk.length-up)+" 个未运行",up===dk.length?"good":"warn");'
  + 'item("UFW",ufOk?"已启用":"未启用",ufOk?"默认拒绝入站":"请检查防火墙",ufOk?"good":"bad");'
  + 'item("fail2ban 封禁",String(cur),"累计 "+tot+" 个","");'
  + 'item("对外 TCP 端口",pub+" 个","仅本地 "+loc+" 个","")}'
  + 'function render(d){'
  + 'renderSummary(d);'
  + 'var up=document.getElementById("updated");up.textContent="更新于 "+new Date(d.generatedAt).toLocaleString();'
  + 'var ov=document.getElementById("overview");ov.textContent="";'
  + 'if(d.overview&&d.overview.available){'
  + 'var memUsed=d.overview.memTotalKB-d.overview.memAvailKB;'
  + 'ov.appendChild(card("运行时间",fmtUp(d.overview.uptimeSec)));'
  + 'ov.appendChild(card("负载 1/5/15 分钟",d.overview.load.join(" / ")));'
  + 'ov.appendChild(card("内存",(d.overview.memTotalKB/1048576).toFixed(2)+" GB","已用 "+(memUsed/1048576).toFixed(2)+" GB",memUsed/d.overview.memTotalKB));'
  + 'if(d.overview.disk){var dk=d.overview.disk;ov.appendChild(card("磁盘 /",fmtGB(dk.total),"可用 "+fmtGB(dk.avail),(dk.total-dk.avail)/dk.total))}'
  + '}else{ov.appendChild(el("div","系统概览不可用","err"))}'
  + 'var sv=document.getElementById("services");sv.textContent="";'
  + 'if(d.services&&d.services.dockerOk){sv.appendChild(el("h3","Docker 容器"));sv.appendChild(table(["容器","镜像","状态","端口"],d.services.docker.map(function(c){return [c.name,c.image,c.status,c.ports]})))}'
  + 'else{sv.appendChild(el("div","Docker 信息不可用","err"))}'
  + 'if(d.services&&d.services.systemdOk){sv.appendChild(el("h3","系统服务"));var wrap=el("div");d.services.systemd.forEach(function(s){var row=el("div",null,"svc");row.appendChild(el("span",s.unit,"unit"));row.appendChild(badge(s.active,s.active==="active"?"ok":"bad"));wrap.appendChild(row)});sv.appendChild(wrap)}'
  + 'else{sv.appendChild(el("div","系统服务信息不可用","err"))}'
  + 'var po=document.getElementById("ports");po.textContent="";'
  + 'function portTable(title,sec){po.appendChild(el("h3",title));if(!sec||!sec.available){po.appendChild(el("div","不可用","err"));return}'
  + 'po.appendChild(table(["协议","状态","本地地址","端口","进程","范围"],sec.rows.map(function(r){return [r.proto,r.state,r.local,r.port,r.process,r.scope==="public"?badge("对外","warn"):r.scope==="local"?badge("仅本地","ok"):badge("其他","")]})))}'
  + 'portTable("TCP 监听",d.ports.tcp);portTable("UDP 监听",d.ports.udp);'
  + 'var uf=document.getElementById("ufw");uf.textContent="";'
  + 'if(d.ufw&&d.ufw.available){'
  + 'var hd=el("div",null,"ufw-head");hd.appendChild(badge(d.ufw.status==="active"?"已启用":"未启用: "+d.ufw.status,d.ufw.status==="active"?"ok":"bad"));'
  + 'var tog=el("button",d.ufw.status==="active"?"禁用 UFW":"启用 UFW","ghost");'
  + 'tog.addEventListener("click",function(){var en=d.ufw.status!=="active";if(!en&&!confirm("确定禁用 UFW 吗？禁用后所有端口将直接暴露在公网。"))return;postApi("/api/ufw/toggle",{enable:en}).then(afterMut)});'
  + 'hd.appendChild(tog);uf.appendChild(hd);'
  + 'if(d.ufw.rules&&d.ufw.rules.length){uf.appendChild(el("h3","规则"));'
  + 'uf.appendChild(table(["编号","目标","动作","来源",""],d.ufw.rules.map(function(r){var del=el("button","删除","ghost small");del.addEventListener("click",function(){if(confirm("确定删除规则 #"+r.number+"（"+r.to+" "+r.action+" "+r.dir+"）吗？"))postApi("/api/ufw/delete",{number:r.number}).then(afterMut)});return [r.number,r.to+(r.v6?" (v6)":""),r.action+" "+r.dir,r.from,del]})));}'
  + 'else{uf.appendChild(el("div","无规则","note"))}'
  + 'uf.appendChild(el("h3","添加规则"));'
  + 'var af=el("div",null,"form-row");'
  + 'var aSel=el("select");[["allow","放行"],["deny","拒绝"]].forEach(function(o){var op=el("option",o[1]);op.value=o[0];aSel.appendChild(op)});af.appendChild(aSel);'
  + 'var pIn=el("input");pIn.type="number";pIn.min="1";pIn.max="65535";pIn.placeholder="端口";af.appendChild(pIn);'
  + 'var prSel=el("select");[["tcp","TCP"],["udp","UDP"]].forEach(function(o){var op=el("option",o[1]);op.value=o[0];prSel.appendChild(op)});af.appendChild(prSel);'
  + 'var fIn=el("input");fIn.type="text";fIn.placeholder="来源 IP/CIDR（可选）";fIn.className="wide";af.appendChild(fIn);'
  + 'var addBtn=el("button","添加规则","primary");'
  + 'addBtn.addEventListener("click",function(){var port=parseInt(pIn.value,10);postApi("/api/ufw/add",{action:aSel.value,port:port,proto:prSel.value,from:fIn.value.trim()}).then(afterMut)});'
  + 'af.appendChild(addBtn);uf.appendChild(af);'
  + 'var pre=el("pre");pre.textContent=d.ufw.raw;uf.appendChild(pre)}'
  + 'else{uf.appendChild(el("div","UFW 信息不可用","err"))}'
  + 'var fb=document.getElementById("fail2ban");fb.textContent="";'
  + 'if(d.fail2ban&&d.fail2ban.available){'
  + 'if(!d.fail2ban.jails.length){fb.appendChild(el("div","无 jail","note"))}else{'
  + 'var bf=el("div",null,"form-row");'
  + 'var jSel=el("select");d.fail2ban.jails.forEach(function(j){var op=el("option",j.jail);op.value=j.jail;jSel.appendChild(op)});bf.appendChild(jSel);'
  + 'var ipIn=el("input");ipIn.type="text";ipIn.placeholder="IP 地址";ipIn.className="wide";bf.appendChild(ipIn);'
  + 'var banBtn=el("button","封禁 IP","primary");'
  + 'banBtn.addEventListener("click",function(){postApi("/api/fail2ban/ban",{jail:jSel.value,ip:ipIn.value.trim()}).then(afterMut)});'
  + 'bf.appendChild(banBtn);fb.appendChild(bf);'
  + 'var w=el("div",null,"jails");'
  + 'd.fail2ban.jails.forEach(function(j){var box=el("div",null,"jail");box.appendChild(el("div",j.jail,"name"));'
  + 'var rows=[["当前封禁",j.currentlyBanned],["累计封禁",j.totalBanned]];'
  + 'rows.forEach(function(rw){var row=el("div",null,"row");row.appendChild(el("span",rw[0]));row.appendChild(el("span",(rw[1]===null||rw[1]===undefined)?"-":String(rw[1])));box.appendChild(row)});'
  + 'box.appendChild(el("h3","已封禁 IP"));'
  + 'if(j.bannedIps&&j.bannedIps.length){var bl=el("div",null,"ban-list");j.bannedIps.forEach(function(ip){var bi=el("div",null,"ban-item");bi.appendChild(el("span",ip));var ub=el("button","解封","ghost small");ub.addEventListener("click",function(){if(confirm("确定解封 "+ip+" 吗？"))postApi("/api/fail2ban/unban",{jail:j.jail,ip:ip}).then(afterMut)});bi.appendChild(ub);bl.appendChild(bi)});box.appendChild(bl)}'
  + 'else{box.appendChild(el("div","无","note"))}'
  + 'box.appendChild(el("h3","阈值"));'
  + 'var tf=el("div",null,"form-row");'
  + 'var mkIn=el("input");mkIn.type="number";mkIn.min="1";mkIn.max="100";mkIn.value=(j.maxretry===null||j.maxretry===undefined)?"":String(j.maxretry);mkIn.title="maxretry";tf.appendChild(mkIn);'
  + 'var ftIn=el("input");ftIn.type="number";ftIn.min="60";ftIn.max="86400";ftIn.value=(j.findtime===null||j.findtime===undefined)?"":String(j.findtime);ftIn.title="findtime";tf.appendChild(ftIn);'
  + 'var btIn=el("input");btIn.type="number";btIn.min="60";btIn.max="31536000";btIn.value=(j.bantime===null||j.bantime===undefined)?"":String(j.bantime);btIn.title="bantime";tf.appendChild(btIn);'
  + 'var svBtn=el("button","保存阈值","primary");'
  + 'svBtn.addEventListener("click",function(){var vals=[["maxretry",parseInt(mkIn.value,10)],["findtime",parseInt(ftIn.value,10)],["bantime",parseInt(btIn.value,10)]];var chain=Promise.resolve();var notes=[];vals.forEach(function(kv){chain=chain.then(function(){return postApi("/api/fail2ban/set",{jail:j.jail,key:kv[0],value:kv[1]})}).then(function(r){if(!r||!r.ok)notes.push(kv[0]+"失败："+((r&&r.error)||"未知错误"));else if(r.persisted===false)notes.push(kv[0]+"仅运行时生效，重启后失效")})});chain.then(function(){if(notes.length)showMsg("阈值已保存，但："+notes.join("；"),false);else showMsg("阈值已保存并持久化",true);load()})});'
  + 'tf.appendChild(svBtn);box.appendChild(tf);'
  + 'var rlBtn=el("button","重载 jail","ghost");'
  + 'rlBtn.addEventListener("click",function(){postApi("/api/fail2ban/reload",{jail:j.jail}).then(afterMut)});'
  + 'box.appendChild(rlBtn);'
  + 'w.appendChild(box)});fb.appendChild(w)}}'
  + 'else{fb.appendChild(el("div","fail2ban 信息不可用","err"))}'
  + '}'
  + 'function postApi(path,body){return fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}).then(function(r){if(r.status===401){location.reload();return null}return r.json()}).catch(function(){return {ok:false,error:"请求失败"}})}'
  + 'function showMsg(text,ok){var t=document.getElementById("toast");t.textContent=text;t.className="show"+(ok===false?" err":"");clearTimeout(t._h);t._h=setTimeout(function(){t.className=""},4000)}'
  + 'function afterMut(r){if(!r)return;if(r.ok){showMsg(r.message||"操作成功",true);if(r.status)render(r.status);else load()}else showMsg(r.error||"操作失败",false)}'
  + 'function load(){fetch("/api/status").then(function(r){if(r.status===401){location.reload();return null}return r.json()}).then(function(d){if(d&&d.ok)render(d)}).catch(function(){})}'
  + 'document.getElementById("refresh").addEventListener("click",load);'
  + 'document.getElementById("logout").addEventListener("click",function(){fetch("/api/logout",{method:"POST"}).then(function(){location.reload()})});'
  + 'load();setInterval(function(){var a=document.activeElement;if(a&&(a.tagName==="INPUT"||a.tagName==="SELECT"||a.tagName==="TEXTAREA"))return;load()},30000);'
  + '</script></body></html>';
