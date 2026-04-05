const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function loadEnv(filePath) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const idx = t.indexOf('=');
    if (idx === -1) continue;
    const key = t.slice(0, idx).trim();
    const val = t.slice(idx + 1).trim();
    if (!(key in process.env)) process.env[key] = val;
  }
}

loadEnv(path.join(__dirname, '.env'));

const HOST = process.env.HOST || '127.0.0.1';
const PORT = process.env.PORT ? Number(process.env.PORT) : 3000;
const DATA_DIR = path.join(__dirname, 'data');
const SQLITE_FILE = process.env.SQLITE_FILE || path.join(DATA_DIR, 'secure.db');
const LEGACY_JSON_FILE = path.join(DATA_DIR, 'secure-db.json');
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || 1000 * 60 * 60 * 24 * 7);
const RESET_CODE_TTL_MS = Number(process.env.RESET_CODE_TTL_MS || 1000 * 60 * 10);
const SESSION_SECRET = process.env.SESSION_SECRET || 'change-me-in-env';
const ADMIN_DEFAULT_PASSWORD = process.env.ADMIN_PASSWORD || 'ChangeMe.Admin.12345';
const RESET_CODE_DEMO_MODE = String(process.env.RESET_CODE_DEMO_MODE || 'false') === 'true';

const sessions = new Map();
const resetCodes = new Map();
const rateBucket = new Map();

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

/** @type {import('sql.js').Database | null} */
let db = null;
let inTransaction = false;

function saveDb() {
  if (!db) return;
  const data = db.export();
  fs.mkdirSync(path.dirname(SQLITE_FILE), { recursive: true });
  fs.writeFileSync(SQLITE_FILE, Buffer.from(data));
}

function persistIfNeeded() {
  if (!inTransaction) saveDb();
}

function runSql(sql, params = []) {
  if (params.length) db.run(sql, params);
  else db.run(sql);
  persistIfNeeded();
}

function getRow(sql, params = []) {
  const stmt = db.prepare(sql);
  if (params.length) stmt.bind(params);
  let row = null;
  if (stmt.step()) row = stmt.getAsObject();
  stmt.free();
  return row;
}

function allRows(sql, params = []) {
  const stmt = db.prepare(sql);
  if (params.length) stmt.bind(params);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

function transaction(fn) {
  db.run('BEGIN TRANSACTION');
  inTransaction = true;
  try {
    fn();
    db.run('COMMIT');
  } catch (e) {
    try {
      db.run('ROLLBACK');
    } catch (_) {}
    throw e;
  } finally {
    inTransaction = false;
    saveDb();
  }
}

function nowIso() {
  return new Date().toISOString();
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const value = crypto.scryptSync(password, salt, 64).toString('hex');
  return { value, salt };
}

function verifyPassword(password, salt, expectedHash) {
  const test = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(test, 'hex'), Buffer.from(expectedHash, 'hex'));
}

function sanitizeUser(user) {
  const { password_hash, salt, ...safeUser } = user;
  return safeUser;
}

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk.toString('utf8');
      if (raw.length > 1_000_000) reject(new Error('Payload too large'));
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  header.split(';').forEach(part => {
    const [k, ...rest] = part.trim().split('=');
    if (!k) return;
    cookies[k] = decodeURIComponent(rest.join('='));
  });
  return cookies;
}

function getClientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  if (typeof xf === 'string' && xf.length > 0) return xf.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function checkRateLimit(key, maxHits, windowMs) {
  const now = Date.now();
  const list = (rateBucket.get(key) || []).filter(ts => now - ts < windowMs);
  if (list.length >= maxHits) {
    rateBucket.set(key, list);
    return false;
  }
  list.push(now);
  rateBucket.set(key, list);
  return true;
}

function signSid(sid) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(sid).digest('hex');
}

function createSession(username) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { username, expiresAt: Date.now() + SESSION_TTL_MS });
  return `${sid}.${signSid(sid)}`;
}

function verifySignedSid(raw) {
  if (!raw || !raw.includes('.')) return null;
  const [sid, sig] = raw.split('.');
  const expected = signSid(sid);
  if (sig !== expected) return null;
  return sid;
}

function getSessionUser(req) {
  const raw = parseCookies(req).sid;
  const sid = verifySignedSid(raw);
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s) return null;
  if (s.expiresAt < Date.now()) {
    sessions.delete(sid);
    return null;
  }
  s.expiresAt = Date.now() + SESSION_TTL_MS;
  return s.username;
}

function sendJson(res, status, data, cookieHeader) {
  const headers = { 'Content-Type': 'application/json; charset=utf-8' };
  if (cookieHeader) headers['Set-Cookie'] = cookieHeader;
  res.writeHead(status, headers);
  res.end(JSON.stringify(data));
}

function notFound(res) {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

function fileContentType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.html') return 'text/html; charset=utf-8';
  if (ext === '.css') return 'text/css; charset=utf-8';
  if (ext === '.js') return 'application/javascript; charset=utf-8';
  if (ext === '.json') return 'application/json; charset=utf-8';
  if (ext === '.png') return 'image/png';
  if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
  if (ext === '.svg') return 'image/svg+xml';
  return 'application/octet-stream';
}

function serveStatic(req, res) {
  const reqPath = decodeURIComponent((req.url || '/').split('?')[0]);
  const safePath = reqPath === '/' ? '/index.html' : reqPath;
  const filePath = path.join(__dirname, safePath);
  if (!filePath.startsWith(__dirname)) return notFound(res);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) return notFound(res);
  res.writeHead(200, { 'Content-Type': fileContentType(filePath) });
  fs.createReadStream(filePath).pipe(res);
}

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      username TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      role TEXT NOT NULL,
      discount REAL NOT NULL DEFAULT 0,
      email TEXT NOT NULL,
      region TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '',
      reg_date TEXT NOT NULL,
      last_login TEXT,
      kp_count INTEGER NOT NULL DEFAULT 0,
      orders_count INTEGER NOT NULL DEFAULT 0,
      level_type TEXT NOT NULL DEFAULT 'auto',
      fixed_level_index INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      payload TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY(username) REFERENCES users(username)
    );
    CREATE TABLE IF NOT EXISTS app_config (
      key TEXT PRIMARY KEY,
      value TEXT
    );
  `);
}

function dbGetUser(username) {
  return getRow(
    `
    SELECT
      username, password_hash, salt, role, discount, email, region, phone,
      reg_date AS regDate, last_login AS lastLogin, kp_count AS kpCount, orders_count AS ordersCount,
      level_type AS levelType, fixed_level_index AS fixedLevelIndex
    FROM users
    WHERE username = ?
  `,
    [username]
  );
}

function dbGetAllUsers() {
  return allRows(
    `
    SELECT
      username, password_hash, salt, role, discount, email, region, phone,
      reg_date AS regDate, last_login AS lastLogin, kp_count AS kpCount, orders_count AS ordersCount,
      level_type AS levelType, fixed_level_index AS fixedLevelIndex
    FROM users
  `,
    []
  );
}

function dbGetOrderHistoryMap(username) {
  const rows = username
    ? allRows('SELECT username, payload FROM orders WHERE username = ? ORDER BY id ASC', [username])
    : allRows('SELECT username, payload FROM orders ORDER BY id ASC', []);
  const map = {};
  for (const r of rows) {
    if (!map[r.username]) map[r.username] = [];
    try {
      map[r.username].push(JSON.parse(r.payload));
    } catch {
      map[r.username].push({});
    }
  }
  return map;
}

function dbGetLevelConfig() {
  const row = getRow('SELECT value FROM app_config WHERE key = ?', ['levelConfig']);
  if (!row || !row.value) return null;
  try {
    return JSON.parse(row.value);
  } catch {
    return null;
  }
}

function dbSetLevelConfig(levelConfig) {
  runSql(
    `
    INSERT INTO app_config(key, value)
    VALUES('levelConfig', ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `,
    [JSON.stringify(levelConfig)]
  );
}

function ensureAdminUser() {
  const hasAdmin = getRow('SELECT username FROM users WHERE role = ? LIMIT 1', ['admin']);
  if (hasAdmin) return;
  const p = hashPassword(ADMIN_DEFAULT_PASSWORD);
  runSql(
    `
    INSERT INTO users(
      username, password_hash, salt, role, discount, email, region, phone, reg_date,
      last_login, kp_count, orders_count, level_type, fixed_level_index
    ) VALUES (?, ?, ?, 'admin', 0, ?, '', '', ?, NULL, 0, 0, 'fixed', 0)
  `,
    ['Zivex.Admin', p.value, p.salt, 'admin@zivex.ru', nowIso()]
  );
}

function migrateLegacyJsonIfNeeded() {
  const countRow = getRow('SELECT COUNT(*) AS c FROM users', []);
  const hasUsers = countRow && Number(countRow.c) > 0;
  if (hasUsers || !fs.existsSync(LEGACY_JSON_FILE)) return;
  const raw = JSON.parse(fs.readFileSync(LEGACY_JSON_FILE, 'utf8'));
  transaction(() => {
    for (const u of raw.users || []) {
      const username = u.username;
      const email = u.email || u.username || '';
      const role = u.role || 'dealer';
      const discount = Number(u.discount || 0);
      let passwordHash = u.passwordHash;
      let salt = u.salt;
      if (!passwordHash || !salt) {
        const hp = hashPassword(String(u.password || 'TempPass#12345'));
        passwordHash = hp.value;
        salt = hp.salt;
      }
      runSql(
        `
        INSERT INTO users(
          username, password_hash, salt, role, discount, email, region, phone, reg_date,
          last_login, kp_count, orders_count, level_type, fixed_level_index
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
        [
          username,
          passwordHash,
          salt,
          role,
          discount,
          email,
          u.region || '',
          u.phone || '',
          u.regDate || nowIso(),
          u.lastLogin || null,
          Number(u.kpCount || 0),
          Number(u.ordersCount || 0),
          u.levelType || 'auto',
          Number(u.fixedLevelIndex || 0)
        ]
      );
    }
    const oh = raw.orderHistory || {};
    for (const [username, list] of Object.entries(oh)) {
      if (!Array.isArray(list)) continue;
      for (const order of list) {
        runSql('INSERT INTO orders(username, payload, created_at) VALUES (?, ?, ?)', [username, JSON.stringify(order), nowIso()]);
      }
    }
    if (Array.isArray(raw.levelConfig)) {
      runSql(
        `
        INSERT INTO app_config(key, value)
        VALUES('levelConfig', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
      `,
        [JSON.stringify(raw.levelConfig)]
      );
    }
  });
}

function requireAuth(res, sessionUser) {
  if (!sessionUser) {
    sendJson(res, 401, { error: 'Требуется вход' });
    return false;
  }
  return true;
}

function requireAdmin(res, sessionUser) {
  if (!requireAuth(res, sessionUser)) return false;
  if (sessionUser.role !== 'admin') {
    sendJson(res, 403, { error: 'Недостаточно прав' });
    return false;
  }
  return true;
}

async function handleApi(req, res) {
  const url = (req.url || '').split('?')[0];
  const method = req.method || 'GET';
  const sessionUsername = getSessionUser(req);
  const sessionUser = sessionUsername ? dbGetUser(sessionUsername) : null;
  const ip = getClientIp(req);

  if (url === '/api/auth/register' && method === 'POST') {
    if (!checkRateLimit(`register:${ip}`, 10, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'Слишком много попыток, попробуйте позже' });
    const body = await parseJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const region = String(body.region || '').trim();
    const phone = String(body.phone || '').trim();
    const password = String(body.password || '');
    if (!email || !region || !phone || !password) return sendJson(res, 400, { error: 'Заполните все поля' });
    if (!email.includes('@')) return sendJson(res, 400, { error: 'Введите корректный email' });
    if (password.length < 8) return sendJson(res, 400, { error: 'Пароль должен быть не короче 8 символов' });
    if (dbGetUser(email)) return sendJson(res, 409, { error: 'Пользователь уже существует' });
    const hashed = hashPassword(password);
    runSql(
      `
      INSERT INTO users(
        username, password_hash, salt, role, discount, email, region, phone, reg_date,
        last_login, kp_count, orders_count, level_type, fixed_level_index
      ) VALUES (?, ?, ?, 'dealer', 0, ?, ?, ?, ?, NULL, 0, 0, 'auto', 0)
    `,
      [email, hashed.value, hashed.salt, email, region, phone, nowIso()]
    );
    return sendJson(res, 200, { ok: true });
  }

  if (url === '/api/auth/login' && method === 'POST') {
    if (!checkRateLimit(`login:${ip}`, 8, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'Слишком много попыток входа, попробуйте позже' });
    const body = await parseJsonBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const user = dbGetUser(username);
    if (!user || !verifyPassword(password, user.salt, user.password_hash)) return sendJson(res, 401, { error: 'Неверный логин или пароль' });
    runSql('UPDATE users SET last_login = ? WHERE username = ?', [nowIso(), user.username]);
    const cookieValue = createSession(user.username);
    const cookie = `sid=${cookieValue}; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}; Path=/`;
    return sendJson(res, 200, { user: sanitizeUser(dbGetUser(user.username)) }, cookie);
  }

  if (url === '/api/auth/logout' && method === 'POST') {
    const raw = parseCookies(req).sid;
    const sid = verifySignedSid(raw);
    if (sid) sessions.delete(sid);
    return sendJson(res, 200, { ok: true }, 'sid=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/');
  }

  if (url === '/api/auth/me' && method === 'GET') {
    if (!sessionUser) return sendJson(res, 200, { user: null });
    return sendJson(res, 200, { user: sanitizeUser(sessionUser) });
  }

  if (url === '/api/auth/reset/request' && method === 'POST') {
    if (!checkRateLimit(`reset-request:${ip}`, 5, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'Слишком много запросов, попробуйте позже' });
    const body = await parseJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const user = dbGetUser(email);
    if (!user) return sendJson(res, 404, { error: 'Email не найден' });
    const code = String(Math.floor(100000 + Math.random() * 900000));
    resetCodes.set(email, { code, expiresAt: Date.now() + RESET_CODE_TTL_MS });
    return sendJson(res, 200, RESET_CODE_DEMO_MODE ? { ok: true, code } : { ok: true });
  }

  if (url === '/api/auth/reset/confirm' && method === 'POST') {
    if (!checkRateLimit(`reset-confirm:${ip}`, 8, 15 * 60 * 1000)) return sendJson(res, 429, { error: 'Слишком много попыток, попробуйте позже' });
    const body = await parseJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const code = String(body.code || '').trim();
    const newPassword = String(body.newPassword || '');
    const ticket = resetCodes.get(email);
    if (!ticket || ticket.code !== code || ticket.expiresAt < Date.now()) return sendJson(res, 400, { error: 'Неверный или просроченный код' });
    if (newPassword.length < 8) return sendJson(res, 400, { error: 'Пароль должен быть не короче 8 символов' });
    const user = dbGetUser(email);
    if (!user) return sendJson(res, 404, { error: 'Пользователь не найден' });
    const hashed = hashPassword(newPassword);
    runSql('UPDATE users SET password_hash = ?, salt = ? WHERE username = ?', [hashed.value, hashed.salt, user.username]);
    resetCodes.delete(email);
    return sendJson(res, 200, { ok: true });
  }

  if (url === '/api/dealer/state' && method === 'GET') {
    if (!requireAuth(res, sessionUser)) return;
    if (sessionUser.role === 'admin') {
      return sendJson(res, 200, {
        users: dbGetAllUsers().map(sanitizeUser),
        orderHistory: dbGetOrderHistoryMap(),
        levelConfig: dbGetLevelConfig()
      });
    }
    return sendJson(res, 200, {
      users: [sanitizeUser(sessionUser)],
      orderHistory: dbGetOrderHistoryMap(sessionUser.username),
      levelConfig: dbGetLevelConfig()
    });
  }

  if (url === '/api/dealer/state' && method === 'POST') {
    if (!requireAdmin(res, sessionUser)) return;
    const body = await parseJsonBody(req);

    if (Array.isArray(body.users)) {
      const byName = new Map(dbGetAllUsers().map(u => [u.username, u]));
      transaction(() => {
        for (const u of body.users) {
          const existing = byName.get(u.username);
          if (!existing) continue;
          runSql(
            `
            INSERT INTO users(
              username, password_hash, salt, role, discount, email, region, phone, reg_date, last_login,
              kp_count, orders_count, level_type, fixed_level_index
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
              role=excluded.role,
              discount=excluded.discount,
              email=excluded.email,
              region=excluded.region,
              phone=excluded.phone,
              last_login=excluded.last_login,
              kp_count=excluded.kp_count,
              orders_count=excluded.orders_count,
              level_type=excluded.level_type,
              fixed_level_index=excluded.fixed_level_index
          `,
            [
              u.username,
              existing.password_hash,
              existing.salt,
              u.role || existing.role,
              Number(u.discount || 0),
              u.email || existing.email,
              u.region || '',
              u.phone || '',
              u.regDate || existing.regDate || nowIso(),
              u.lastLogin || null,
              Number(u.kpCount || 0),
              Number(u.ordersCount || 0),
              u.levelType || 'auto',
              Number(u.fixedLevelIndex || 0)
            ]
          );
        }
      });
    }

    if (body.orderHistory && typeof body.orderHistory === 'object') {
      transaction(() => {
        runSql('DELETE FROM orders', []);
        for (const [username, list] of Object.entries(body.orderHistory)) {
          if (!Array.isArray(list)) continue;
          for (const order of list) {
            runSql('INSERT INTO orders(username, payload, created_at) VALUES (?, ?, ?)', [username, JSON.stringify(order), nowIso()]);
          }
        }
      });
    }

    if (Array.isArray(body.levelConfig)) dbSetLevelConfig(body.levelConfig);
    return sendJson(res, 200, { ok: true });
  }

  if (url === '/api/dealer/orders' && method === 'POST') {
    if (!requireAuth(res, sessionUser)) return;
    const body = await parseJsonBody(req);
    const order = body.order;
    if (!order || typeof order !== 'object') return sendJson(res, 400, { error: 'Некорректный заказ' });
    runSql('INSERT INTO orders(username, payload, created_at) VALUES (?, ?, ?)', [sessionUser.username, JSON.stringify(order), nowIso()]);
    runSql('UPDATE users SET orders_count = COALESCE(orders_count, 0) + 1 WHERE username = ?', [sessionUser.username]);
    return sendJson(res, 200, { ok: true });
  }

  return notFound(res);
}

async function main() {
  const initSqlJs = require('sql.js');
  const SQL = await initSqlJs();
  if (fs.existsSync(SQLITE_FILE)) {
    const buf = fs.readFileSync(SQLITE_FILE);
    db = new SQL.Database(buf);
  } else {
    db = new SQL.Database();
  }

  initDb();
  migrateLegacyJsonIfNeeded();
  ensureAdminUser();

  const server = http.createServer(async (req, res) => {
    try {
      if ((req.url || '').startsWith('/api/')) {
        await handleApi(req, res);
        return;
      }
      serveStatic(req, res);
    } catch (e) {
      sendJson(res, 500, { error: e.message || 'Server error' });
    }
  });

  server.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
