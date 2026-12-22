import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { join, extname } from 'node:path';
import { Pool } from 'pg';
import {
  randomBytes, pbkdf2Sync, timingSafeEqual
} from 'node:crypto';
import { URL } from 'node:url';

/*────────────────────────── config ──────────────────────────*/
const PORT = Number(process.env.PORT) || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-secret-change-me-now';
const COOKIE_NAME = 'capital_session';
const CSRF_COOKIE = 'capital_csrf';
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_DAYS || 7) * 24 * 60 * 60 * 1000;
const IS_PROD = process.env.NODE_ENV === 'production';
const PUBLIC_DIR = join(process.cwd(), 'public');

const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX = 10;

let pool;
const rateStore = new Map(); // ip -> { count, resetAt }

/*────────────────────────── database (PostgreSQL) ──────────────────────────*/
async function initDb() {
  if (!DATABASE_URL) {
    throw new Error('DATABASE_URL environment variable is required. Set it to your Render PostgreSQL connection string.');
  }

  pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: IS_PROD ? { rejectUnauthorized: false } : false
  });

  // Test connection
  await pool.query('SELECT 1');

  const fs = await import('node:fs');
  const schema = fs.readFileSync(join(process.cwd(), 'db', 'schema.sql'), 'utf8');

  // Run each statement individually (pg doesn't return multi-statement results nicely)
  // Strip inline comment lines (-- ...) and PRAGMA (SQLite-only) from each block
  const statements = schema
    .split(';')
    .map(s => s.trim())
    .map(s => s
      .split('\n')
      .filter(line => {
        const t = line.trim();
        return t.length === 0 || (!t.startsWith('--') && !t.startsWith('PRAGMA'));
      })
      .join('\n')
      .trim()
    )
    .filter(s => s.length > 0);

  for (const stmt of statements) {
    try {
      await pool.query(stmt);
    } catch (e) {
      // Ignore "already exists" errors for idempotent re-runs
      if (!e.message.includes('already exists') && !e.message.includes('relation "') && !e.message.includes('exists')) {
        console.warn('Schema warning:', e.message);
      }
    }
  }
}

async function query(sql, params = []) {
  const result = await pool.query(sql, params);
  return result.rows;
}

async function queryOne(sql, params = []) {
  const result = await pool.query(sql, params);
  return result.rows[0] || null;
}

async function endDb() {
  if (pool) await pool.end();
}

/*────────────────────────── security helpers ──────────────────────────*/
function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const key = pbkdf2Sync(password, salt, 100000, 64, 'sha256');
  return `${salt}$${key.toString('base64')}`;
}

function verifyPassword(password, stored) {
  const [salt, hashB64] = stored.split('$');
  if (!salt || !hashB64) return false;
  const key = pbkdf2Sync(password, salt, 100000, 64, 'sha256');
  return timingSafeEqual(Buffer.from(hashB64, 'base64'), key);
}

function generateCsrfToken() {
  return randomBytes(32).toString('hex');
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isStrongPassword(password) {
  return password.length >= 8;
}

function rateLimit(ip) {
  const now = Date.now();
  const entry = rateStore.get(ip);
  if (!entry || now > entry.resetAt) {
    rateStore.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return { allowed: true, remaining: RATE_LIMIT_MAX - 1 };
  }
  entry.count++;
  return { allowed: entry.count <= RATE_LIMIT_MAX, remaining: Math.max(0, RATE_LIMIT_MAX - entry.count) };
}

/*────────────────────────── session helpers ──────────────────────────*/
async function createSession(userId, res) {
  // session fixation: delete any existing sessions for this user first
  await query('DELETE FROM sessions WHERE user_id = $1', [userId]);

  const id = randomBytes(32).toString('hex');
  const csrfToken = generateCsrfToken();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  await query(
    'INSERT INTO sessions (id, user_id, csrf_token, expires_at) VALUES ($1, $2, $3, $4)',
    [id, userId, csrfToken, expiresAt]
  );

  const cookieOpts = `HttpOnly; Path=/; SameSite=Lax; Expires=${new Date(expiresAt).toUTCString()}${IS_PROD ? '; Secure' : ''}`;
  res.setHeader('Set-Cookie', [
    `${COOKIE_NAME}=${id}; ${cookieOpts}`,
    `${CSRF_COOKIE}=${csrfToken}; Path=/; SameSite=Lax${IS_PROD ? '; Secure' : ''}`
  ]);
  return { id, csrfToken, expiresAt };
}

async function getSession(sessionId) {
  return await queryOne(
    `SELECT s.id, s.user_id, s.csrf_token, s.expires_at, u.email, u.name
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id = $1 AND s.expires_at > $2`,
    [sessionId, new Date().toISOString()]
  );
}

async function deleteSession(sessionId) {
  await query('DELETE FROM sessions WHERE id = $1', [sessionId]);
}

async function cleanupSessions() {
  await query('DELETE FROM sessions WHERE expires_at <= $1', [new Date().toISOString()]);
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1);
    cookies[k] = v;
  }
  return cookies;
}

function clearSessionCookie(res) {
  const past = 'Thu, 01 Jan 1970 00:00:00 GMT';
  res.setHeader('Set-Cookie', [
    `${COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Expires=${past}`,
    `${CSRF_COOKIE}=; Path=/; SameSite=Lax; Expires=${past}`
  ]);
}

/*────────────────────────── request helpers ──────────────────────────*/
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseBody(raw) {
  try {
    return JSON.parse(raw && raw.length ? raw.toString() : '{}');
  } catch (e) {
    return {};
  }
}

function json(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders
  });
  res.end(body);
}

function badRequest(res, msg) {
  json(res, 400, { error: msg });
}

function unauthorized(res) {
  json(res, 401, { error: 'Unauthorized' });
}

function notFound(res) {
  json(res, 404, { error: 'Not found' });
}

function escapeHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/*────────────────────────── security headers ──────────────────────────*/
function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; connect-src 'self';"
  );
}

/*────────────────────────── auth middleware ──────────────────────────*/
async function requireAuth(req) {
  const cookies = parseCookies(req.headers.cookie);
  const sessionId = cookies[COOKIE_NAME];
  if (!sessionId) return null;
  const session = await getSession(sessionId);
  if (!session) return null;
  await query(
    'UPDATE sessions SET expires_at = $1 WHERE id = $2',
    [new Date(Date.now() + SESSION_TTL_MS).toISOString(), sessionId]
  );
  return { id: session.user_id, email: session.email, name: session.name, csrfToken: session.csrf_token };
}

function requireCsrf(req, session) {
  const token = req.headers['x-csrf-token'];
  if (!token || token !== session.csrfToken) {
    return { ok: false, status: 403, message: 'Invalid or missing CSRF token' };
  }
  return { ok: true };
}

/*────────────────────────── routes ──────────────────────────*/
const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function handleApi(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const path = url.pathname;
  const method = req.method;
  const ip = req.socket.remoteAddress || 'unknown';

  setSecurityHeaders(res);

  const isAuthEndpoint = path.startsWith('/api/auth/');
  if (isAuthEndpoint && STATE_CHANGING.has(method)) {
    const rl = rateLimit(ip);
    res.setHeader('X-RateLimit-Limit', RATE_LIMIT_MAX);
    res.setHeader('X-RateLimit-Remaining', rl.remaining);
    if (!rl.allowed) {
      return json(res, 429, { error: 'Too many requests. Try again later.' });
    }
  }

  const session = await requireAuth(req);

  /*──── auth (no session required) ────*/
  if (path === '/api/auth/register' && method === 'POST') {
    const raw = await readBody(req);
    const { email, password, name } = parseBody(raw);
    if (!email || !password) return badRequest(res, 'Email and password required');
    if (!isValidEmail(email)) return badRequest(res, 'Invalid email format');
    if (!isStrongPassword(password)) return badRequest(res, 'Password must be at least 8 characters');
    if (name && name.length > 100) return badRequest(res, 'Name too long');

    const existing = await queryOne('SELECT id FROM users WHERE email = $1', [email]);
    if (existing) return badRequest(res, 'Email already registered');

    const hash = hashPassword(password);
    const created = await queryOne(
      'INSERT INTO users (email, password_hash, name) VALUES ($1, $2, $3) RETURNING id, email, name',
      [email, hash, name || null]
    );
    await createSession(created.id, res);
    return json(res, 201, { user: { id: created.id, email: created.email, name: created.name } });
  }

  if (path === '/api/auth/login' && method === 'POST') {
    const raw = await readBody(req);
    const { email, password } = parseBody(raw);
    if (!email || !password) return badRequest(res, 'Email and password required');

    const user = await queryOne('SELECT * FROM users WHERE email = $1', [email]);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return unauthorized(res);
    }
    await createSession(user.id, res);
    return json(res, 200, { user: { id: user.id, email: user.email, name: user.name } });
  }

  if (path === '/api/auth/logout' && method === 'POST') {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[COOKIE_NAME]) await deleteSession(cookies[COOKIE_NAME]);
    clearSessionCookie(res);
    return json(res, 200, { ok: true });
  }

  if (path === '/api/auth/me' && method === 'GET') {
    if (!session) return unauthorized(res);
    return json(res, 200, { user: { id: session.id, email: session.email, name: session.name } });
  }

  if (path === '/api/health' && method === 'GET') {
    return json(res, 200, { status: 'ok', service: 'capital-support', db: 'postgresql' });
  }

  /*──── require auth for everything below ────*/
  if (!session) return unauthorized(res);

  if (STATE_CHANGING.has(method)) {
    const csrf = requireCsrf(req, session);
    if (!csrf.ok) return json(res, csrf.status, { error: csrf.message });
  }

  /*──── customers ────*/
  if (path === '/api/customers' && method === 'GET') {
    const rows = await query(
      'SELECT * FROM customers WHERE user_id = $1 ORDER BY created_at DESC',
      [session.id]
    );
    return json(res, 200, rows);
  }

  if (path === '/api/customers' && method === 'POST') {
    const raw = await readBody(req);
    const { name, phone, address, notes } = parseBody(raw);
    if (!name || !name.trim()) return badRequest(res, 'Name is required');
    if (name.trim().length > 100) return badRequest(res, 'Name too long');
    if (phone && phone.length > 20) return badRequest(res, 'Phone too long');
    if (address && address.length > 200) return badRequest(res, 'Address too long');
    if (notes && notes.length > 1000) return badRequest(res, 'Notes too long');

    const c = await queryOne(
      'INSERT INTO customers (user_id, name, phone, address, notes) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [session.id, name.trim(), phone ? phone.trim() : null, address ? address.trim() : null, notes ? notes.trim() : null]
    );
    return json(res, 201, c);
  }

  const custMatch = path.match(/^\/api\/customers\/(\d+)$/);
  if (custMatch) {
    const id = Number(custMatch[1]);
    if (method === 'GET') {
      const row = await queryOne('SELECT * FROM customers WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!row) return notFound(res);
      return json(res, 200, row);
    }
    if (method === 'PUT') {
      const raw = await readBody(req);
      const { name, phone, address, notes } = parseBody(raw);
      const exists = await queryOne('SELECT id FROM customers WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!exists) return notFound(res);
      if (name !== undefined && (!name || !name.trim())) return badRequest(res, 'Name is required');
      await query(
        'UPDATE customers SET name=COALESCE($1,name), phone=COALESCE($2,phone), address=COALESCE($3,address), notes=COALESCE($4,notes) WHERE id=$5 AND user_id=$6',
        [name ? name.trim() : null, phone !== undefined ? (phone ? phone.trim() : null) : null, address !== undefined ? (address ? address.trim() : null) : null, notes !== undefined ? (notes ? notes.trim() : null) : null, id, session.id]
      );
      const row = await queryOne('SELECT * FROM customers WHERE id = $1 AND user_id = $2', [id, session.id]);
      return json(res, 200, row);
    }
    if (method === 'DELETE') {
      const exists = await queryOne('SELECT id FROM customers WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!exists) return notFound(res);
      await query('DELETE FROM customers WHERE id = $1 AND user_id = $2', [id, session.id]);
      return json(res, 200, { detail: 'Customer deleted' });
    }
  }

  /*──── loans ────*/
  if (path === '/api/loans' && method === 'GET') {
    const rows = await query(
      'SELECT l.*, c.name AS customer_name FROM loans l JOIN customers c ON c.id = l.customer_id WHERE l.user_id = $1 ORDER BY l.created_at DESC',
      [session.id]
    );
    return json(res, 200, rows);
  }

  if (path === '/api/loans' && method === 'POST') {
    const raw = await readBody(req);
    const { customer_id, amount, interest_rate, term_months } = parseBody(raw);
    if (!customer_id) return badRequest(res, 'Customer is required');
    const amt = Number(amount);
    if (!amt || amt <= 0) return badRequest(res, 'Amount must be greater than 0');
    const rate = Number(interest_rate || 0);
    if (rate < 0 || rate > 100) return badRequest(res, 'Interest rate must be between 0 and 100');
    const term = Number(term_months || 12);
    if (!term || term < 1 || term > 360) return badRequest(res, 'Term must be between 1 and 360 months');

    const cust = await queryOne('SELECT id FROM customers WHERE id = $1 AND user_id = $2', [customer_id, session.id]);
    if (!cust) return notFound(res);

    const loan = await queryOne(
      'INSERT INTO loans (user_id, customer_id, amount, interest_rate, term_months, principal_remaining) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *',
      [session.id, customer_id, amt, rate, term, amt]
    );
    return json(res, 201, loan);
  }

  const loanMatch = path.match(/^\/api\/loans\/(\d+)$/);
  if (loanMatch) {
    const id = Number(loanMatch[1]);
    if (method === 'GET') {
      const row = await queryOne('SELECT * FROM loans WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!row) return notFound(res);
      return json(res, 200, row);
    }
    if (method === 'PUT') {
      const raw = await readBody(req);
      const { amount, interest_rate, term_months, is_closed } = parseBody(raw);
      const exists = await queryOne('SELECT id FROM loans WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!exists) return notFound(res);
      await query(
        'UPDATE loans SET amount=COALESCE($1,amount), interest_rate=COALESCE($2,interest_rate), term_months=COALESCE($3,term_months), is_closed=COALESCE($4,is_closed) WHERE id=$5 AND user_id=$6',
        [amount !== undefined ? Number(amount) : null, interest_rate !== undefined ? Number(interest_rate) : null, term_months !== undefined ? Number(term_months) : null, is_closed !== undefined ? Boolean(is_closed) : null, id, session.id]
      );
      const row = await queryOne('SELECT * FROM loans WHERE id = $1 AND user_id = $2', [id, session.id]);
      return json(res, 200, row);
    }
    if (method === 'DELETE') {
      const exists = await queryOne('SELECT id FROM loans WHERE id = $1 AND user_id = $2', [id, session.id]);
      if (!exists) return notFound(res);
      await query('DELETE FROM loans WHERE id = $1 AND user_id = $2', [id, session.id]);
      return json(res, 200, { detail: 'Loan deleted' });
    }
  }

  /*──── payments ────*/
  if (path === '/api/payments' && method === 'GET') {
    const loanId = url.searchParams.get('loan_id');
    let rows;
    if (loanId) {
      rows = await query(
        'SELECT * FROM payments WHERE loan_id = $1 AND (SELECT user_id FROM loans WHERE id = $2) = $3 ORDER BY payment_date DESC',
        [loanId, loanId, session.id]
      );
    } else {
      rows = await query(
        'SELECT p.*, l.customer_id FROM payments p JOIN loans l ON l.id = p.loan_id WHERE l.user_id = $1 ORDER BY p.payment_date DESC',
        [session.id]
      );
    }
    return json(res, 200, rows);
  }

  if (path === '/api/payments' && method === 'POST') {
    const raw = await readBody(req);
    const { loan_id, amount, payment_date } = parseBody(raw);
    if (!loan_id) return badRequest(res, 'Loan is required');
    const payAmt = Number(amount);
    if (!payAmt || payAmt <= 0) return badRequest(res, 'Amount must be greater than 0');

    const loan = await queryOne('SELECT * FROM loans WHERE id = $1 AND user_id = $2', [loan_id, session.id]);
    if (!loan) return notFound(res);

    const interestPortion = 0;
    const principalPortion = payAmt;
    const newRemaining = Math.max(0, loan.principal_remaining - payAmt);
    const newTotalPaid = loan.total_paid + payAmt;
    const newPaymentsMade = loan.payments_made + 1;
    const isClosed = newRemaining <= 0;

    await query(
      'INSERT INTO payments (loan_id, amount, interest_portion, principal_portion, payment_date) VALUES ($1,$2,$3,$4,$5)',
      [loan_id, payAmt, interestPortion, principalPortion, payment_date || new Date().toISOString().slice(0, 10)]
    );
    await query(
      'UPDATE loans SET principal_remaining = $1, total_paid = $2, payments_made = $3, is_closed = $4 WHERE id = $5 AND user_id = $6',
      [newRemaining, newTotalPaid, newPaymentsMade, isClosed, loan_id, session.id]
    );
    return json(res, 201, { ok: true, remaining: newRemaining });
  }

  const payMatch = path.match(/^\/api\/payments\/(\d+)$/);
  if (payMatch) {
    const id = Number(payMatch[1]);
    if (method === 'DELETE') {
      const row = await queryOne(
        'SELECT p.id FROM payments p JOIN loans l ON l.id = p.loan_id WHERE p.id = $1 AND l.user_id = $2',
        [id, session.id]
      );
      if (!row) return notFound(res);
      await query('DELETE FROM payments WHERE id = $1', [id]);
      return json(res, 200, { detail: 'Payment deleted' });
    }
  }

  /*──── dashboard ────*/
  if (path === '/api/dashboard' && method === 'GET') {
    const customerCount = await queryOne('SELECT COUNT(*) AS c FROM customers WHERE user_id = $1', [session.id]);
    const loanCount = await queryOne('SELECT COUNT(*) AS c FROM loans WHERE user_id = $1', [session.id]);
    const activeLoans = await queryOne("SELECT COUNT(*) AS c FROM loans WHERE user_id = $1 AND is_closed = FALSE", [session.id]);
    const totalOutstanding = await queryOne("SELECT COALESCE(SUM(principal_remaining),0) AS s FROM loans WHERE user_id = $1", [session.id]);
    const totalPaid = await queryOne("SELECT COALESCE(SUM(total_paid),0) AS s FROM loans WHERE user_id = $1", [session.id]);

    return json(res, 200, {
      customers: Number(customerCount?.c || 0),
      loans: Number(loanCount?.c || 0),
      active_loans: Number(activeLoans?.c || 0),
      total_outstanding: Number(totalOutstanding?.s || 0),
      total_paid: Number(totalPaid?.s || 0)
    });
  }

  return notFound(res);
}

/*────────────────────────── static files ──────────────────────────*/
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

async function serveStatic(req, res) {
  const url = new URL(req.url, 'http://localhost');
  let filePath = join(PUBLIC_DIR, url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
  filePath = filePath.replace(/\/+$/, '') || join(PUBLIC_DIR, 'index.html');
  try {
    const st = await stat(filePath);
    if (st.isDirectory()) filePath = join(filePath, 'index.html');
    const ext = extname(filePath).toLowerCase();
    const content = await readFile(filePath);
    res.writeHead(200, {
      'Content-Type': mime[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff'
    });
    res.end(content);
  } catch (e) {
    notFound(res);
  }
}

/*────────────────────────── server ──────────────────────────*/
const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res);
    } else {
      await serveStatic(req, res);
    }
  } catch (err) {
    console.error('Request error:', err.message);
    if (!res.writableEnded) {
      setSecurityHeaders(res);
      json(res, 500, { error: 'Internal server error' });
    }
  }
});

initDb()
  .then(() => cleanupSessions())
  .then(() => {
    server.listen(PORT, '0.0.0.0', () => {
      console.log(`Capital Support v2 listening on 0.0.0.0:${PORT} (PostgreSQL)`);
    });
  })
  .catch((err) => {
    console.error('Failed to start:', err.message);
    process.exit(1);
  });

process.on('SIGTERM', async () => {
  console.log('SIGTERM received, shutting down...');
  await endDb();
  server.close(() => process.exit(0));
});
