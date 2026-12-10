import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { pipeline } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { validateScrupleAddress } from './lib/bech32m.mjs';
import { ScrupleCli } from './lib/scruple-cli.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = fs.realpathSync(path.join(__dirname, 'public'));
const BECH32M_FILE = fs.realpathSync(path.join(__dirname, 'lib', 'bech32m.mjs'));

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

const HTML_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}

loadDotEnv(path.join(__dirname, '.env'));

const config = {
  port: Number(process.env.PORT || 3080),
  host: process.env.HOST || '127.0.0.1',
  network: (process.env.NETWORK || 'testnet').toLowerCase(),
  scrupleBin: process.env.SCRUPLE_BIN || 'scruple',
  scrupleRpc: process.env.SCRUPLE_RPC || '',
  scrupleDataDir: process.env.SCRUPLE_DATA_DIR || '/home/stephen/scruple/data',
  scrupleWallet: process.env.SCRUPLE_WALLET || '/home/stephen/scruple/faucet-wallet.json',
  scruplePassphrase: process.env.SCRUPLE_PASSPHRASE || '',
  dripAmountXsl: process.env.DRIP_AMOUNT_XSL || '1.0',
  cooldownSeconds: Number(process.env.COOLDOWN_SECONDS || 3600),
  powDifficulty: Math.max(0, Math.min(24, Number(process.env.POW_DIFFICULTY ?? 20))),
  challengeSecret: process.env.CHALLENGE_SECRET || crypto.randomBytes(32).toString('hex'),
  trustProxy: process.env.TRUST_PROXY === 'true',
  explorerUrl: process.env.EXPLORER_URL || '',
  dryRun: process.env.DRY_RUN === 'true',
  maxDripsPerHour: Number(process.env.MAX_DRIPS_PER_HOUR || 30),
  maxDripsPerDay: Number(process.env.MAX_DRIPS_PER_DAY || 200),
  maxQueue: Number(process.env.MAX_QUEUE || 5),
  statePath: process.env.STATE_PATH || path.join(__dirname, 'faucet-state.json'),
};

const STATE_PATH = config.statePath;

const cli = new ScrupleCli(config);

function toNullTimestampMap(raw) {
  const map = Object.create(null);
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) {
      if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
        map[k] = v;
      }
    }
  }
  return map;
}

// Persistent state for cooldowns and recent drips
function loadState() {
  try {
    if (fs.existsSync(STATE_PATH)) {
      const data = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
      return {
        addressCooldowns: toNullTimestampMap(data.addressCooldowns),
        ipCooldowns: toNullTimestampMap(data.ipCooldowns),
        recentDrips: Array.isArray(data.recentDrips) ? data.recentDrips : [],
        dripLog: Array.isArray(data.dripLog)
          ? data.dripLog.filter((ts) => typeof ts === 'number' && Number.isFinite(ts))
          : [],
      };
    }
  } catch {
    // Ignore corrupt state file and start fresh
  }
  return {
    addressCooldowns: Object.create(null),
    ipCooldowns: Object.create(null),
    recentDrips: [],
    dripLog: [],
  };
}

const state = loadState();
const usedChallenges = new Map(); // challenge -> expiresAtMs

function saveState() {
  const now = Date.now();
  const cutoff = now - config.cooldownSeconds * 1000;
  for (const [k, ts] of Object.entries(state.addressCooldowns)) {
    if (ts < cutoff) delete state.addressCooldowns[k];
  }
  for (const [k, ts] of Object.entries(state.ipCooldowns)) {
    if (ts < cutoff) delete state.ipCooldowns[k];
  }
  state.dripLog = state.dripLog.filter((ts) => ts > now - 86_400_000);
  const tmp = `${STATE_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, STATE_PATH);
}

// PoW challenge helpers
function signChallenge(challenge, difficulty, expiresAt) {
  return crypto
    .createHmac('sha256', config.challengeSecret)
    .update(`${challenge}:${difficulty}:${expiresAt}`)
    .digest('hex');
}

function hasLeadingZeroBits(buf, bits) {
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (buf[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = 0xff << (8 - remBits);
    if ((buf[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

function verifyPowChallenge(challenge, difficulty, expiresAt, sig, nonce) {
  if (config.powDifficulty === 0) return { ok: true };
  if (
    typeof challenge !== 'string' ||
    typeof sig !== 'string' ||
    nonce === undefined ||
    nonce === null
  ) {
    return { ok: false, error: 'Missing PoW challenge solution' };
  }
  if (!/^[0-9a-f]{32}$/.test(challenge) || !/^[0-9a-f]{64}$/.test(sig)) {
    return { ok: false, error: 'Malformed PoW challenge parameters' };
  }
  const validNonce =
    (typeof nonce === 'number' && Number.isSafeInteger(nonce) && nonce >= 0) ||
    (typeof nonce === 'string' && /^\d{1,20}$/.test(nonce));
  if (!validNonce) {
    return { ok: false, error: 'Invalid PoW nonce' };
  }

  const now = Date.now();
  for (const [c, exp] of usedChallenges.entries()) {
    if (exp < now) usedChallenges.delete(c);
  }
  if (usedChallenges.has(challenge)) {
    return { ok: false, error: 'Challenge already used; please request a new one' };
  }
  if (
    typeof expiresAt !== 'number' ||
    !Number.isFinite(expiresAt) ||
    expiresAt < now ||
    expiresAt > now + 300_000
  ) {
    return { ok: false, error: 'PoW challenge expired; please try again' };
  }
  if (typeof difficulty !== 'number' || difficulty !== config.powDifficulty) {
    return { ok: false, error: 'Invalid PoW difficulty' };
  }
  const expectedSig = signChallenge(challenge, difficulty, expiresAt);
  const sigBuf = Buffer.from(sig, 'hex');
  const expBuf = Buffer.from(expectedSig, 'hex');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return { ok: false, error: 'Invalid PoW challenge signature' };
  }
  const hash = crypto.createHash('sha256').update(`${challenge}:${nonce}`).digest();
  if (!hasLeadingZeroBits(hash, difficulty)) {
    return { ok: false, error: 'PoW solution does not meet difficulty target' };
  }
  if (usedChallenges.size >= 10_000) {
    const oldest = usedChallenges.keys().next().value;
    if (oldest !== undefined) usedChallenges.delete(oldest);
  }
  usedChallenges.set(challenge, expiresAt);
  return { ok: true };
}

// Cached node status (10s TTL)
let cachedStatus = null;
let cachedAt = 0;
async function getFaucetStatus(force = false) {
  const now = Date.now();
  if (!force && cachedStatus && now - cachedAt < 10_000) {
    return cachedStatus;
  }
  const [info, balance] = await Promise.all([cli.getInfo(), cli.getBalance()]);
  cachedStatus = {
    network: config.network,
    dripAmountXsl: config.dripAmountXsl,
    cooldownSeconds: config.cooldownSeconds,
    powDifficulty: config.powDifficulty,
    explorerUrl: config.explorerUrl,
    dryRun: config.dryRun,
    node: info,
    balance,
    recentDrips: state.recentDrips.slice(0, 15),
  };
  cachedAt = now;
  return cachedStatus;
}

function normalizeIp(raw) {
  if (typeof raw !== 'string') return '';
  let candidate = raw.trim();
  if (!candidate || candidate.length > 64) return '';
  // Strip optional zone index on link-local IPv6 (e.g. fe80::1%eth0)
  const pct = candidate.indexOf('%');
  if (pct !== -1) candidate = candidate.slice(0, pct);
  if (/^::ffff:/i.test(candidate)) {
    const v4 = candidate.slice(7);
    if (net.isIP(v4) === 4) return v4;
  }
  return net.isIP(candidate) !== 0 ? candidate.toLowerCase() : '';
}

function getClientIp(req) {
  let ip = normalizeIp(req.socket.remoteAddress || '');
  if (config.trustProxy) {
    // Use the right-most valid IP entry: the one appended by our own reverse proxy.
    // Left-most entries are client-controlled and trivially spoofable.
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.length <= 512 && xff.trim()) {
      const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length) {
        const forwardedIp = normalizeIp(parts[parts.length - 1]);
        if (forwardedIp) ip = forwardedIp;
      }
    }
  }
  return ipRateKey(ip || 'unknown');
}

// Group IPv6 clients by /64 so address rotation within a prefix doesn't bypass cooldowns.
function ipRateKey(ip) {
  if (net.isIP(ip) !== 6) return ip;
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  // Handle IPv4-embedded IPv6 tail like 64:ff9b::192.0.2.1 (counts as 2 16-bit groups)
  const lastGroup = t[t.length - 1] || h[h.length - 1] || '';
  const extraV4Groups = lastGroup.includes('.') ? 1 : 0;
  const fillCount = Math.max(0, 8 - h.length - t.length - extraV4Groups);
  const full = [...h, ...Array(fillCount).fill('0'), ...t];
  return `${full.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

let pendingSends = 0;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function readJsonBody(req, maxBytes = 16_384) {
  return new Promise((resolve, reject) => {
    const ct = String(req.headers['content-type'] || '').toLowerCase();
    if (!ct.includes('application/json')) {
      req.resume();
      reject(new HttpError(415, 'Content-Type must be application/json'));
      return;
    }

    let size = 0;
    let done = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > maxBytes) {
        done = true;
        req.pause();
        reject(new HttpError(413, 'Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        const parsed = raw ? JSON.parse(raw) : {};
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new HttpError(400, 'JSON body must be an object'));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new HttpError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', (err) => {
      if (!done) {
        done = true;
        reject(err);
      }
    });
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function serveStatic(req, res, candidatePath, allowedRoot, exactFile = false) {
  let realPath;
  try {
    realPath = fs.realpathSync(candidatePath);
  } catch {
    res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }

  const withinAllowed = exactFile
    ? realPath === allowedRoot
    : realPath.startsWith(allowedRoot + path.sep);
  if (!withinAllowed) {
    res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  let stat;
  try {
    stat = fs.statSync(realPath);
  } catch {
    res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }

  if (!stat.isFile()) {
    res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }

  const ext = path.extname(realPath).toLowerCase();
  const headers = {
    ...SECURITY_HEADERS,
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
  };
  if (ext === '.html') {
    headers['Content-Security-Policy'] = HTML_CSP;
  }
  res.writeHead(200, headers);
  if (req.method === 'HEAD') {
    res.end();
    return;
  }

  pipeline(fs.createReadStream(realPath), res, (err) => {
    if (err && err.code !== 'ERR_STREAM_PREMATURE_CLOSE') {
      console.error('[faucet] static stream error', err);
      if (!res.headersSent) {
        res.writeHead(500, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      }
      res.destroy();
    }
  });
}

function parseSafePathname(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/')) {
    throw new HttpError(400, 'Malformed request URI');
  }
  if (rawUrl.length > 2048) {
    throw new HttpError(414, 'Request URI too long');
  }
  // Reject scheme-relative (`//host/...`) and backslash prefixes (`/\...`)
  if (rawUrl.startsWith('//') || rawUrl.startsWith('/\\')) {
    throw new HttpError(400, 'Malformed request URI');
  }

  let pathname;
  try {
    pathname = new URL(rawUrl, 'http://localhost').pathname;
    pathname = decodeURIComponent(pathname);
  } catch {
    throw new HttpError(400, 'Malformed request URI');
  }

  if (pathname.includes('\0') || pathname.includes('\\')) {
    throw new HttpError(400, 'Malformed request URI');
  }
  return pathname;
}

const server = http.createServer(async (req, res) => {
  try {
    const pathname = parseSafePathname(req.url || '/');

    const isReadMethod = req.method === 'GET' || req.method === 'HEAD';

    if (isReadMethod && pathname === '/api/status') {
      const status = await getFaucetStatus();
      return sendJson(res, 200, status);
    }

    if (req.method === 'GET' && pathname === '/api/challenge') {
      const challenge = crypto.randomBytes(16).toString('hex');
      const expiresAt = Date.now() + 120_000;
      const difficulty = config.powDifficulty;
      const sig = signChallenge(challenge, difficulty, expiresAt);
      return sendJson(res, 200, { challenge, difficulty, expiresAt, sig });
    }

    if (req.method === 'POST' && pathname === '/api/drip') {
      const body = await readJsonBody(req);
      const check = validateScrupleAddress(body.address, config.network);
      if (!check.valid) {
        return sendJson(res, 400, { ok: false, error: check.error });
      }

      const pow = verifyPowChallenge(
        body.challenge,
        body.difficulty,
        body.expiresAt,
        body.sig,
        body.nonce,
      );
      if (!pow.ok) {
        return sendJson(res, 400, { ok: false, error: pow.error });
      }

      const now = Date.now();
      const cooldownMs = config.cooldownSeconds * 1000;
      const addrKey = check.normalized;
      const ipKey = getClientIp(req);

      const lastAddr = state.addressCooldowns[addrKey] || 0;
      const lastIp = state.ipCooldowns[ipKey] || 0;
      const remainingMs = Math.max(lastAddr + cooldownMs - now, lastIp + cooldownMs - now);
      if (remainingMs > 0) {
        const mins = Math.ceil(remainingMs / 60_000);
        return sendJson(res, 429, {
          ok: false,
          error: `Cooldown active. Try again in ~${mins} minute(s).`,
          retryAfterSeconds: Math.ceil(remainingMs / 1000),
        });
      }

      const lastHour = state.dripLog.filter((ts) => ts > now - 3_600_000).length;
      const lastDay = state.dripLog.filter((ts) => ts > now - 86_400_000).length;
      if (lastHour >= config.maxDripsPerHour || lastDay >= config.maxDripsPerDay) {
        return sendJson(res, 429, { ok: false, error: 'Faucet budget exhausted for now. Try again later.' });
      }
      if (pendingSends >= config.maxQueue) {
        return sendJson(res, 503, { ok: false, error: 'Faucet busy. Try again shortly.' });
      }

      // Reserve cooldowns and budget synchronously BEFORE awaiting the send, so concurrent
      // requests can't all pass the check. They are intentionally kept even if the send
      // fails: a timeout or unparsable output may still have broadcast a transaction.
      state.addressCooldowns[addrKey] = now;
      state.ipCooldowns[ipKey] = now;
      state.dripLog.push(now);
      saveState();

      let result;
      pendingSends++;
      try {
        result = await cli.sendDrip(check.normalized, config.dripAmountXsl);
      } catch (err) {
        console.error('[faucet] send failed', err);
        return sendJson(res, 502, { ok: false, error: 'Send failed. Please try again after the cooldown.' });
      } finally {
        pendingSends--;
      }

      state.recentDrips.unshift({
        txid: result.txid,
        address: check.normalized,
        kind: check.kind,
        amountXsl: config.dripAmountXsl,
        timestamp: now,
        dryRun: result.dryRun,
      });
      state.recentDrips = state.recentDrips.slice(0, 25);
      saveState();
      cachedStatus = null; // refresh balance on next status poll

      return sendJson(res, 200, {
        ok: true,
        txid: result.txid,
        address: check.normalized,
        amountXsl: config.dripAmountXsl,
        dryRun: result.dryRun,
      });
    }

    if (isReadMethod && pathname === '/bech32m.mjs') {
      return serveStatic(req, res, BECH32M_FILE, BECH32M_FILE, true);
    }

    if (isReadMethod) {
      const segments = pathname.split('/').filter(Boolean);
      if (segments.some((seg) => seg.startsWith('.'))) {
        res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const rel = segments.length === 0 ? 'index.html' : segments.join(path.sep);
      const resolved = path.resolve(PUBLIC_DIR, rel);
      if (!resolved.startsWith(PUBLIC_DIR + path.sep)) {
        res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Forbidden');
      }
      return serveStatic(req, res, resolved, PUBLIC_DIR, false);
    }

    sendJson(res, 405, { ok: false, error: 'Method not allowed' });
  } catch (err) {
    if (err instanceof HttpError) {
      const closeConn = err.status === 413;
      sendJson(
        res,
        err.status,
        { ok: false, error: err.message },
        closeConn ? { Connection: 'close' } : {},
      );
      if (closeConn) {
        res.once('finish', () => req.destroy());
      }
      return;
    }
    console.error('[faucet]', err);
    sendJson(res, 500, { ok: false, error: 'Internal server error' });
  }
});

server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;

server.listen(config.port, config.host, () => {
  console.log(
    `Scruple Faucet (${config.network}${config.dryRun ? ' DRY-RUN' : ''}) listening on http://${config.host}:${config.port}`,
  );
});
