#!/usr/bin/env node
// roblox-webport — single-file auth dialog. Everything inlined.
//   node cli.js                  creds → challenges → .ROBLOSECURITY
//   node cli.js --token <cookie> validate an existing cookie
//   node cli.js --proxy socks5://127.0.0.1:40000   (or RBLX_PROXY)
import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { exec as execCb } from 'node:child_process';
import { Agent, ProxyAgent } from 'undici';
import { SocksClient } from 'socks';
import { connect as tlsConnect } from 'node:tls';

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const BASE = 'https://{sub}.roblox.com';
const LOGIN_URL = 'https://auth.roblox.com/v2/login';
const TSV_URL = 'https://auth.roblox.com/v2/twostepverification/login';
const TSV_VERIFY = 'https://twostepverification.roblox.com/v1/users/{uid}/challenges/{method}/verify';
const POW_URL = 'https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle';
const CONTINUE_URL = 'https://apis.roblox.com/challenge/v1/continue';
const ARKOSE_PKEY = '476068BF-9607-4799-B53D-966BE98E2B81';
const ARKOSE_API = `https://arkoselabs.roblox.com/v2/${ARKOSE_PKEY}/api.js`;

class RobloxError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

// ── proxy dispatchers ────────────────────────────────────────────────────────
function parseProxy(url, fallbackPort = 1080) {
  if (typeof url === 'object') return url;
  const u = new URL(url.includes('://') ? url : `socks5://${url}`);
  return {
    host: u.hostname,
    port: Number(u.port) || fallbackPort,
    userId: decodeURIComponent(u.username) || undefined,
    password: decodeURIComponent(u.password) || undefined,
  };
}
function socksDispatcher(proxy, port) {
  if (typeof proxy === 'string') proxy = parseProxy(proxy, port);
  const { host, userId, password } = proxy;
  port = Number(proxy.port);
  return new Agent({
    connect(opts, callback) {
      SocksClient.createConnection({
        proxy: { host, port, type: 5, userId, password },
        command: 'connect',
        destination: { host: opts.hostname, port: Number(opts.port) },
      }).then(({ socket }) => {
        if (opts.protocol !== 'https:') return callback(null, socket);
        const s = tlsConnect({ socket, servername: opts.servername || opts.hostname });
        s.once('secureConnect', () => callback(null, s));
        s.once('error', callback);
      }, callback);
    },
  });
}
const dispatcherFor = (proxy) =>
  !proxy || typeof proxy === 'object'
    ? proxy
    : /^https?:/i.test(proxy)
      ? new ProxyAgent(proxy)
      : socksDispatcher(proxy);

// ── helpers ─────────────────────────────────────────────────────────────────
class CookieJar {
  #m = new Map();
  add(res) {
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const i = c.indexOf('=');
      if (i > 0) this.#m.set(c.slice(0, i).trim(), c.slice(i + 1, c.indexOf(';')).trim());
    }
  }
  set(name, value) {
    this.#m.set(name, value);
  }
  header() {
    return [...this.#m].map(([k, v]) => `${k}=${v}`).join('; ') || undefined;
  }
}
function roblosecurityFrom(res) {
  for (const c of res.headers.getSetCookie?.() ?? []) {
    const m = /\.ROBLOSECURITY=([^;]+)/.exec(c);
    if (m) return m[1];
  }
  return null;
}
const errorMessage = (body, fallback) =>
  Array.isArray(body?.errors) && body.errors.length
    ? body.errors.map((e) => e.message).join('; ')
    : fallback;
const b64jsonEncode = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
const b64jsonDecode = (s) => {
  try {
    return JSON.parse(Buffer.from(s, 'base64').toString('utf8'));
  } catch {
    return {};
  }
};

// ── login-flow request context ───────────────────────────────────────────────
function makeCtx({ dispatcher } = {}) {
  const ctx = { jar: new CookieJar(), csrf: '', ua: UA, dispatcher };
  ctx.req = async (method, url, body, extraHeaders = {}) => {
    const res = await fetch(url, {
      method,
      headers: {
        'User-Agent': ctx.ua,
        Accept: 'application/json, text/plain, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        Origin: 'https://www.roblox.com',
        Referer: 'https://www.roblox.com/',
        ...(body ? { 'Content-Type': 'application/json; charset=UTF-8' } : {}),
        ...(ctx.jar.header() ? { Cookie: ctx.jar.header() } : {}),
        ...(ctx.csrf ? { 'x-csrf-token': ctx.csrf } : {}),
        ...extraHeaders,
      },
      body: body ? JSON.stringify(body) : undefined,
      ...(ctx.dispatcher ? { dispatcher: ctx.dispatcher } : {}),
    });
    ctx.jar.add(res);
    const t = res.headers.get('x-csrf-token');
    if (t) ctx.csrf = t;
    return res;
  };
  ctx.addCookies = (cookieString) => {
    for (const pair of String(cookieString || '').split(';')) {
      const i = pair.indexOf('=');
      if (i > 0) ctx.jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
  };
  return ctx;
}

async function doLogin(ctx, loginBody, challenge) {
  const extra = challenge
    ? {
        'rblx-challenge-id': challenge.id,
        'rblx-challenge-type': challenge.type,
        'rblx-challenge-metadata': b64jsonEncode(challenge.metadata),
      }
    : {};
  let res = await ctx.req('POST', LOGIN_URL, loginBody, extra);
  if (res.status === 403) {
    const text = await res.text();
    if (/token validation/i.test(text) && ctx.csrf)
      return ctx.req('POST', LOGIN_URL, loginBody, extra);
    return new Response(text, { status: res.status, statusText: res.statusText, headers: res.headers });
  }
  return res;
}

function challengeFrom(res) {
  const id = res.headers.get('rblx-challenge-id');
  const type = res.headers.get('rblx-challenge-type');
  const rawMeta = res.headers.get('rblx-challenge-metadata');
  if (!id || !type) return null;
  return { id, type: type.toLowerCase(), rawMeta, metadata: b64jsonDecode(rawMeta) };
}

async function continueChallenge(ctx, ch, metaOut) {
  const res = await ctx.req(
    'POST',
    CONTINUE_URL,
    { challengeId: ch.id, challengeType: ch.type, challengeMetadata: JSON.stringify(metaOut) },
    {
      'rblx-challenge-id': ch.id,
      'rblx-challenge-type': ch.type,
      'rblx-challenge-metadata': ch.rawMeta ?? b64jsonEncode(ch.metadata),
    },
  );
  if (!res.ok) {
    const b = await res.json().catch(() => null);
    throw new RobloxError(errorMessage(b, `challenge continue failed: HTTP ${res.status}`), res.status);
  }
  const cr = await res.json().catch(() => ({}));
  if (!cr.challengeType || cr.challengeType.toLowerCase() === 'none') return null;
  let metadata = {};
  try {
    metadata = JSON.parse(cr.challengeMetadata);
  } catch {}
  return { id: cr.challengeId, type: cr.challengeType.toLowerCase(), rawMeta: cr.challengeMetadata, metadata };
}

async function solvePoW(ctx, ch, onProgress, onPow) {
  const sessionID = ch.metadata.sessionId;
  if (!sessionID) throw new RobloxError('pow challenge missing sessionId');
  const pz = await ctx.req('GET', `${POW_URL}?sessionID=${encodeURIComponent(sessionID)}`);
  if (!pz.ok) throw new RobloxError(`pow-puzzle fetch failed: HTTP ${pz.status}`, pz.status);
  const { artifacts } = await pz.json();
  const art = JSON.parse(artifacts);

  let solution;
  if (onPow) {
    solution = await onPow({ N: String(art.N), A: String(art.A), T: Number(art.T), sessionID });
  } else {
    const N = BigInt(art.N);
    let x = BigInt(art.A);
    const T = Number(art.T);
    if (onProgress) onProgress(`solving proof-of-work (${T.toLocaleString()} iterations)...`);
    let lastPrint = 0;
    for (let i = 0; i < T; i++) {
      x = x ** 2n % N;
      if (i % 8192 === 8191) {
        if (onProgress && Date.now() - lastPrint > 2000) {
          lastPrint = Date.now();
          onProgress(`  pow ${Math.round((i / T) * 100)}%`);
        }
        await new Promise((r) => setImmediate(r));
      }
    }
    solution = x.toString();
  }

  const vr = await ctx.req('POST', POW_URL, { sessionID, solution: String(solution) });
  const vb = await vr.json().catch(() => ({}));
  if (!vr.ok || !vb.answerCorrect)
    throw new RobloxError(`pow rejected: ${vb.message || `HTTP ${vr.status}`}`, vr.status);
  return vb.redemptionToken;
}

async function solve2SV(ctx, ch, onTwoFactor) {
  const m = ch.metadata;
  const method = (m.verificationMethod || 'authenticator').toLowerCase();
  const code = await onTwoFactor(m.verificationMethod || 'Verification');
  const vr = await ctx.req('POST', TSV_VERIFY.replace('{uid}', m.userId).replace('{method}', method), {
    challengeId: m.challengeId,
    actionType: 'Generic',
    code,
  });
  const vb = await vr.json().catch(() => ({}));
  if (!vr.ok || !vb.verificationToken)
    throw new RobloxError(errorMessage(vb, `2SV verify failed: HTTP ${vr.status}`), vr.status);
  return {
    verificationToken: vb.verificationToken,
    rememberDevice: false,
    challengeId: m.challengeId,
    actionType: 'Generic',
  };
}

// ── session ──────────────────────────────────────────────────────────────────
class RobloxSession {
  #token;
  #csrf = null;
  #dispatcher = null;

  constructor(token, { dispatcher } = {}) {
    const m = /_?\.?ROBLOSECURITY=([^;]+)/i.exec(token);
    this.#token = (m ? m[1] : token).trim();
    this.#dispatcher = dispatcher;
  }
  get cookie() {
    return `.ROBLOSECURITY=${this.#token}`;
  }
  get token() {
    return this.#token;
  }

  static async loginWithCredentials({
    username, password, onTwoFactor, onCaptcha, onPerimeterX, onPow, onProgress, dispatcher,
  }) {
    const ctx = makeCtx({ dispatcher });
    const loginBody = {
      ctype: username.includes('@') ? 'Email' : 'Username',
      cvalue: username,
      password,
    };
    await ctx.req('POST', LOGIN_URL, loginBody);
    if (!ctx.csrf) throw new RobloxError('Could not obtain x-csrf-token');
    let res = await doLogin(ctx, loginBody);

    let ch = challengeFrom(res);
    let pxAttempts = 0;
    for (let depth = 0; ch && depth < 6; depth++) {
      if (ch.type === 'captchav2') {
        if (!onPerimeterX)
          throw new RobloxError('Roblox requires PerimeterX (captchav2) but no onPerimeterX handler', 403);
        if (++pxAttempts > 2)
          throw new RobloxError('PerimeterX still rejecting — _px cookies must come from a same-IP browser', 403);
        if (process.env.RBLX_DEBUG) console.error('[captchav2 metadata]', ch.metadata);
        const px = await onPerimeterX(ch.metadata);
        if (px.userAgent) ctx.ua = px.userAgent;
        if (px.cookies) ctx.addCookies(px.cookies);
        res = await doLogin(ctx, loginBody, ch);
        ch = challengeFrom(res);
        continue;
      }
      let metaOut;
      if (ch.type === 'proofofwork') {
        const redemptionToken = await solvePoW(ctx, ch, onProgress, onPow);
        metaOut = { ...ch.metadata, redemptionToken };
      } else if (ch.type === 'captcha') {
        if (!onCaptcha) throw new RobloxError('Roblox requires a captcha but no onCaptcha handler', 403);
        const m = ch.metadata;
        const token = await onCaptcha({ blob: m.dataExchangeBlob, unifiedCaptchaId: m.unifiedCaptchaId });
        metaOut = {
          captchaToken: token,
          unifiedCaptchaId: m.unifiedCaptchaId,
          dataExchangeBlob: m.dataExchangeBlob,
        };
      } else if (ch.type === 'twostepverification') {
        if (!onTwoFactor)
          throw new RobloxError('Two-step verification required but no onTwoFactor handler', 403);
        metaOut = await solve2SV(ctx, ch, onTwoFactor);
      } else if (ch.type === 'chef') {
        metaOut = ch.metadata;
      } else {
        throw new RobloxError(`Unsupported challenge "${ch.type}" — try a real browser on this network`, 403);
      }

      const next = await continueChallenge(ctx, ch, metaOut);
      if (!next) {
        res = await doLogin(ctx, loginBody, { ...ch, metadata: metaOut });
        const nch = challengeFrom(res);
        if (nch && nch.type === ch.type && nch.id === ch.id)
          throw new RobloxError(`challenge "${ch.type}" not advancing after retry`, 403);
        ch = nch;
      } else {
        ch = next;
      }
    }
    if (ch) throw new RobloxError(`challenge chain too deep (last: ${ch.type})`, 403);

    if (res.ok) {
      const token = roblosecurityFrom(res);
      if (!token) throw new RobloxError('Login succeeded but no .ROBLOSECURITY cookie was returned');
      return RobloxSession.login(token, { dispatcher: ctx.dispatcher });
    }

    const body = await res.json().catch(() => null);
    const tsv = body?.twoStepVerificationData;
    if (tsv) {
      if (!onTwoFactor)
        throw new RobloxError('Two-step verification required but no onTwoFactor handler', 403);
      const res2 = await ctx.req('POST', TSV_URL, {
        challengeId: tsv.ticket,
        actionType: 'Login',
        challengeMetadata: JSON.stringify({
          verificationCode: await onTwoFactor(tsv.mediaType),
          rememberDevice: true,
          actionType: 'Login',
          challengeId: tsv.ticket,
          ...(body.user?.id ? { userId: body.user.id, username: body.user.name } : {}),
        }),
      });
      const token = roblosecurityFrom(res2);
      if (!token) {
        const b = await res2.json().catch(() => null);
        throw new RobloxError(errorMessage(b, `2SV failed: HTTP ${res2.status}`), res2.status);
      }
      return RobloxSession.login(token, { dispatcher: ctx.dispatcher });
    }
    throw new RobloxError(errorMessage(body, `Login failed: HTTP ${res.status}`), res.status);
  }

  static async login(token, { dispatcher } = {}) {
    const s = new RobloxSession(token, { dispatcher });
    const res = await s.#fetch('users', '/v1/users/authenticated');
    if (res.status === 401)
      throw new RobloxError('Invalid .ROBLOSECURITY token (expired or IP-bound elsewhere)', 401);
    if (!res.ok) throw new RobloxError(`Auth check failed: HTTP ${res.status}`, res.status);
    s.user = await res.json();
    await s.#refreshCsrf();
    return s;
  }

  async #fetch(sub, path, options = {}, includeCsrf = true) {
    const headers = { Cookie: this.cookie, 'User-Agent': UA, Accept: 'application/json', ...options.headers };
    if (includeCsrf && this.#csrf) headers['x-csrf-token'] = this.#csrf;
    return fetch(BASE.replace('{sub}', sub) + path, {
      ...options,
      headers,
      ...(this.#dispatcher ? { dispatcher: this.#dispatcher } : {}),
    });
  }
  async #refreshCsrf() {
    const res = await this.#fetch('auth', '/v2/logout', { method: 'POST' }, false);
    const csrf = res.headers.get('x-csrf-token');
    if (!csrf) throw new RobloxError('Could not obtain x-csrf-token', res.status);
    this.#csrf = csrf;
  }
  async api(sub, path, options = {}) {
    let res = await this.#fetch(sub, path, options);
    if (res.status === 403 && res.headers.get('x-csrf-token')) {
      this.#csrf = res.headers.get('x-csrf-token');
      res = await this.#fetch(sub, path, options);
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new RobloxError(`HTTP ${res.status} ${sub}${path} — ${body.slice(0, 200)}`, res.status);
    }
    const ct = res.headers.get('content-type') || '';
    return ct.includes('json') ? res.json() : res.text();
  }
  getRobux() {
    return this.api('economy', `/v1/users/${this.user.id}/currency`).then((d) => d.robux);
  }
  getPremium() {
    return this.api('premiumfeatures', `/v1/users/${this.user.id}/validate-membership`).catch(() => false);
  }
  getPresence() {
    return this.api('presence', '/v1/presence/users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userIds: [this.user.id] }),
    });
  }
}

// ── browser-based challenge solving ──────────────────────────────────────────
const PX_PAGE = 'https://www.roblox.com/login';

async function solvePerimeterX({ timeoutMs = 3 * 60_000, onStatus, headless = false, proxy } = {}) {
  const { default: puppeteer } = await import('puppeteer-core').catch(() => {
    throw new Error('puppeteer-core not installed — npm i puppeteer-core');
  });
  const args = ['--no-first-run', '--no-default-browser-check', '--window-size=520,700'];
  if (proxy) args.push(`--proxy-server=${proxy}`);
  let browser;
  for (const channel of ['chrome', 'msedge', 'chromium']) {
    try {
      browser = await puppeteer.launch({ channel, headless, args });
      break;
    } catch {}
  }
  if (!browser) throw new Error('no Chrome/Edge/Chromium installation found');
  try {
    const page = await browser.newPage();
    await page.goto(PX_PAGE, { waitUntil: 'domcontentloaded', timeout: 60_000 });
    onStatus?.('browser open — solving PerimeterX (usually automatic)...');
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const cookies = await page.cookies(PX_PAGE).catch(() => null);
      if (cookies === null) throw new Error('browser window was closed');
      if (cookies.some((c) => c.name === '_px3')) {
        await new Promise((r) => setTimeout(r, 1500));
        const final = await page.cookies(PX_PAGE).catch(() => cookies);
        const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => null);
        const px = final.filter((c) => c.name.startsWith('_px') || c.name.startsWith('px'));
        if (!px.length) throw new Error('no _px cookies harvested');
        return { cookies: px.map((c) => `${c.name}=${c.value}`).join('; '), userAgent };
      }
      if (Date.now() > deadline) throw new Error('timed out waiting for _px3');
      await new Promise((r) => setTimeout(r, 500));
    }
  } finally {
    browser.close().catch(() => {});
  }
}

function openBrowser(url) {
  const opener =
    process.platform === 'win32' ? `start "" "${url}"` : process.platform === 'darwin' ? `open "${url}"` : `xdg-open "${url}"`;
  execCb(opener, () => {});
}

function serveAndWait({ page, handle, timeoutMs = 5 * 60_000 }) {
  return new Promise((resolve, reject) => {
    const server = createServer((rq, rs) => {
      if (rq.method === 'GET' && rq.url === '/') {
        rs.setHeader('Content-Type', 'text/html; charset=utf-8');
        rs.end(page);
        return;
      }
      handle(rq, rs, {
        done(v) { rs.end('{}'); clearTimeout(timer); server.close(); resolve(v); },
        fail(e) { rs.end('{}'); clearTimeout(timer); server.close(); reject(e); },
        notFound() { rs.writeHead(404); rs.end(); },
      });
    });
    const timer = setTimeout(() => { server.close(); reject(new RobloxError('browser challenge timed out')); }, timeoutMs);
    server.listen(0, '127.0.0.1', () => openBrowser(`http://127.0.0.1:${server.address().port}/`));
  });
}
const readBody = (rq) =>
  new Promise((res) => { let b = ''; rq.on('data', (d) => (b += d)); rq.on('end', () => res(b)); });

function captchaPage(blob) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Roblox verification</title>
<style>body{font-family:system-ui,sans-serif;background:#232527;color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0}
#verify{font-size:1.2rem;padding:.8rem 2.4rem;border-radius:8px;border:0;background:#335fff;color:#fff;cursor:pointer}
.hint{opacity:.6;max-width:34em;text-align:center}</style></head><body>
<h2>Roblox login verification</h2>
<p class="hint">Click and solve — the token goes back automatically.</p>
<button id="verify">Verify</button><div id="msg"></div>
<script>
function setupEnforcement(e){e.setConfig({selector:'#verify',data:{blob:${JSON.stringify(blob).replace(/</g, '\\u003c')}},
onCompleted:function(r){document.getElementById('msg').textContent='Submitting…';
fetch('/token',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:r.token})})
.then(function(){document.body.innerHTML='<h2>Verified — you can close this tab.</h2>';});},
onError:function(r){document.getElementById('msg').textContent='Error: '+JSON.stringify(r&&r.error);}});}
</script>
<script src="${ARKOSE_API}" data-callback="setupEnforcement" async defer
 onerror="document.getElementById('msg').textContent='Failed to load Arkose API'"></script>
</body></html>`;
}
const forwardFunCaptcha = ({ blob }) =>
  serveAndWait({
    page: captchaPage(blob),
    async handle(rq, rs, io) {
      if (rq.method === 'POST' && rq.url === '/token')
        try { io.done(JSON.parse(await readBody(rq)).token); }
        catch { io.fail(new RobloxError('bad token callback')); }
      else io.notFound();
    },
  });

function pxPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Roblox verification</title>
<style>body{font-family:system-ui,sans-serif;background:#232527;color:#fff;max-width:44em;margin:3rem auto;padding:0 1rem;line-height:1.5}
a.button{display:inline-block;background:#335fff;color:#fff;padding:.7rem 1.6rem;border-radius:8px;text-decoration:none;font-weight:600}
textarea{width:100%;height:6em;background:#141618;color:#bdbebe;border:1px solid #444;border-radius:6px;padding:.6rem;font-family:monospace;box-sizing:border-box}
code{background:#141618;padding:.15em .4em;border-radius:4px}
ol{padding-left:1.3em}li{margin:.5em 0}
button{margin-top:.8rem;font-size:1rem;padding:.6rem 1.8rem;border-radius:8px;border:0;background:#335fff;color:#fff;cursor:pointer}</style></head><body>
<h2>Roblox security check (PerimeterX)</h2>
<ol><li><a class="button" href="https://www.roblox.com/login" target="_blank">Open roblox.com/login</a> — complete any challenge. Just loading it is enough if nothing appears.</li>
<li>On that tab: F12 → Console → <code>document.cookie</code> → copy result.</li>
<li>Paste below.</li></ol>
<textarea id="c" placeholder="_pxvid=...; _px3=...; pxcts=..."></textarea><br>
<button onclick="fetch('/px',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cookies:document.getElementById('c').value})}).then(()=>document.body.innerHTML='<h2>Got it — close this tab.</h2>')">Submit cookies</button>
</body></html>`;
}
const forwardPerimeterXManual = () =>
  serveAndWait({
    page: pxPage(),
    async handle(rq, rs, io) {
      if (rq.method === 'POST' && rq.url === '/px')
        try { io.done({ cookies: JSON.parse(await readBody(rq)).cookies, userAgent: rq.headers['user-agent'] }); }
        catch { io.fail(new RobloxError('bad cookie payload')); }
      else io.notFound();
    },
  });

const browserHandlers = ({ onStatus, proxy } = {}) => ({
  onCaptcha: forwardFunCaptcha,
  onPerimeterX: async () => {
    try {
      onStatus?.('launching browser for PerimeterX...');
      return await solvePerimeterX({ onStatus, proxy });
    } catch (e) {
      onStatus?.(`auto-solve failed (${e.message}) — switching to manual mode`);
      return forwardPerimeterXManual();
    }
  },
});

// ── browser login (fallback path) ────────────────────────────────────────────
async function loginViaBrowser({ username, password, proxy, headless = false, timeoutMs = 3 * 60_000, onTwoFactor, onStatus, dispatcher } = {}) {
  const { default: puppeteer } = await import('puppeteer-core').catch(() => {
    throw new RobloxError('puppeteer-core not installed — npm i puppeteer-core');
  });
  const args = ['--no-first-run', '--no-default-browser-check'];
  if (proxy) args.push(`--proxy-server=${proxy}`);
  let browser = null;
  for (const channel of ['chrome', 'msedge', 'chromium']) {
    try { browser = await puppeteer.launch({ channel, headless, args }); break; } catch {}
  }
  if (!browser) throw new RobloxError('no Chrome/Edge/Chromium found');
  const context = await (browser.createBrowserContext?.() ?? browser.createIncognitoBrowserContext());
  const page = await context.newPage();
  try {
    onStatus?.('browser login: loading roblox.com/login');
    await page.goto(PX_PAGE, { waitUntil: 'domcontentloaded', timeout: 60_000 });
    await page.waitForSelector('#login-username, input[name="username"]', { timeout: 30_000 });
    await page.type((await page.$('#login-username')) ? '#login-username' : 'input[name="username"]', username, { delay: 30 });
    await page.type((await page.$('#login-password')) ? '#login-password' : 'input[type="password"]', password, { delay: 30 });
    await page.click((await page.$('#login-button')) ? '#login-button' : 'button[type="submit"]');
    onStatus?.('browser login: submitted, waiting for session');
    const deadline = Date.now() + timeoutMs;
    let tfaDone = false;
    while (Date.now() < deadline) {
      const cookies = await page.cookies(PX_PAGE).catch(() => []);
      const sec = cookies.find((c) => c.name === '.ROBLOSECURITY');
      if (sec) {
        onStatus?.('browser login: .ROBLOSECURITY captured');
        return RobloxSession.login(sec.value, { dispatcher });
      }
      if (onTwoFactor && !tfaDone) {
        const codeInput = await page.$('#verification-code-input, input[name="otp"], input[inputmode="numeric"], input[autocomplete="one-time-code"]');
        if (codeInput) {
          tfaDone = true;
          await codeInput.type(await onTwoFactor('BrowserPrompt'), { delay: 30 });
          const vbtn = await page.$('button[type="submit"], #verification-code-button');
          if (vbtn) await vbtn.click();
        }
      }
      const errText = await page.$eval('.msg-error, [data-testid="login-error"], .error-message', (el) => el.textContent).catch(() => null);
      if (errText && /incorrect|invalid|locked/i.test(errText))
        throw new RobloxError(`login page: ${errText.trim()}`, 403);
      await new Promise((r) => setTimeout(r, 700));
    }
    throw new RobloxError('browser login timed out', 408);
  } finally {
    await page.close().catch(() => {});
    await context.close?.().catch(() => {});
    browser.close().catch(() => {});
  }
}

// ── login entry ──────────────────────────────────────────────────────────────
function loginRoblox({ username, password, onTwoFactor, onCaptcha, onPerimeterX, onPow, onProgress, proxy, dispatcher, mode = 'auto', headless } = {}) {
  dispatcher ??= dispatcherFor(proxy);
  const viaBrowser = () =>
    loginViaBrowser({ username, password, proxy, headless, onTwoFactor, onStatus: onProgress, dispatcher });
  if (mode === 'browser') return viaBrowser();
  const viaApi = () =>
    RobloxSession.loginWithCredentials({
      username, password, onTwoFactor, onPow, onProgress, dispatcher,
      ...(onCaptcha || onPerimeterX ? { onCaptcha, onPerimeterX } : browserHandlers({ onStatus: onProgress, proxy })),
    });
  if (mode === 'api') return viaApi();
  return viaApi().catch((e) => {
    const retryable = e.status === 403 || /challenge|perimeterx|authorize/i.test(e.message);
    if (!retryable) throw e;
    onProgress?.(`API login blocked (${e.message}) — falling back to browser login`);
    return viaBrowser();
  });
}
const loginWithToken = (token, { proxy, dispatcher } = {}) =>
  RobloxSession.login(token, { dispatcher: dispatcher ?? dispatcherFor(proxy) });

// ── prompt layer ─────────────────────────────────────────────────────────────
const out = new Writable({
  write(c, e, cb) {
    if (!out.muted) process.stdout.write(c, e);
    cb();
  },
});
const rl = createInterface({ input: process.stdin, output: out, terminal: true });
const queue = [];
let waiter = null;
let closed = false;
rl.on('line', (l) => (waiter ? ((w, x) => (waiter = null, w(x)))(waiter, l.trim()) : queue.push(l.trim())));
rl.on('close', () => {
  closed = true;
  if (waiter) ((w) => (waiter = null, w('exit')))(waiter);
});
const nextLine = () =>
  queue.length ? Promise.resolve(queue.shift()) : closed ? Promise.resolve('exit') : new Promise((res) => (waiter = res));
const ask = (q) => (process.stdout.write(q), nextLine());
const askHidden = (q) => {
  process.stdout.write(q);
  out.muted = true;
  return nextLine().then((a) => (out.muted = false, process.stdout.write('\n'), a));
};

// ── dialog ───────────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
const flag = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : null);
const flagToken = flag('--token');
const proxy = flag('--proxy') ?? process.env.RBLX_PROXY;
const wantSave = args.includes('--save') || process.env.RBLX_SAVE === '1';
const progress = (m) => console.log(`  ${m}`);

async function showStatus(session) {
  const { id, name, displayName } = session.user;
  const [robux, premium] = await Promise.all([session.getRobux(), session.getPremium()]);
  console.log(`\n  Logged in as ${name} (${displayName})`);
  console.log(`  User ID : ${id}`);
  console.log(`  Robux   : ${robux?.toLocaleString?.() ?? 'n/a'}`);
  console.log(`  Premium : ${premium ? 'yes' : 'no'}`);
  console.log(`\n  .ROBLOSECURITY:\n  ${session.token}\n`);
  if (wantSave) {
    writeFileSync('.roblosecurity', session.token + '\n', { mode: 0o600 });
    console.log('  saved → ./.roblosecurity');
  }
}

const HELP = `  whoami   account info
  robux    refresh currency balance
  cookie   print the .ROBLOSECURITY token again
  header   ready-to-use Cookie header for the webport
  save     write the token to ./.roblosecurity
  api      raw call: api <subdomain> <path>   e.g. api friends /v1/my/friends/count
  help     this list
  exit     quit`;

async function repl(session) {
  console.log("Type 'help' for commands.");
  for (;;) {
    const line = await ask('rblx> ');
    try {
      const [cmd, ...rest] = line.split(/\s+/);
      switch (cmd) {
        case 'whoami': await showStatus(session); break;
        case 'robux': console.log(`  ${await session.getRobux()} R$`); break;
        case 'cookie': console.log(`  ${session.token}`); break;
        case 'header': console.log(`  Cookie: ${session.cookie}`); break;
        case 'save':
          writeFileSync('.roblosecurity', session.token + '\n', { mode: 0o600 });
          console.log('  wrote ./.roblosecurity');
          break;
        case 'api': {
          const [sub, path] = rest;
          if (!sub || !path) { console.log('  usage: api <subdomain> <path>'); break; }
          console.log(JSON.stringify(await session.api(sub, path), null, 2).slice(0, 4000));
          break;
        }
        case 'help': console.log(HELP); break;
        case 'exit': case 'quit': return;
        case '': break;
        default: console.log(`  unknown command — 'help' for list`);
      }
    } catch (e) {
      console.log(`  error: ${e.message}`);
    }
  }
}

// ── run ──────────────────────────────────────────────────────────────────────
let session;
try {
  if (flagToken) {
    progress('validating token...');
    session = await loginWithToken(flagToken, { proxy });
  } else {
    console.log('Roblox login — the dialog handles every challenge automatically.\n');
    const username = await ask('Username > ');
    const password = await askHidden('Password > ');
    session = await loginRoblox({
      username,
      password,
      proxy,
      mode: 'auto',
      onTwoFactor: async (mediaType) => {
        console.log(`\nTwo-step verification required (${mediaType}).`);
        if (/email/i.test(mediaType)) console.log('Check your email for the code.');
        return ask('2FA code > ');
      },
      onProgress: progress,
    });
  }
} catch (e) {
  if (e instanceof RobloxError) {
    console.error(`\nLogin failed: ${e.message}`);
    process.exit(1);
  }
  throw e;
}
await showStatus(session);
await repl(session);
