// Swing coach relay: a Cloudflare Worker that holds the GolfKit API key and
// forwards only the swing-analysis tools. The browser never sees the key.
//
// Secrets (wrangler secret put ...):
//   GOLFKIT_API_KEY     your gk_live_ key
//   APP_PASSCODE        a long random passcode you also type into the app's Setup tab
//   UPLOAD_SIGNING_KEY  random 32+ bytes, used to sign upload tokens
// Vars (wrangler.toml):
//   ALLOWED_ORIGINS     comma-separated exact origins, e.g. https://golf.seangoodwin.blog
//   MAX_UPLOAD_MB       largest video the relay will pass on (default 95)
//   DAILY_ANALYSIS_CAP  most analyses started per UTC day (default 20, needs the COUNTER KV binding)
// Optional bindings: RL_START and RL_CALLS (rate limiting), COUNTER (KV).

const UPSTREAM = 'https://api.golfkit.dev/v1/tools/';
const TOOLS = new Set([
  'start_swing_analysis', 'get_swing_status', 'get_swing_score', 'get_swing_findings',
  'get_swing_coaching', 'get_swing_frames', 'get_swing_metrics', 'delete_swing_analysis',
]);
const MAX_JSON_BYTES = 8 * 1024;
const TOKEN_TTL_S = 15 * 60;
const enc = new TextEncoder();

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    const okOrigin = allowed.includes(origin);
    const cors = okOrigin ? {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
      'Access-Control-Allow-Headers': 'content-type, x-coach-pass, x-upload-token',
      'Access-Control-Max-Age': '600',
      'Vary': 'Origin',
    } : {'Vary': 'Origin'};
    const reply = (status, body) => new Response(JSON.stringify(body), {
      status,
      headers: {...cors, 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'},
    });
    const fail = (status, code, message, extra) => reply(status, {error: {code, message, charged: false}, ...extra});

    // 1. Browser origin check. Stops other websites from using the relay from a
    //    visitor's browser. It does not stop scripts, which can fake Origin: the
    //    passcode and the limits below handle those.
    if (!okOrigin) return fail(403, 'origin_not_allowed', 'This origin is not allowed.');
    if (req.method === 'OPTIONS') return new Response(null, {status: 204, headers: cors});

    // 2. Passcode, compared in constant time.
    if (!env.GOLFKIT_API_KEY || !env.APP_PASSCODE || !env.UPLOAD_SIGNING_KEY) return fail(500, 'relay_not_configured', 'The relay is missing a secret.');
    if (!(await sameSecret(req.headers.get('x-coach-pass') || '', env.APP_PASSCODE))) return fail(401, 'bad_passcode', 'Wrong passcode.');

    // 3. Per-IP rate limit (Workers rate limiting binding, if configured).
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, '');

    if (req.method === 'GET' && path === '/health') return reply(200, {ok: true});

    if (req.method === 'POST' && path.startsWith('/tool/')) {
      const name = path.slice(6);
      if (!TOOLS.has(name)) return fail(404, 'tool_not_allowed', 'This relay only forwards swing analysis tools.');
      const starting = name === 'start_swing_analysis';
      if (!(await underLimit(starting ? env.RL_START : env.RL_CALLS, ip))) return fail(429, 'rate_limited', 'Too many requests. Wait a minute.', {retryAfterSeconds: 60});

      const len = Number(req.headers.get('content-length') || '0');
      if (len > MAX_JSON_BYTES) return fail(413, 'too_large', 'Request body too large.');
      const text = await req.text();
      if (enc.encode(text).length > MAX_JSON_BYTES) return fail(413, 'too_large', 'Request body too large.');
      let args;
      try { args = text ? JSON.parse(text) : {}; } catch { return fail(400, 'bad_json', 'Body must be a JSON object.'); }
      if (!args || typeof args !== 'object' || Array.isArray(args)) return fail(400, 'bad_json', 'Body must be a JSON object.');

      if (starting && !(await underDailyCap(env))) return fail(429, 'daily_cap', 'The daily analysis limit on this relay is reached.', {retryAfterSeconds: 3600});

      const up = await fetch(UPSTREAM + name, {
        method: 'POST',
        headers: {'authorization': 'Bearer ' + env.GOLFKIT_API_KEY, 'content-type': 'application/json', 'accept': 'application/json'},
        body: JSON.stringify(args),
      });
      let body;
      try { body = await up.json(); } catch { return fail(502, 'bad_upstream', 'GolfKit sent a response the relay could not read.'); }

      // Wrap the signed upload URL in a short-lived token so the relay can carry
      // the upload itself if the browser cannot PUT to the URL directly. The
      // relay will only ever PUT to a URL it signed here.
      // GolfKit answers { data, usage }; the upload details sit inside data.
      const d = body && body.data && typeof body.data === 'object' ? body.data : body;
      const upl = d && (typeof d.upload === 'string' ? {url: d.upload} : d.upload || (d.uploadUrl ? {url: d.uploadUrl} : null));
      if (starting && up.ok && upl && typeof upl.url === 'string' && upl.url.startsWith('https://')) {
        const claims = {u: upl.url, m: upl.method || 'PUT', h: upl.headers || null, exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_S};
        body.relayUpload = {token: await signToken(claims, env.UPLOAD_SIGNING_KEY)};
      }
      return reply(up.status, body);
    }

    if (req.method === 'PUT' && path === '/upload') {
      if (!(await underLimit(env.RL_START, ip))) return fail(429, 'rate_limited', 'Too many uploads. Wait a minute.', {retryAfterSeconds: 60});
      const claims = await verifyToken(req.headers.get('x-upload-token') || '', env.UPLOAD_SIGNING_KEY);
      if (!claims) return fail(403, 'bad_upload_token', 'Upload token is missing, wrong or expired.');
      const max = Number(env.MAX_UPLOAD_MB || 95) * 1048576;
      const len = Number(req.headers.get('content-length') || '0');
      if (!len) return fail(411, 'length_required', 'Content-Length is required.');
      if (len > max) return fail(413, 'too_large', 'Video is larger than ' + (max / 1048576) + ' MB.');
      const headers = claims.h && typeof claims.h === 'object' ? {...claims.h} : {'content-type': req.headers.get('content-type') || 'application/octet-stream'};
      headers['content-length'] = String(len);
      const up = await fetch(claims.u, {method: claims.m === 'POST' ? 'POST' : 'PUT', headers, body: req.body});
      if (!up.ok) return fail(502, 'upload_failed', 'The video store answered ' + up.status + '.');
      return reply(200, {ok: true});
    }

    return fail(404, 'not_found', 'Not found.');
  },
};

async function sameSecret(a, b) {
  const [ha, hb] = await Promise.all([a, b].map(s => crypto.subtle.digest('SHA-256', enc.encode(s))));
  if (crypto.subtle.timingSafeEqual) return crypto.subtle.timingSafeEqual(ha, hb);
  const x = new Uint8Array(ha), y = new Uint8Array(hb);
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

async function underLimit(binding, key) {
  if (!binding || typeof binding.limit !== 'function') return true;
  try { const {success} = await binding.limit({key}); return success; } catch { return true; }
}

async function underDailyCap(env) {
  if (!env.COUNTER) return true;
  const cap = Number(env.DAILY_ANALYSIS_CAP || 20);
  const key = 'starts:' + new Date().toISOString().slice(0, 10);
  const n = Number((await env.COUNTER.get(key)) || '0');
  if (n >= cap) return false;
  await env.COUNTER.put(key, String(n + 1), {expirationTtl: 3 * 86400});
  return true;
}

const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const hmacKey = secret => crypto.subtle.importKey('raw', enc.encode(secret), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign', 'verify']);

async function signToken(claims, secret) {
  const body = b64u(enc.encode(JSON.stringify(claims)));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(body));
  return body + '.' + b64u(sig);
}

async function verifyToken(token, secret) {
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  let ok = false;
  try { ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64u(sig), enc.encode(body)); } catch { return null; }
  if (!ok) return null;
  let claims;
  try { claims = JSON.parse(new TextDecoder().decode(unb64u(body))); } catch { return null; }
  if (!claims || typeof claims.u !== 'string' || !claims.u.startsWith('https://') || !(claims.exp > Date.now() / 1000)) return null;
  return claims;
}
