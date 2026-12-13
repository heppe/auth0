// travisheppe-auth0: Cloudflare Worker port of heppe/auth0 (Express PoC), served under /auth0.
const CONFIG = {
  "domain": "dev-4nfphqy5fqucvkan.us.auth0.com",
  "clientId": "yuJMpLFIQ4YclBNQB8Qm4eEurkopRxmD",
  "audience": "https://oauth-poc-api"
};
const REQUIRED_SCOPE = 'read:messages';
const BASE = '/auth0';
const HTML = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n  <title>OAuth PoC</title>\n  <!-- Auth0 SPA SDK 2.1.x (UMD build, exposes global `auth0`) -->\n  <script src=\"https://cdn.auth0.com/js/auth0-spa-js/2.1/auth0-spa-js.production.js\"></script>\n  <style>\n    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 40px auto; padding: 0 16px; line-height: 1.5; }\n    button { font-size: 1rem; padding: 6px 14px; margin: 4px 6px 4px 0; cursor: pointer; }\n    pre { background: #f4f4f4; border: 1px solid #ddd; padding: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }\n    .label { font-weight: 600; margin-top: 16px; }\n  </style>\n</head>\n<body>\n  <h1>OAuth PoC (Auth0, authorization code + PKCE)</h1>\n\n  <div>\n    <button id=\"login\">Log in</button>\n    <button id=\"logout\">Log out</button>\n  </div>\n\n  <p id=\"status\">Loading...</p>\n\n  <div>\n    <button id=\"call-public\">Call public API</button>\n    <button id=\"call-private\">Call protected API</button>\n    <button id=\"call-scoped\">Call scoped API</button>\n  </div>\n\n  <div class=\"label\">API response</div>\n  <pre id=\"output\">(nothing yet)</pre>\n\n  <div class=\"label\">Access token (JWT)</div>\n  <pre id=\"token\">(none)</pre>\n\n<script>\n  let auth0Client;\n  let config;\n\n  const $ = (id) => document.getElementById(id);\n  const show = (id, value) => {\n    $(id).textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);\n  };\n\n  async function init() {\n    // Config comes from the server's auth_config.json (public values only).\n    const res = await fetch('/auth0/auth_config.json');\n    config = await res.json();\n\n    auth0Client = await auth0.createAuth0Client({\n      domain: config.domain,\n      clientId: config.clientId,\n      authorizationParams: {\n        redirect_uri: window.location.origin + '/auth0/callback',\n        audience: config.audience,\n        scope: 'openid profile email read:messages',\n      },\n      // cacheLocation defaults to 'memory'; useRefreshTokens defaults to false.\n    });\n\n    // Handle the redirect back from Auth0 (?code=...&state=...).\n    const params = new URLSearchParams(window.location.search);\n    if (params.has('code') && params.has('state')) {\n      try {\n        await auth0Client.handleRedirectCallback();\n      } catch (e) {\n        show('output', 'Callback error: ' + e.message);\n      }\n      window.history.replaceState({}, document.title, '/auth0/');\n    } else if (params.has('error')) {\n      show('output', `Auth0 error: ${params.get('error')} - ${params.get('error_description')}`);\n      window.history.replaceState({}, document.title, '/auth0/');\n    }\n\n    await renderAuthState();\n  }\n\n  async function renderAuthState() {\n    const loggedIn = await auth0Client.isAuthenticated();\n    $('login').disabled = loggedIn;\n    $('logout').disabled = !loggedIn;\n    if (loggedIn) {\n      const user = await auth0Client.getUser();\n      $('status').textContent = `Logged in as ${user.name || ''} (${user.email || 'no email'})`;\n    } else {\n      $('status').textContent = 'Not logged in.';\n    }\n  }\n\n  async function callApi(path, withToken) {\n    try {\n      const headers = {};\n      if (withToken) {\n        const token = await auth0Client.getTokenSilently({\n          authorizationParams: { audience: config.audience },\n\t  scope: 'openid profile email read:messages',\n        });\n        headers.Authorization = `Bearer ${token}`;\n        show('token', token);\n      }\n      const res = await fetch(path, { headers });\n      const body = await res.json().catch(() => ({}));\n      show('output', { request: `GET ${path}`, status: res.status, body });\n    } catch (e) {\n      show('output', `Error calling ${path}: ${e.error || ''} ${e.message}`);\n    }\n  }\n\n  $('login').onclick = () => auth0Client.loginWithRedirect();\n  $('logout').onclick = () =>\n    auth0Client.logout({ logoutParams: { returnTo: window.location.origin + '/auth0/' } });\n  $('call-public').onclick = () => callApi('/auth0/api/public', false);\n  $('call-private').onclick = () => callApi('/auth0/api/private', true);\n  $('call-scoped').onclick = () => callApi('/auth0/api/private-scoped', true);\n\n  init().catch((e) => { $('status').textContent = 'Init error: ' + e.message; });\n</script>\n</body>\n</html>\n";

const ISSUER = 'https://' + CONFIG.domain + '/';
const JWKS_URL = ISSUER + '.well-known/jwks.json';
const JWKS_TTL_MS = 10 * 60 * 1000;
let jwksCache = null; // { keys, at }
const keyCache = new Map(); // kid -> CryptoKey

class HttpError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra },
  });

const b64uToBytes = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const b64uToJson = (s) => JSON.parse(new TextDecoder().decode(b64uToBytes(s)));

async function loadJwks(force) {
  if (!force && jwksCache && Date.now() - jwksCache.at < JWKS_TTL_MS) return jwksCache.keys;
  const res = await fetch(JWKS_URL, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!res.ok) throw new HttpError(401, 'invalid_token', 'Unable to fetch signing keys');
  const { keys } = await res.json();
  jwksCache = { keys: keys || [], at: Date.now() };
  keyCache.clear();
  return jwksCache.keys;
}

async function getKey(kid) {
  let keys = await loadJwks(false);
  let jwk = keys.find((k) => k.kid === kid && (!k.use || k.use === 'sig') && k.kty === 'RSA');
  if (!jwk) {
    keys = await loadJwks(true); // key rotation: refetch once
    jwk = keys.find((k) => k.kid === kid && (!k.use || k.use === 'sig') && k.kty === 'RSA');
  }
  if (!jwk) throw new HttpError(401, 'invalid_token', 'Unknown signing key');
  if (!keyCache.has(kid)) {
    keyCache.set(kid, await crypto.subtle.importKey(
      'jwk',
      { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    ));
  }
  return keyCache.get(kid);
}

async function checkJwt(request) {
  const header = request.headers.get('Authorization');
  if (!header) throw new HttpError(401, 'unauthorized', 'Unauthorized');
  const m = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (!m) throw new HttpError(401, 'invalid_token', 'Invalid Authorization header');
  const parts = m[1].split('.');
  if (parts.length !== 3) throw new HttpError(401, 'invalid_token', 'Invalid Compact JWS');
  let head, payload;
  try {
    head = b64uToJson(parts[0]);
    payload = b64uToJson(parts[1]);
  } catch {
    throw new HttpError(401, 'invalid_token', 'Invalid Compact JWS');
  }
  if (head.alg !== 'RS256' || !head.kid) throw new HttpError(401, 'invalid_token', 'unexpected "alg" or missing "kid"');
  let key;
  try { key = await getKey(head.kid); } catch (e) {
    if (e instanceof HttpError) throw e;
    throw new HttpError(401, 'invalid_token', 'Unable to verify token');
  }
  let ok = false;
  try {
    ok = await crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' }, key,
      b64uToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]),
    );
  } catch { ok = false; }
  if (!ok) throw new HttpError(401, 'invalid_token', 'signature verification failed');
  if (payload.iss !== ISSUER) throw new HttpError(401, 'invalid_token', 'unexpected "iss" claim value');
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(CONFIG.audience)) throw new HttpError(401, 'invalid_token', 'unexpected "aud" claim value');
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= now) throw new HttpError(401, 'invalid_token', '"exp" claim timestamp check failed');
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > now)) throw new HttpError(401, 'invalid_token', '"nbf" claim timestamp check failed');
  return payload;
}

const claims = (p) => ({ sub: p.sub, scope: p.scope });
const hasScope = (p, s) =>
  (typeof p.scope === 'string' && p.scope.split(' ').includes(s)) ||
  (Array.isArray(p.permissions) && p.permissions.includes(s));

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const p = url.pathname;
    if (p !== BASE && !p.startsWith(BASE + '/')) return fetch(request);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: {
        'Access-Control-Allow-Origin': url.origin,
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Max-Age': '86400',
      } });
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return json({ error: 'not_found', message: 'Not Found' }, 404);
    }

    if (p === BASE) return Response.redirect(url.origin + BASE + '/' + url.search, 308);

    if (p === BASE + '/' || p === BASE + '/callback') {
      return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }
    if (p === BASE + '/auth_config.json') return json(CONFIG);
    if (p === BASE + '/api/public') return json({ message: 'Public endpoint: no token needed.' });

    if (p === BASE + '/api/private' || p === BASE + '/api/private-scoped') {
      try {
        const payload = await checkJwt(request);
        if (p === BASE + '/api/private') {
          return json({ message: 'Private endpoint: your access token is valid.', ...claims(payload) });
        }
        if (!hasScope(payload, REQUIRED_SCOPE)) throw new HttpError(403, 'insufficient_scope', 'Insufficient scope');
        return json({ message: 'Scoped endpoint: token has read:messages.', ...claims(payload) });
      } catch (e) {
        const status = e.status || 500;
        const extra = status === 401 ? { 'WWW-Authenticate': 'Bearer realm="' + ISSUER + '"' } : {};
        return json({ error: e.code || 'error', message: e.message }, status, extra);
      }
    }
    return json({ error: 'not_found', message: 'Not Found' }, 404);
  },
};
