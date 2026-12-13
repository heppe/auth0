# Auth0 OAuth 2.0 PoC (authorization code + PKCE)

One Node.js/Express server on **http://localhost:3000** that serves:
- a plain HTML+JS single-page client using the Auth0 SPA SDK (`/`, `/callback`)
- the client config (`/auth_config.json`)
- an API: `GET /api/public` (open), `GET /api/private` (valid access token), `GET /api/private-scoped` (token with `read:messages`)

No client secret is used: a single-page app is a public client, so PKCE protects the code exchange.

## 1. Auth0 dashboard setup (free tier)

**Application**
1. Applications → Applications → **Create Application** → name **OAuth PoC** → type **Single Page Web Applications**.
2. Settings tab, fill in:
   - Allowed Callback URLs: `http://localhost:3000/callback`
   - Allowed Logout URLs: `http://localhost:3000`
   - Allowed Web Origins: `http://localhost:3000`
3. Advanced Settings → Grant Types: make sure **Authorization Code** is checked (Implicit and Password should be off).
4. Save Changes. Copy the **Domain** (e.g. `dev-xxxx.us.auth0.com`) and **Client ID**.

**API**
1. Applications → APIs → **Create API** → name **OAuth PoC API**, identifier **`https://oauth-poc-api`**, signing algorithm **RS256**.
2. (Optional, for the scoped route) API → Permissions → add `read:messages`. To make it work, also enable "Add Permissions in the Access Token" in the API's Settings, or give the permission to a test user via RBAC.

## 2. Configure and run

```bash
cd auth0-poc
cp auth_config.example.json auth_config.json
# edit auth_config.json: domain, clientId, audience
npm install
npm start
```

`auth_config.json`:
```json
{
  "domain": "dev-xxxx.us.auth0.com",
  "clientId": "<your SPA client id>",
  "audience": "https://oauth-poc-api"
}
```
These three values are public (they appear in browser requests anyway), but the server refuses to start with a clear message if the file is missing.

## 3. What to click

Open http://localhost:3000
1. **Call public API** → 200, works without login.
2. **Call protected API** before logging in → error (`login_required`): no token to send.
3. **Log in** → redirected to Auth0 Universal Login → log in / sign up → consent (first time) → back to `/callback`, then the URL is cleaned to `/`. The page shows your name and email.
4. **Call protected API** → 200 with `{ message, sub, scope }`. The access token (JWT) is shown below.
5. **Call scoped API** → 200 if the token has `read:messages`, otherwise 403.
6. **Log out** → back to http://localhost:3000, logged out.

## 4. What's happening under the hood (authorization code + PKCE)

Open DevTools → Network, tick **Preserve log**, then click **Log in**.

1. **Client creates secrets.** The SDK generates a random `code_verifier`, computes `code_challenge = base64url(SHA-256(code_verifier))`, and a random `state` and `nonce`. The verifier stays in the browser (stored in sessionStorage for the duration of the redirect).
2. **GET `/authorize`.** Find the request to `https://<domain>/authorize?...` in the Network tab. In its query string you'll see `response_type=code`, `client_id`, `redirect_uri=http://localhost:3000/callback`, `audience`, `scope=openid profile email`, **`code_challenge`**, **`code_challenge_method=S256`**, `state`, and `nonce`. Only public values go in this URL.
3. **Login + consent** happen on Auth0. Auth0 stores the challenge with the pending code.
4. **Redirect back: GET `/callback?code=...&state=...`.** The single-use authorization code is in the URL. The page calls `handleRedirectCallback()`, which checks that `state` matches.
5. **POST `https://<domain>/oauth/token`.** In the Network tab, look at the request payload: `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, and **`code_verifier`**. No client secret. Auth0 hashes the verifier and compares it to the stored challenge. It returns `access_token`, `id_token`, `expires_in` (no refresh token, since `useRefreshTokens` is off).
6. **Calling the API.** **Call protected API** runs `getTokenSilently({ authorizationParams: { audience } })` (served from the in-memory cache) and sends `GET /api/private` with header `Authorization: Bearer <access_token>`.
7. **API validation.** `express-oauth2-jwt-bearer` fetches `https://<domain>/.well-known/jwks.json`, verifies the RS256 signature, and checks `iss` = `https://<domain>/` and `aud` = `https://oauth-poc-api` (and expiry). No token → 401. Valid token without the required scope → 403.

**Inspect the JWT:** copy the access token from the page (or from the `/oauth/token` response) into https://jwt.io. It's signed, not encrypted, so you can read the header (`alg: RS256`, `kid`) and the payload (`iss`, `sub`, `aud`, `exp`, `iat`, `scope`, `azp`).

## Files

```
auth0-poc/
  server.js                  Express: serves client + config, API routes with JWT validation
  public/index.html          SPA client (Auth0 SPA SDK from CDN)
  auth_config.example.json   placeholders; copy to auth_config.json
  package.json
  README.md
```

## Troubleshooting
- **"Callback URL mismatch"**: the Allowed Callback URLs must be exactly `http://localhost:3000/callback`.
- **`/api/private` returns 401 after login**: `audience` in `auth_config.json` must equal the API identifier, and the token must be issued for it. Check the `aud` claim at jwt.io.
- **`invalid_token`/issuer errors**: `domain` must be the tenant domain with no `https://` and no trailing slash.
- **Logout error**: Allowed Logout URLs must include `http://localhost:3000`.

## Cloudflare Worker deployment

`worker.js` serves the SPA and JWT-verified API routes under `/auth0/`. Deploy it with `wrangler deploy` (routes are in `wrangler.toml`).

In the Auth0 application settings, add these production URLs alongside the localhost ones:

- **Allowed Callback URLs:** `https://travisheppe.com/auth0/callback`, `https://www.travisheppe.com/auth0/callback`
- **Allowed Logout URLs:** `https://travisheppe.com/auth0/`, `https://www.travisheppe.com/auth0/`
- **Allowed Web Origins:** `https://travisheppe.com`, `https://www.travisheppe.com`
