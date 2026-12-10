// One Express server that serves the SPA client, the config, and the API.
const fs = require('fs');
const path = require('path');
const express = require('express');
const { auth, requiredScopes } = require('express-oauth2-jwt-bearer');

const PORT = process.env.PORT || 3000;
const CONFIG_PATH = path.join(__dirname, 'auth_config.json');

// --- Load config (fail fast with a clear message) ---
if (!fs.existsSync(CONFIG_PATH)) {
  console.error(
    '\nERROR: auth_config.json not found.\n' +
    'Create it by copying the example and filling in your Auth0 values:\n' +
    '  cp auth_config.example.json auth_config.json\n'
  );
  process.exit(1);
}
let config;
try {
  config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
} catch (e) {
  console.error(`\nERROR: auth_config.json is not valid JSON: ${e.message}\n`);
  process.exit(1);
}
const missing = ['domain', 'clientId', 'audience'].filter((k) => !config[k]);
if (missing.length) {
  console.error(`\nERROR: auth_config.json is missing: ${missing.join(', ')}\n`);
  process.exit(1);
}

const app = express();

// Config for the browser (domain, clientId, audience are all public values).
app.get('/auth_config.json', (req, res) => res.sendFile(CONFIG_PATH));

// SPA client: "/" and the callback route serve the same page.
const indexHtml = path.join(__dirname, 'public', 'index.html');
app.get(['/', '/callback'], (req, res) => res.sendFile(indexHtml));

// --- API ---
app.get('/api/public', (req, res) => {
  res.json({ message: 'Public endpoint: no token needed.' });
});

// Validates RS256 access tokens: signature via the tenant JWKS, plus issuer and audience.
const checkJwt = auth({
  issuerBaseURL: `https://${config.domain}/`,
  audience: config.audience,
});

const claims = (req) => ({
  sub: req.auth?.payload?.sub,
  scope: req.auth?.payload?.scope,
});

app.get('/api/private', checkJwt, (req, res) => {
  res.json({ message: 'Private endpoint: your access token is valid.', ...claims(req) });
});

// Optional: also requires the "read:messages" permission in the token's scope claim.
app.get('/api/private-scoped', checkJwt, requiredScopes('read:messages'), (req, res) => {
  res.json({ message: 'Scoped endpoint: token has read:messages.', ...claims(req) });
});

// Turn JWT middleware errors into JSON (401 = no/invalid token, 403 = missing scope).
app.use('/api', (err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  res.status(status).json({ error: err.code || (status === 401 ? 'unauthorized' : 'error'), message: err.message });
});

app.listen(PORT, () => {
  console.log(`OAuth PoC running at http://localhost:${PORT}`);
  console.log(`  Auth0 domain: ${config.domain}   audience: ${config.audience}`);
});
