// Sign-in: Google proves the address (authorization code flow with PKCE); the operator table says who may enter.
import express from 'express';
import * as oidc from 'openid-client';
import { sign, verify, parseCookies, cookie, clearCookie } from './lib/session.js';
import { decideEntry } from './lib/guard.js';

const SESSION = 'af_session';
const FLOW = 'af_flow';
const DAY = 12 * 3600;

const escapeHtml = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function page(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title><link rel="icon" href="/static/logo.svg"><link rel="stylesheet" href="/static/console.css"></head>
<body class="af-plain"><main class="af-signin"><img src="/static/logo.svg" alt="" width="56" height="65"><h1>AegisForge</h1>${body}</main></body></html>`;
}

export function createAuth({ config, pool, discover = () => oidc.discovery(new URL('https://accounts.google.com'), config.googleClientId, config.googleClientSecret) }) {
  const router = express.Router();
  let oidcConfig = null;
  const getOidc = async () => (oidcConfig ??= await discover());
  const redirectUri = `${config.consoleUrl}/auth/callback`;

  const sessionOf = (req) => {
    const token = parseCookies(req.headers.cookie || '')[SESSION];
    const payload = verify(token, config.sessionSecret);
    return payload?.email ? payload : null;
  };

  /** Everything behind this needs a signed-in operator. */
  function requireSession(req, res, next) {
    const session = sessionOf(req);
    if (session) {
      req.operator = session.email;
      return next();
    }
    if (req.originalUrl.startsWith('/api/')) return res.status(401).json({ error: 'Your sign-in has ended. Sign in again.' });
    return res.redirect('/auth/login');
  }

  const startSession = (res, email) =>
    res.append('Set-Cookie', cookie(SESSION, sign({ email }, config.sessionSecret, DAY), { maxAge: DAY, secure: config.secureCookies }));

  router.get('/auth/login', (req, res) => {
    if (sessionOf(req)) return res.redirect('/admin');
    const dev = config.devLogin
      ? '<p><a class="af-btn ghost" href="/auth/dev">Development sign-in</a></p><p class="af-note">Development mode. This button does not exist in production.</p>'
      : '';
    const google = config.googleClientId ? '<p><a class="af-btn" href="/auth/google">Sign in with Google</a></p>' : '';
    res.type('html').send(page('Sign in', `<p class="af-lede">Sign in to see what your servers are doing.</p>${google}${dev}`));
  });

  router.get('/auth/google', async (_req, res, next) => {
    try {
      const c = await getOidc();
      const verifier = oidc.randomPKCECodeVerifier();
      const flow = { verifier, state: oidc.randomState(), nonce: oidc.randomNonce() };
      const params = {
        redirect_uri: redirectUri,
        scope: 'openid email',
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: 'S256',
        state: flow.state,
        nonce: flow.nonce,
      };
      if (config.allowedDomain) params.hd = config.allowedDomain;
      res.append('Set-Cookie', cookie(FLOW, sign(flow, config.sessionSecret, 600), { maxAge: 600, secure: config.secureCookies }));
      res.redirect(oidc.buildAuthorizationUrl(c, params).href);
    } catch (e) {
      next(e);
    }
  });

  router.get('/auth/callback', async (req, res) => {
    const flow = verify(parseCookies(req.headers.cookie || '')[FLOW], config.sessionSecret);
    res.append('Set-Cookie', clearCookie(FLOW, config.secureCookies));
    const denied = (why) => res.status(403).type('html').send(page('Not allowed', `<p class="af-lede">${escapeHtml(why)}</p><p><a class="af-btn ghost" href="/auth/login">Back</a></p>`));
    if (!flow) return denied('That sign-in took too long or did not start here. Try again.');
    try {
      const c = await getOidc();
      const tokens = await oidc.authorizationCodeGrant(c, new URL(`${redirectUri}?${req.url.split('?')[1] || ''}`), {
        pkceCodeVerifier: flow.verifier, expectedState: flow.state, expectedNonce: flow.nonce,
      });
      const claims = tokens.claims();
      const email = String(claims?.email || '').toLowerCase();
      const known = email
        ? (await pool.query('SELECT 1 FROM aegis.operator WHERE email = $1', [email])).rowCount > 0
        : false;
      const entry = decideEntry({ email, emailVerified: claims?.email_verified, allowedDomain: config.allowedDomain, isOperator: known });
      if (!entry.ok) return denied(entry.why);
      startSession(res, entry.email);
      res.redirect('/admin');
    } catch (e) {
      console.error('sign-in failed', e?.message);
      denied('Google could not confirm who you are. Try again.');
    }
  });

  router.get('/auth/dev', (req, res) => {
    if (!config.devLogin) return res.status(404).end();
    startSession(res, config.devEmail);
    res.redirect('/admin');
  });

  router.get('/auth/logout', (_req, res) => {
    res.append('Set-Cookie', clearCookie(SESSION, config.secureCookies));
    res.redirect('/auth/login');
  });

  return { router, requireSession, sessionOf };
}
