const SESSION_TTL_SECONDS = 12 * 60 * 60;
const PIN_ATTEMPT_WINDOW_SECONDS = 15 * 60;
const MAX_PIN_ATTEMPTS = 5;
const MAX_STATE_BYTES = 900000;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}

function base64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function createToken(expiry, secret) {
  const payload = String(expiry);
  const key = await importHmacKey(secret);
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return `${payload}.${base64Url(new Uint8Array(signature))}`;
}

async function verifyToken(token, secret) {
  const parts = token.split('.');
  if (parts.length !== 2 || !/^\d+$/.test(parts[0])) return false;
  const expiry = Number(parts[0]);
  if (!Number.isSafeInteger(expiry) || expiry <= Math.floor(Date.now() / 1000)) return false;
  const signature = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = signature + '='.repeat((4 - signature.length % 4) % 4);
  let bytes;
  try {
    bytes = Uint8Array.from(atob(padded), character => character.charCodeAt(0));
  } catch {
    return false;
  }
  const key = await importHmacKey(secret);
  return crypto.subtle.verify('HMAC', key, bytes, new TextEncoder().encode(parts[0]));
}

async function getIpHash(request, secret) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = await importHmacKey(secret);
  const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(ip));
  return base64Url(new Uint8Array(digest));
}

async function authenticate(request, env) {
  const authorization = request.headers.get('Authorization') || '';
  const match = authorization.match(/^Bearer (.+)$/);
  return match && verifyToken(match[1], env.SESSION_SECRET);
}

async function handleAuth(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'invalid_request' }, 400);
  }
  if (typeof body.pin !== 'string' || !/^\d{4}$/.test(body.pin)) {
    return jsonResponse({ error: 'invalid_pin' }, 401);
  }

  const now = Math.floor(Date.now() / 1000);
  const ipHash = await getIpHash(request, env.SESSION_SECRET);
  const attempt = await env.DB.prepare(
    `INSERT INTO pin_attempts (ip_hash, window_started_at, attempts, blocked_until)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(ip_hash) DO UPDATE SET
       window_started_at = CASE
         WHEN pin_attempts.window_started_at <= ? THEN ? ELSE pin_attempts.window_started_at END,
       attempts = CASE
         WHEN pin_attempts.window_started_at <= ? THEN 1 ELSE pin_attempts.attempts + 1 END,
       blocked_until = CASE
         WHEN pin_attempts.window_started_at <= ? THEN 0
         WHEN pin_attempts.attempts + 1 >= ? THEN ? ELSE 0 END
     WHERE pin_attempts.blocked_until <= ?
     RETURNING attempts`
  ).bind(
    ipHash, now, 1, 0,
    now - PIN_ATTEMPT_WINDOW_SECONDS, now,
    now - PIN_ATTEMPT_WINDOW_SECONDS,
    now - PIN_ATTEMPT_WINDOW_SECONDS, MAX_PIN_ATTEMPTS,
    now + PIN_ATTEMPT_WINDOW_SECONDS, now
  ).first();
  if (!attempt) return jsonResponse({ error: 'try_later' }, 429);

  if (body.pin !== env.ACCESS_PIN) return jsonResponse({ error: 'invalid_pin' }, 401);

  await env.DB.prepare('DELETE FROM pin_attempts WHERE ip_hash = ?').bind(ipHash).run();
  const expiry = now + SESSION_TTL_SECONDS;
  return jsonResponse({ token: await createToken(expiry, env.SESSION_SECRET), expiresAt: expiry });
}

async function handleState(request, env) {
  if (!await authenticate(request, env)) return jsonResponse({ error: 'unauthorized' }, 401);

  if (request.method === 'GET') {
    const row = await env.DB.prepare(
      'SELECT state_json, revision FROM app_state WHERE id = 1'
    ).first();
    return jsonResponse(row
      ? { state: JSON.parse(row.state_json), revision: row.revision }
      : { state: null, revision: 0 });
  }

  if (request.method !== 'PUT') return jsonResponse({ error: 'method_not_allowed' }, 405);

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: 'invalid_request' }, 400);
  }
  if (!body || !body.state || !Array.isArray(body.state.products) ||
      !body.state.days || typeof body.state.days !== 'object' ||
      Array.isArray(body.state.days) || !Number.isSafeInteger(body.revision) ||
      body.revision < 0) {
    return jsonResponse({ error: 'invalid_state' }, 400);
  }

  const stateJson = JSON.stringify(body.state);
  if (new TextEncoder().encode(stateJson).length > MAX_STATE_BYTES) {
    return jsonResponse({ error: 'state_too_large' }, 413);
  }

  const now = new Date().toISOString();
  if (body.revision === 0) {
    const inserted = await env.DB.prepare(
      `INSERT INTO app_state (id, state_json, revision, updated_at)
       VALUES (1, ?, 1, ?)
       ON CONFLICT(id) DO NOTHING`
    ).bind(stateJson, now).run();
    if (inserted.meta.changes === 0) return jsonResponse({ error: 'revision_conflict' }, 409);
    return jsonResponse({ revision: 1 });
  }

  const updated = await env.DB.prepare(
    `UPDATE app_state
     SET state_json = ?, revision = revision + 1, updated_at = ?
     WHERE id = 1 AND revision = ?`
  ).bind(stateJson, now, body.revision).run();
  if (updated.meta.changes === 0) return jsonResponse({ error: 'revision_conflict' }, 409);
  return jsonResponse({ revision: body.revision + 1 });
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  if (url.pathname === '/api/auth' && request.method === 'POST') {
    if (!env.ACCESS_PIN || !/^\d{4}$/.test(env.ACCESS_PIN) || !env.SESSION_SECRET) {
      return jsonResponse({ error: 'server_not_configured' }, 503);
    }
    return handleAuth(request, env);
  }
  if (url.pathname === '/api/state') {
    if (!env.SESSION_SECRET || !env.DB) return jsonResponse({ error: 'server_not_configured' }, 503);
    return handleState(request, env);
  }
  return jsonResponse({ error: 'not_found' }, 404);
}
