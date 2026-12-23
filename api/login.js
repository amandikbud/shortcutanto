import crypto from 'crypto';

const COOKIE_NAME = 'sc_session';

function getClientIp(req) {
  const vercelIp = req.headers['x-vercel-forwarded-for'];
  const forwarded = req.headers['x-forwarded-for'];
  const raw =
    (typeof vercelIp === 'string' && vercelIp) ||
    (typeof forwarded === 'string' && forwarded) ||
    req.socket?.remoteAddress ||
    '';
  return raw.split(',')[0].trim();
}

function signPayload(payloadB64, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(payloadB64)
    .digest('base64url');
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export default function handler(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ ok: false, error: 'Method not allowed' });
    return;
  }

  const expectedPassword = process.env.SITE_PASSWORD;
  const secret = process.env.SESSION_SECRET;

  if (!expectedPassword || !secret) {
    res.status(500).json({ ok: false, error: 'Server auth belum dikonfigurasi' });
    return;
  }

  let body = req.body;
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body);
    } catch {
      body = {};
    }
  }

  const password = String(body?.password ?? '');
  if (!safeEqual(password, expectedPassword)) {
    res.status(401).json({ ok: false, error: 'Password salah' });
    return;
  }

  const ip = getClientIp(req);
  const ua = String(req.headers['user-agent'] ?? '').slice(0, 180);
  const now = Date.now();

  const payload = { ip, ua, iat: now };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = signPayload(payloadB64, secret);
  const token = `${payloadB64}.${sig}`;

  const isHttps =
    req.headers['x-forwarded-proto'] === 'https' ||
    process.env.VERCEL === '1';

  const cookieParts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isHttps) cookieParts.push('Secure');

  res.setHeader('Set-Cookie', cookieParts.join('; '));
  res.status(200).json({ ok: true });
}