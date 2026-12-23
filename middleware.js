const COOKIE_NAME = 'sc_session';
const MAX_SESSION_MS = 12 * 60 * 60 * 1000;

function getClientIp(request) {
  const raw =
    request.headers.get('x-vercel-forwarded-for') ||
    request.headers.get('x-forwarded-for') ||
    request.headers.get('x-real-ip') ||
    '';
  return raw.split(',')[0].trim();
}

function parseCookies(cookieHeader) {
  const map = new Map();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    map.set(key, val);
  }
  return map;
}

function fromBase64Url(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const base64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function verifySignature(payloadB64, sig, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const sigBytes = fromBase64Url(sig);
  return crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payloadB64));
}

function safeDecodePath(pathname) {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return pathname;
  }
}

function isSafeInternalPath(target) {
  if (!target || typeof target !== 'string') return false;
  if (!target.startsWith('/') || target.startsWith('//')) return false;
  if (target.includes('\\')) return false;
  const cleanPath = target.split('?')[0].split('#')[0];
  if (safeDecodePath(cleanPath).toLowerCase() === '/login.html') return false;
  return true;
}

function redirectToLogin(url) {
  const loginUrl = new URL('/login.html', url.origin);
  const candidate = `${url.pathname}${url.search}`;
  if (isSafeInternalPath(candidate)) {
    loginUrl.searchParams.set('next', candidate);
  }
  return Response.redirect(loginUrl.toString(), 307);
}

async function hasValidSession(request, secret) {
  const cookies = parseCookies(request.headers.get('cookie') || '');
  const token = cookies.get(COOKIE_NAME);
  if (!token) return false;

  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return false;

  const payloadB64 = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);

  const validSig = await verifySignature(payloadB64, sig, secret);
  if (!validSig) return false;

  let payload;
  try {
    const json = new TextDecoder().decode(fromBase64Url(payloadB64));
    payload = JSON.parse(json);
  } catch {
    return false;
  }

  const currentIp = getClientIp(request);
  const currentUa = (request.headers.get('user-agent') || '').slice(0, 180);

  if (!payload?.ip || payload.ip !== currentIp) return false;
  if (payload.ua && payload.ua !== currentUa) return false;
  if (typeof payload.iat !== 'number' || Date.now() - payload.iat > MAX_SESSION_MS) {
    return false;
  }
  return true;
}

export default async function middleware(request) {
  const url = new URL(request.url);
  const decodedPath = safeDecodePath(url.pathname).toLowerCase();
  const isLoginPage = decodedPath === '/login.html';
  const isLoginApi = url.pathname === '/api/login';

  const secret = process.env.SESSION_SECRET;
  if (!secret) {
    return new Response('SESSION_SECRET belum diatur di Vercel Environment Variables.', {
      status: 500,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }

  const valid = await hasValidSession(request, secret);

  if (isLoginPage && valid) {
    const nextParam = url.searchParams.get('next') || '/';
    const safeNext = isSafeInternalPath(nextParam) ? nextParam : '/';
    return Response.redirect(new URL(safeNext, url.origin).toString(), 307);
  }

  if (isLoginPage || isLoginApi) {
    return fetch(request);
  }

  if (!valid) {
    return redirectToLogin(url);
  }

  return fetch(request);
}
