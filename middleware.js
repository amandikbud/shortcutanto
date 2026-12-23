import { NextResponse } from 'next/server';

const COOKIE_NAME = 'sc_session';
const MAX_SESSION_MS = 12 * 60 * 60 * 1000;

function getClientIp(req) {
  const vercelIp = req.headers.get('x-vercel-forwarded-for');
  const forwarded = req.headers.get('x-forwarded-for');
  const raw = vercelIp || forwarded || req.ip || '';
  return raw.split(',')[0].trim();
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

function redirectToLogin(req) {
  const loginUrl = new URL('/login.html', req.url);
  const rawPath = req.nextUrl.pathname;
  const search = req.nextUrl.search || '';
  const candidate = `${rawPath}${search}`;

  if (isSafeInternalPath(candidate)) {
    loginUrl.searchParams.set('next', candidate);
  }
  return NextResponse.redirect(loginUrl);
}

async function hasValidSession(req) {
  const secret = process.env.SESSION_SECRET;
  if (!secret) return { ok: false, misconfigured: true };

  const token = req.cookies.get(COOKIE_NAME)?.value;
  if (!token) return { ok: false };

  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return { ok: false };

  const payloadB64 = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);

  const validSig = await verifySignature(payloadB64, sig, secret);
  if (!validSig) return { ok: false };

  let payload;
  try {
    const json = new TextDecoder().decode(fromBase64Url(payloadB64));
    payload = JSON.parse(json);
  } catch {
    return { ok: false };
  }

  const currentIp = getClientIp(req);
  const currentUa = (req.headers.get('user-agent') || '').slice(0, 180);

  if (!payload?.ip || payload.ip !== currentIp) return { ok: false };
  if (payload.ua && payload.ua !== currentUa) return { ok: false };
  if (typeof payload.iat !== 'number' || Date.now() - payload.iat > MAX_SESSION_MS) {
    return { ok: false };
  }

  return { ok: true };
}

export async function middleware(req) {
  const decodedPath = safeDecodePath(req.nextUrl.pathname).toLowerCase();
  const isLoginPage = decodedPath === '/login.html';
  const isLoginApi = req.nextUrl.pathname === '/api/login';

  const session = await hasValidSession(req);
  if (session.misconfigured) {
    return new NextResponse('SESSION_SECRET belum diatur', { status: 500 });
  }

  if (isLoginPage && session.ok) {
    const nextParam = req.nextUrl.searchParams.get('next') || '/';
    const safeNext = isSafeInternalPath(nextParam) ? nextParam : '/';
    return NextResponse.redirect(new URL(safeNext, req.url));
  }

  if (isLoginPage || isLoginApi) {
    return NextResponse.next();
  }

  if (!session.ok) {
    return redirectToLogin(req);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
