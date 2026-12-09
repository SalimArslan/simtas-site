// Yönetim paneli için ortak yardımcılar (Cloudflare Pages Functions)
const enc = new TextEncoder();

export const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });

export const rand = (n = 32) => {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map((x) => x.toString(16).padStart(2, '0')).join('');
};

export async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(salt), iterations: 100000, hash: 'SHA-256' },
    key,
    256,
  );
  return btoa(String.fromCharCode(...new Uint8Array(bits)));
}

export function eq(a, b) {
  a = String(a); b = String(b);
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}

const SESSION_TTL = 60 * 60 * 24 * 7; // 7 gün

export function readCookie(request, name) {
  const c = request.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}

export async function getSession(request, env) {
  const sid = readCookie(request, 'sid');
  if (!sid || !/^[a-f0-9]{64}$/.test(sid)) return null;
  const s = await env.DB.get('sess:' + sid, { type: 'json' });
  return s ? { ...s, sid } : null;
}

export async function startSession(env, user) {
  const sid = rand(32);
  await env.DB.put('sess:' + sid, JSON.stringify({ user, at: Date.now() }), { expirationTtl: SESSION_TTL });
  return json(
    { ok: true, user },
    200,
    { 'set-cookie': `sid=${sid}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL}` },
  );
}

export const clearCookie = { 'set-cookie': 'sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' };

export const CONTENT = ['site', 'projeler', 'taslar'];
