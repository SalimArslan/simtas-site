import { json, rand, hashPw, eq, getSession, startSession, clearCookie, CONTENT } from '../../../lib/auth.js';

const IMG_TYPES = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };
const MAX_FAILS = 10;

export async function onRequest({ request, env, params }) {
  const path = (params.path || []).join('/');
  const method = request.method;
  if (!env.DB) return json({ error: 'Veri deposu bağlı değil.' }, 500);

  // Başka sitelerden gelen istekleri reddet
  if (method !== 'GET') {
    const origin = request.headers.get('origin');
    if (!origin || new URL(origin).host !== new URL(request.url).host) return json({ error: 'Geçersiz istek.' }, 403);
  }

  const auth = await env.DB.get('auth', { type: 'json' });

  if (path === 'status' && method === 'GET') {
    const s = auth ? await getSession(request, env) : null;
    return json({ setup: !auth, loggedIn: !!s, user: s ? s.user : null });
  }

  if (path === 'setup' && method === 'POST') {
    if (auth) return json({ error: 'Hesap zaten oluşturulmuş.' }, 403);
    const { user, password } = await request.json().catch(() => ({}));
    const err = check(user, password);
    if (err) return json({ error: err }, 400);
    const salt = rand(16);
    await env.DB.put('auth', JSON.stringify({ user: user.trim(), salt, hash: await hashPw(password, salt) }));
    return startSession(env, user.trim());
  }

  if (path === 'login' && method === 'POST') {
    if (!auth) return json({ error: 'Önce hesap oluşturun.' }, 400);
    const ip = request.headers.get('cf-connecting-ip') || 'x';
    const failKey = 'fail:' + ip;
    const fails = Number((await env.DB.get(failKey)) || 0);
    if (fails >= MAX_FAILS) return json({ error: 'Çok fazla hatalı deneme. 15 dakika sonra tekrar deneyin.' }, 429);
    const { user, password } = await request.json().catch(() => ({}));
    const ok = typeof user === 'string' && typeof password === 'string' &&
      eq(user.trim().toLocaleLowerCase('tr'), auth.user.toLocaleLowerCase('tr')) &&
      eq(await hashPw(password, auth.salt), auth.hash);
    if (!ok) {
      await env.DB.put(failKey, String(fails + 1), { expirationTtl: 900 });
      return json({ error: 'Kullanıcı adı veya şifre hatalı.' }, 401);
    }
    await env.DB.delete(failKey);
    return startSession(env, auth.user);
  }

  // Bundan sonrası giriş gerektirir
  const s = auth ? await getSession(request, env) : null;
  if (!s) return json({ error: 'Oturum kapalı. Lütfen tekrar giriş yapın.' }, 401);

  if (path === 'logout' && method === 'POST') {
    await env.DB.delete('sess:' + s.sid);
    return json({ ok: true }, 200, clearCookie);
  }

  if (path.startsWith('save/') && method === 'POST') {
    const name = path.slice(5);
    if (!CONTENT.includes(name)) return json({ error: 'Bilinmeyen içerik.' }, 404);
    const body = await request.text();
    if (body.length > 3_000_000) return json({ error: 'İçerik çok büyük.' }, 413);
    try { JSON.parse(body); } catch { return json({ error: 'İçerik bozuk.' }, 400); }
    // Önceki sürümü yedekle (geri alma için)
    const prev = await env.DB.get('content:' + name);
    if (prev) await env.DB.put('backup:' + name, prev);
    await env.DB.put('content:' + name, body);
    return json({ ok: true });
  }

  if (path === 'upload' && method === 'POST') {
    const ct = (request.headers.get('content-type') || '').split(';')[0];
    const ext = IMG_TYPES[ct];
    if (!ext) return json({ error: 'Sadece JPG, PNG veya WEBP yüklenebilir.' }, 415);
    const buf = await request.arrayBuffer();
    if (buf.byteLength > 5_000_000) return json({ error: 'Görsel 5 MB’tan büyük olamaz.' }, 413);
    const id = rand(10) + '.' + ext;
    await env.DB.put('img:' + id, buf, { metadata: { ct } });
    return json({ path: '/u/' + id });
  }

  if (path === 'password' && method === 'POST') {
    const { current, next, user } = await request.json().catch(() => ({}));
    if (!eq(await hashPw(String(current || ''), auth.salt), auth.hash)) return json({ error: 'Mevcut şifre hatalı.' }, 401);
    const newUser = (user || auth.user).trim();
    const err = check(newUser, next);
    if (err) return json({ error: err }, 400);
    const salt = rand(16);
    await env.DB.put('auth', JSON.stringify({ user: newUser, salt, hash: await hashPw(next, salt) }));
    return json({ ok: true, user: newUser });
  }

  return json({ error: 'Bulunamadı.' }, 404);
}

function check(user, password) {
  if (typeof user !== 'string' || user.trim().length < 3 || user.trim().length > 40) return 'Kullanıcı adı 3-40 karakter olmalı.';
  if (typeof password !== 'string' || password.length < 8) return 'Şifre en az 8 karakter olmalı.';
  if (password.length > 200) return 'Şifre çok uzun.';
  return null;
}
