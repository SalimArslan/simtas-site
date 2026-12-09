import { CONTENT } from '../../../lib/auth.js';

// Site içeriği: önce panelden kaydedilen sürüm, yoksa depodaki /content/*.json
export async function onRequestGet({ params, env, request }) {
  const name = params.name;
  if (!CONTENT.includes(name)) return new Response('Not found', { status: 404 });
  let body = env.DB ? await env.DB.get('content:' + name) : null;
  if (!body) {
    const r = await env.ASSETS.fetch(new URL('/content/' + name + '.json', request.url));
    body = await r.text();
  }
  return new Response(body, {
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache' },
  });
}
