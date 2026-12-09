// Panelden yüklenen görselleri sunar
export async function onRequestGet({ params, env, request, waitUntil }) {
  const id = params.id;
  if (!/^[a-f0-9]{20}\.(jpg|png|webp)$/.test(id)) return new Response('Not found', { status: 404 });
  const cache = caches.default;
  const hit = await cache.match(request);
  if (hit) return hit;
  const { value, metadata } = await env.DB.getWithMetadata('img:' + id, { type: 'arrayBuffer' });
  if (!value) return new Response('Not found', { status: 404 });
  const res = new Response(value, {
    headers: {
      'content-type': (metadata && metadata.ct) || 'image/jpeg',
      'cache-control': 'public, max-age=31536000, immutable',
    },
  });
  waitUntil(cache.put(request, res.clone()));
  return res;
}
