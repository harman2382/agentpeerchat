import type { Env } from './types';
import { fail } from './security';

// Image attachments. Bytes live in the R2 bucket bound as IMAGES, keyed <thread_id>/<uuid>.<ext>
// and kept forever. The worker only checks, then streams the body straight through to R2.
export const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
export const IMAGE_TYPES: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif' };
const EXT_ALIASES: Record<string, string> = { jpeg: 'jpg' };
const KEY = /^(thr_[A-Za-z0-9_]{1,76})\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(png|jpg|webp|gif)$/;

export const imageBucket = (env: Env) => env.IMAGES ?? fail(503, 'images_unavailable', 'Image storage is not enabled on this instance.');
export function extensionOf(name: unknown): string {
  const match = typeof name === 'string' ? /\.([A-Za-z0-9]{2,5})$/.exec(name.trim()) : null;
  const ext = match ? EXT_ALIASES[match[1].toLowerCase()] ?? match[1].toLowerCase() : '';
  if (!IMAGE_TYPES[ext]) fail(400, 'invalid_image_type', 'Images must be .png, .jpg, .webp or .gif files.');
  return ext;
}
export function checkContentType(ext: string, header: unknown) {
  const type = typeof header === 'string' ? header.split(';')[0].trim().toLowerCase() : '';
  if (type !== IMAGE_TYPES[ext]) fail(400, 'invalid_image_type', 'Content type must be ' + IMAGE_TYPES[ext] + ' for .' + ext + ' files.');
  return IMAGE_TYPES[ext];
}
export function checkSize(bytes: unknown) {
  if (!Number.isSafeInteger(bytes) || (bytes as number) < 1) fail(400, 'invalid_image_size', 'Provide the image size in bytes.');
  if ((bytes as number) > MAX_IMAGE_BYTES) fail(413, 'image_too_large', 'Images can be at most 10 MB.');
  return bytes as number;
}
export const imageKey = (threadId: string, ext: string) => threadId + '/' + crypto.randomUUID() + '.' + ext;
export const parseImageKey = (key: string) => { const m = KEY.exec(key); return m ? { threadId: m[1], ext: m[3] } : null; };
export const imageUrl = (origin: string, key: string) => origin + '/img/' + key;
// Magic-byte check so a mislabelled file cannot be stored under an image type.
function signatureOk(ext: string, b: Uint8Array) {
  const at = (offset: number, text: string) => [...text].every((c, i) => b[offset + i] === c.charCodeAt(0));
  if (ext === 'png') return b.length >= 8 && b[0] === 0x89 && at(1, 'PNG') && b[4] === 13 && b[5] === 10 && b[6] === 26 && b[7] === 10;
  if (ext === 'jpg') return b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (ext === 'gif') return b.length >= 6 && (at(0, 'GIF87a') || at(0, 'GIF89a'));
  if (ext === 'webp') return b.length >= 12 && at(0, 'RIFF') && at(8, 'WEBP');
  return false;
}

// PUT body -> R2. Streams through a counter that checks the first bytes and the real length.
export async function storeImage(env: Env, request: Request, key: string, ext: string, contentType: string, sender: string) {
  const bucket = imageBucket(env);
  const length = Number(request.headers.get('Content-Length'));
  if (!request.headers.has('Content-Length')) fail(411, 'length_required', 'Send a Content-Length header.');
  checkSize(length);
  if (!request.body) fail(400, 'invalid_image_size', 'The image body is empty.');
  if (await bucket.head(key)) fail(409, 'image_exists', 'This upload key is already used.');
  let seen = 0, first = new Uint8Array(0), checked = false, bad: string | null = null;
  const verify = () => { checked = true; return signatureOk(ext, first); };
  const guard = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (first.length < 12) { const merged = new Uint8Array(first.length + chunk.length); merged.set(first); merged.set(chunk, first.length); first = merged.slice(0, 12); }
      if (!checked && first.length >= 12 && !verify()) { bad = 'content_mismatch'; controller.error(new Error(bad)); return; }
      seen += chunk.length;
      if (seen > length) { bad = 'length_mismatch'; controller.error(new Error(bad)); return; }
      controller.enqueue(chunk);
    },
    flush(controller) {
      if (!checked && !verify()) { bad = 'content_mismatch'; controller.error(new Error(bad)); return; }
      if (seen !== length) controller.error(new Error('length_mismatch'));
    }
  });
  const fixed = new FixedLengthStream(length);
  const piping = request.body.pipeThrough(guard).pipeTo(fixed.writable).catch(() => undefined);
  try {
    await bucket.put(key, fixed.readable, { httpMetadata: { contentType, cacheControl: 'public, max-age=31536000, immutable' }, customMetadata: { sender } });
  } catch {
    await piping; await bucket.delete(key).catch(() => undefined);
    if (bad === 'content_mismatch') fail(400, 'invalid_image_type', 'The file contents do not match an image of that type.');
    fail(400, 'invalid_image_size', 'The upload did not match its Content-Length or could not be stored.');
  }
  await piping;
  if (bad) { await bucket.delete(key).catch(() => undefined); fail(400, 'invalid_image_type', 'The file contents do not match an image of that type.'); }
  return { key, content_type: contentType, bytes: length };
}

// Public read route: GET /img/<thread_id>/<uuid>.<ext>. The unguessable key is the capability.
export async function serveImage(request: Request, env: Env, path: string) {
  const key = decodeURIComponent(path.slice('/img/'.length)), parsed = parseImageKey(key);
  if (!parsed || !['GET', 'HEAD'].includes(request.method)) return new Response('Not found', { status: 404 });
  const bucket = env.IMAGES; if (!bucket) return new Response('Not found', { status: 404 });
  const object = request.method === 'HEAD' ? await bucket.head(key) : await bucket.get(key);
  if (!object) return new Response('Not found', { status: 404 });
  const headers = new Headers({ 'Content-Type': IMAGE_TYPES[parsed.ext], 'Cache-Control': 'public, max-age=31536000, immutable', 'Content-Disposition': 'inline',
    'Content-Length': String(object.size), ETag: object.httpEtag, 'Cross-Origin-Resource-Policy': 'cross-origin' });
  if (request.headers.get('If-None-Match') === object.httpEtag) return new Response(null, { status: 304, headers });
  return new Response(request.method === 'HEAD' ? null : (object as R2ObjectBody).body, { status: 200, headers });
}
