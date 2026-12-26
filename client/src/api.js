const BASE = 'http://localhost:4000/api';
let token = null; // sirf memory mein, localStorage mein nahi
export const setToken = (t) => { token = t; };

export async function api(path, method = 'GET', body) {
  const r = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token && { Authorization: 'Bearer ' + token }) },
    body: body && JSON.stringify(body),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Request failed');
  return d;
}
// Upload encrypted bytes. The encrypted name/type/key travels in a header.
export async function uploadFile(bytes, meta) {
  const r = await fetch(BASE + '/files', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream', 'x-meta': meta, Authorization: 'Bearer ' + token },
    body: bytes,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'Upload failed');
  return d;
}

export async function downloadFile(id) {
  const r = await fetch(BASE + '/files/' + id, { headers: { Authorization: 'Bearer ' + token } });
  if (!r.ok) throw new Error('Download failed');
  return r.arrayBuffer();
}