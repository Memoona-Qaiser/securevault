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
  if (!r.ok) throw new Error(d.error || 'Request fail ho gayi');
  return d;
}
