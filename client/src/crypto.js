const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toUrl = (s) => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromUrl = (s) => s.replace(/-/g, '+').replace(/_/g, '/');

export const newSalt = () => b64(crypto.getRandomValues(new Uint8Array(16)));

// Master password -> PBKDF2 -> masterKey -> HKDF -> encKey (kabhi server ko nahi jati) + authKey (server ko jati hai)
export async function deriveKeys(password, saltB64) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: 600000, hash: 'SHA-256' }, base, 256);
  const master = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const p = (label) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: enc.encode(label) });
  const encKey = await crypto.subtle.deriveKey(p('enc'), master, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const authKey = b64(await crypto.subtle.deriveBits(p('auth'), master, 256));
  return { encKey, authKey };
}

// Har baar naya 12-byte IV; store format: base64(IV + ciphertext)
export async function encrypt(key, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return b64(out);
}
export async function decrypt(key, blob) {
  const all = unb64(blob);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12) }, key, all.slice(12));
  return dec.decode(pt);
}

// Sharing: naya random key, URL fragment mein jata hai
export async function makeShare(text) {
  const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const blob = await encrypt(k, text);
  return { blob, key: toUrl(b64(await crypto.subtle.exportKey('raw', k))) };
}
export async function openShare(blob, keyUrl) {
  const k = await crypto.subtle.importKey('raw', unb64(fromUrl(keyUrl)), 'AES-GCM', false, ['decrypt']);
  return decrypt(k, blob);
}

// HIBP k-anonymity: sirf SHA-1 ke pehle 5 characters bhejte hain
export async function pwnedCount(password) {
  const h = [...new Uint8Array(await crypto.subtle.digest('SHA-1', enc.encode(password)))]
    .map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();
  try {
    const t = await (await fetch('https://api.pwnedpasswords.com/range/' + h.slice(0, 5))).text();
    const line = t.split('\n').find((l) => l.startsWith(h.slice(5)));
    return line ? parseInt(line.split(':')[1], 10) : 0;
  } catch { return 0; } // network na ho to save block nahi karte
}

export function randomPassword(n = 18) {
  const set = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*';
  const a = crypto.getRandomValues(new Uint32Array(n));
  return [...a].map((x) => set[x % set.length]).join('');
}
// ---------- File encryption ----------
// Each file gets its own random key. The file key is stored inside the encrypted metadata,
// so only someone with the master password (encKey) can open it.
export async function encryptFile(encKey, file) {
  const fileKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const data = new Uint8Array(await file.arrayBuffer());
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, fileKey, data));
  const bytes = new Uint8Array(12 + ct.length);
  bytes.set(iv);
  bytes.set(ct, 12);
  const rawKey = b64(await crypto.subtle.exportKey('raw', fileKey));
  const meta = await encrypt(encKey, JSON.stringify({
    name: file.name,
    type: file.type || 'application/octet-stream',
    size: file.size,
    key: rawKey,
  }));
  return { bytes, meta };
}

export async function readMeta(encKey, metaBlob) {
  const m = JSON.parse(await decrypt(encKey, metaBlob));
  return { name: m.name, type: m.type, size: m.size };
}

export async function decryptFile(encKey, metaBlob, bytes) {
  const m = JSON.parse(await decrypt(encKey, metaBlob));
  const fileKey = await crypto.subtle.importKey('raw', unb64(m.key), 'AES-GCM', false, ['decrypt']);
  const all = new Uint8Array(bytes);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12) }, fileKey, all.slice(12));
  return { blob: new Blob([pt], { type: m.type }), name: m.name, type: m.type };
}