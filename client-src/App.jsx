import { useEffect, useRef, useState } from 'react';
import { api, setToken } from './api';
import * as C from './crypto';
import './index.css';

const Logo = () => (
  <svg viewBox="0 0 48 48" width="36" height="36" aria-hidden="true">
    <path d="M24 3 6 10v13c0 11 7.5 19 18 22 10.5-3 18-11 18-22V10Z" fill="#1a56db" />
    <circle cx="24" cy="21" r="5.5" fill="#fff" /><path d="M21.5 25h5l1.5 11h-8Z" fill="#fff" />
  </svg>
);

export default function App() {
  const [session, setSession] = useState(null); // { key } - sirf memory mein
  if (location.pathname.startsWith('/share/')) return <Shared id={location.pathname.split('/')[2]} />;
  const lock = () => { setToken(null); setSession(null); };
  return session ? <Vault encKey={session.key} onLock={lock} /> : <Login onDone={setSession} />;
}

function Login({ onDone }) {
  const [signup, setSignup] = useState(false);
  const [email, setEmail] = useState(''); const [pw, setPw] = useState(''); const [pw2, setPw2] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault(); setErr('');
    if (pw.length < 8) return setErr('Master password kam az kam 8 characters ka ho.');
    if (signup && pw !== pw2) return setErr('Dono passwords match nahi karte.');
    setBusy(true);
    try {
      let salt;
      if (signup) {
        salt = C.newSalt();
        const k = await C.deriveKeys(pw, salt);
        await api('/auth/signup', 'POST', { email, kdf_salt: salt, authKey: k.authKey });
      } else {
        salt = (await api('/auth/salt?email=' + encodeURIComponent(email))).kdf_salt;
      }
      const { encKey, authKey } = await C.deriveKeys(pw, salt);
      const { token } = await api('/auth/login', 'POST', { email, authKey });
      setToken(token); onDone({ key: encKey });
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  }

  return (
    <div className="center"><form className="card" onSubmit={submit}>
      <div className="brand"><Logo /> SecureVault</div>
      <h2>{signup ? 'Vault banao' : 'Welcome back'}</h2>
      <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      <input type="password" placeholder="Master password" value={pw} onChange={(e) => setPw(e.target.value)} required />
      {signup && <input type="password" placeholder="Master password dobara" value={pw2} onChange={(e) => setPw2(e.target.value)} required />}
      {signup && <p className="note">Master password bhool gaye to recover nahi ho sakta.</p>}
      <p className="err">{err}</p>
      <button className="btn" disabled={busy}>{busy ? 'Ruko...' : signup ? 'Account banao' : 'Unlock vault'}</button>
      <p className="sw">{signup ? 'Account hai?' : 'Naye ho?'} <button type="button" onClick={() => { setSignup(!signup); setErr(''); }}>{signup ? 'Log in' : 'Sign up'}</button></p>
    </form></div>
  );
}

function Vault({ encKey, onLock }) {
  const empty = { site: '', user: '', pass: '' };
  const [items, setItems] = useState([]); const [f, setF] = useState(empty);
  const [shown, setShown] = useState({}); const [link, setLink] = useState(''); const [msg, setMsg] = useState('');

  async function load() {
    const rows = await api('/vault');
    setItems(await Promise.all(rows.map(async (r) => ({
      id: r.id, site: r.site_name,
      user: r.username_blob ? await C.decrypt(encKey, r.username_blob) : '',
      pass: await C.decrypt(encKey, r.password_blob),
    }))));
  }
  useEffect(() => { load().catch((e) => setMsg(e.message)); }, []);

  // Auto-lock: 5 minute idle
  useEffect(() => {
    let t; const ev = ['click', 'keydown', 'mousemove'];
    const reset = () => { clearTimeout(t); t = setTimeout(onLock, 5 * 60 * 1000); };
    ev.forEach((e) => addEventListener(e, reset)); reset();
    return () => { clearTimeout(t); ev.forEach((e) => removeEventListener(e, reset)); };
  }, []);

  async function add(e) {
    e.preventDefault(); setMsg('');
    const n = await C.pwnedCount(f.pass);
    if (n > 0 && !confirm(`Ye password ${n} baar leak ho chuka hai. Phir bhi save karein?`)) return;
    await api('/vault', 'POST', {
      site_name: f.site,
      username_blob: await C.encrypt(encKey, f.user),
      password_blob: await C.encrypt(encKey, f.pass),
    });
    setF(empty); load();
  }
  async function del(id) { await api('/vault/' + id, 'DELETE'); load(); }
  async function share(it) {
    const { blob, key } = await C.makeShare(it.pass);
    const { id } = await api('/share', 'POST', { encrypted_blob: blob, one_time: true });
    setLink(`${location.origin}/share/${id}#${key}`);
  }

  return (
    <div className="page">
      <header><div className="brand"><Logo /> SecureVault</div><button className="btn sec" onClick={onLock}>Lock vault</button></header>
      <form className="panel row" onSubmit={add}>
        <input placeholder="Site (Facebook)" value={f.site} onChange={(e) => setF({ ...f, site: e.target.value })} required />
        <input placeholder="Username" value={f.user} onChange={(e) => setF({ ...f, user: e.target.value })} />
        <input placeholder="Password" value={f.pass} onChange={(e) => setF({ ...f, pass: e.target.value })} required />
        <button type="button" className="btn sec" onClick={() => setF({ ...f, pass: C.randomPassword() })}>Generate</button>
        <button className="btn">Save</button>
      </form>
      {msg && <p className="err">{msg}</p>}
      {link && <div className="note">Share link (24 ghante, ek baar): <input readOnly value={link} onFocus={(e) => e.target.select()} /></div>}
      <div className="panel">
        {items.length === 0 && <p className="note">Abhi koi password save nahi. Upar se pehla add karo.</p>}
        {items.map((it) => (
          <div className="item" key={it.id}>
            <div className="ico">{it.site[0]}</div>
            <div className="grow"><b>{it.site}</b><small>{it.user}</small></div>
            <code>{shown[it.id] ? it.pass : '••••••••'}</code>
            <button className="btn sec" onClick={() => setShown({ ...shown, [it.id]: !shown[it.id] })}>{shown[it.id] ? 'Hide' : 'Show'}</button>
            <button className="btn sec" onClick={() => share(it)}>Share</button>
            <button className="btn sec" onClick={() => del(it.id)}>Delete</button>
          </div>
        ))}
      </div>
    </div>
  );
}

function Shared({ id }) {
  const [pw, setPw] = useState(''); const [err, setErr] = useState(''); const ran = useRef(false);
  useEffect(() => {
    if (ran.current) return; ran.current = true; // StrictMode double-fetch se one-time link na jale
    api('/share/' + id).then((d) => C.openShare(d.encrypted_blob, location.hash.slice(1)))
      .then(setPw).catch(() => setErr('Link expire ho chuka hai ya ghalat hai.'));
  }, []);
  return (
    <div className="center"><div className="card">
      <div className="brand"><Logo /> SecureVault</div>
      <h2>Shared password</h2>
      {pw ? <><code className="big">{pw}</code><p className="note">Ye link ab dobara nahi khulega. Abhi copy kar lo.</p></> : <p className="err">{err || 'Decrypt ho raha hai...'}</p>}
    </div></div>
  );
}
