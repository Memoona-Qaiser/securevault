import { useEffect, useRef, useState } from 'react';
import { api, setToken, uploadFile, downloadFile } from './api';
import * as C from './crypto';
import zxcvbn from 'zxcvbn';
import './index.css';

// Strong password rule: 8+ characters, lowercase, uppercase, number, symbol
function passwordIssues(p) {
  const miss = [];
  if (p.length < 8) miss.push('at least 8 characters');
  if (!/[a-z]/.test(p)) miss.push('1 lowercase letter');
  if (!/[A-Z]/.test(p)) miss.push('1 uppercase letter');
  if (!/\d/.test(p)) miss.push('1 number');
  if (!/[^A-Za-z0-9]/.test(p)) miss.push('1 symbol (!@#$)');
  return miss;
}

// Generates a random password that always follows the strong rule
function generatePassword(n = 16) {
  const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*'];
  const all = sets.join('');
  const rnd = (max) => crypto.getRandomValues(new Uint32Array(1))[0] % max;
  const pick = (s) => s[rnd(s.length)];
  const chars = sets.map(pick);
  while (chars.length < n) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = rnd(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}
function StrengthMeter({ password }) {
  if (!password) return null;
  const r = zxcvbn(password.slice(0, 100));
  const labels = ['Very weak', 'Weak', 'Okay', 'Good', 'Strong'];
  const colors = ['#d93a3a', '#e8702a', '#e0b100', '#3b82f6', '#0e9f6e'];
  return (
    <div style={{ width: '100%' }}>
      <div style={{ height: 8, borderRadius: 99, background: '#d9e2f5', overflow: 'hidden' }}>
        <div style={{ width: (r.score + 1) * 20 + '%', height: '100%', background: colors[r.score], transition: 'width .25s' }} />
      </div>
      <small style={{ color: colors[r.score] }}>
        {labels[r.score]}{r.feedback.warning ? ': ' + r.feedback.warning : ''}
      </small>
    </div>
  );
}

const Logo = () => (
  <svg viewBox="0 0 48 48" width="36" height="36" aria-hidden="true">
    <path d="M24 3 6 10v13c0 11 7.5 19 18 22 10.5-3 18-11 18-22V10Z" fill="#1a56db" />
    <circle cx="24" cy="21" r="5.5" fill="#fff" />
    <path d="M21.5 25h5l1.5 11h-8Z" fill="#fff" />
  </svg>
);

export default function App() {
  const [session, setSession] = useState(null); // kept in memory only
  if (location.pathname.startsWith('/share/')) return <Shared id={location.pathname.split('/')[2]} />;
  const lock = () => { setToken(null); setSession(null); };
  return session ? <Vault encKey={session.key} onLock={lock} /> : <Login onDone={setSession} />;
}

function Login({ onDone }) {
  const [signup, setSignup] = useState(false);
  const [email, setEmail] = useState('');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setErr('');
    if (signup) {
      const m = passwordIssues(pw);
      if (m.length) return setErr('Master password needs: ' + m.join(', '));
      if (pw !== pw2) return setErr('The two passwords do not match.');
    } else if (!pw) {
      return setErr('Enter your master password.');
    }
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
      setToken(token);
      onDone({ key: encKey });
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="center">
      <form className="card" onSubmit={submit}>
        <div className="brand"><Logo /> SecureVault</div>
        <h2>{signup ? 'Create your vault' : 'Welcome back'}</h2>
        <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <input type="password" placeholder="Master password" value={pw} onChange={(e) => setPw(e.target.value)} required />
        {signup && pw && (
          <p className="note">
            {passwordIssues(pw).length ? 'Still needed: ' + passwordIssues(pw).join(', ') : 'Password is strong ✔'}
          </p>
        )}
                {signup && <StrengthMeter password={pw} />}
        {signup && <input type="password" placeholder="Confirm master password" value={pw2} onChange={(e) => setPw2(e.target.value)} required />}
        {signup && <p className="note">If you forget your master password, it cannot be recovered.</p>}
        <p className="err">{err}</p>
        <button className="btn" disabled={busy}>{busy ? 'Please wait...' : signup ? 'Create account' : 'Unlock vault'}</button>
        <p className="sw">
          {signup ? 'Already have an account?' : 'New here?'}{' '}
          <button type="button" onClick={() => { setSignup(!signup); setErr(''); }}>{signup ? 'Log in' : 'Sign up'}</button>
        </p>
      </form>
    </div>
  );
}

function Vault({ encKey, onLock }) {
  const empty = { site: '', user: '', pass: '' };
  const [items, setItems] = useState([]);
  const [f, setF] = useState(empty);
  const [shown, setShown] = useState({});
  const [link, setLink] = useState('');
  const [msg, setMsg] = useState('');
    const [editId, setEditId] = useState(null);
    const [files, setFiles] = useState([]);
  const [preview, setPreview] = useState(null);
  const [fmsg, setFmsg] = useState('');
  const MAX_MB = 20;
  const [activity, setActivity] = useState([]);
  async function loadActivity() {
    try { setActivity(await api('/activity')); } catch { /* ignore */ }
  }
  useEffect(() => { loadActivity(); }, []);
  async function loadFiles() {
    const rows = await api('/files');
    setFiles(await Promise.all(rows.map(async (r) => ({
      id: r.id,
      meta: r.meta_blob,
      ...(await C.readMeta(encKey, r.meta_blob)),
    }))));
  }
  useEffect(() => { loadFiles().catch(() => {}); }, []);

  // Free the decrypted file from memory when it is closed or the vault locks
  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview.url); }, [preview]);

  async function onPick(e) {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_MB * 1024 * 1024) return setFmsg('File is too large (max ' + MAX_MB + ' MB).');
    const ok = ['image/', 'audio/', 'video/', 'application/pdf'].some((t) => file.type.startsWith(t));
    if (!ok) return setFmsg('Only pictures, audio, video and PDF files are allowed.');
    try {
      setFmsg('Encrypting and uploading...');
      const { bytes, meta } = await C.encryptFile(encKey, file);
      await uploadFile(bytes, meta);
      setFmsg('');
      loadFiles();
    } catch (err) {
      setFmsg(err.message);
    }
  }

  async function openFile(f) {
    try {
      setFmsg('Decrypting...');
      const bytes = await downloadFile(f.id);
      const { blob } = await C.decryptFile(encKey, f.meta, bytes);
      setPreview({ url: URL.createObjectURL(blob), type: f.type, name: f.name });
      setFmsg('');
    } catch (err) {
      setFmsg(err.message);
    }
  }

  async function delFile(id) {
    await api('/files/' + id, 'DELETE');
    setPreview(null);
    loadFiles();
  }

  async function load() {
    const rows = await api('/vault');
    setItems(await Promise.all(rows.map(async (r) => ({
      id: r.id,
      site: r.site_name,
      user: r.username_blob ? await C.decrypt(encKey, r.username_blob) : '',
      pass: await C.decrypt(encKey, r.password_blob),
    }))));
  }
  useEffect(() => { load().catch((e) => setMsg(e.message)); }, []);

  // Auto-lock after 5 minutes of no activity
  useEffect(() => {
    let t;
    const ev = ['click', 'keydown', 'mousemove'];
    const reset = () => { clearTimeout(t); t = setTimeout(onLock, 5 * 60 * 1000); };
    ev.forEach((e) => addEventListener(e, reset));
    reset();
    return () => { clearTimeout(t); ev.forEach((e) => removeEventListener(e, reset)); };
  }, []);

  async function add(e) {
    e.preventDefault();
    setMsg('');
    const m = passwordIssues(f.pass);
    if (m.length) return setMsg('Password is not strong enough. It needs: ' + m.join(', '));
    const n = await C.pwnedCount(f.pass);
    if (n > 0 && !confirm(`This password has appeared in ${n} data breaches. Save it anyway?`)) return;
       const body = {
      site_name: f.site,
      username_blob: await C.encrypt(encKey, f.user),
      password_blob: await C.encrypt(encKey, f.pass),
    };
    if (editId) await api('/vault/' + editId, 'PUT', body);
    else await api('/vault', 'POST', body);
    setEditId(null);
    setF(empty);
    load();
  }
    async function del(id) {
    await api('/vault/' + id, 'DELETE');
    if (editId === id) { setEditId(null); setF(empty); }
    load();
  }
  async function share(it) {
    const { blob, key } = await C.makeShare(it.pass);
    const { id } = await api('/share', 'POST', { encrypted_blob: blob, one_time: true });
    setLink(`${location.origin}/share/${id}#${key}`);
  }

  return (
    <div className="page">
      <header>
        <div className="brand"><Logo /> SecureVault</div>
        <button className="btn sec" onClick={onLock}>Lock vault</button>
      </header>
      <form className="panel row" onSubmit={add}>
        <input placeholder="Site (e.g. Facebook)" value={f.site} onChange={(e) => setF({ ...f, site: e.target.value })} required />
        <input placeholder="Username" value={f.user} onChange={(e) => setF({ ...f, user: e.target.value })} />
        <input placeholder="Password" value={f.pass} onChange={(e) => setF({ ...f, pass: e.target.value })} required />
        <button type="button" className="btn sec" onClick={() => setF({ ...f, pass: generatePassword() })}>Generate</button>
                <button className="btn">{editId ? 'Update' : 'Save'}</button>
        {editId && <button type="button" className="btn sec" onClick={() => { setEditId(null); setF(empty); }}>Cancel</button>}
              <StrengthMeter password={f.pass} />
      </form>
      {msg && <p className="err">{msg}</p>}
      {link && (
        <div className="note">
          Share link (valid for 24 hours, opens once):
          <input readOnly value={link} onFocus={(e) => e.target.select()} />
        </div>
      )}
      <div className="panel">
        {items.length === 0 && <p className="note">No passwords saved yet. Add your first one above.</p>}
        {items.map((it) => (
          <div className="item" key={it.id}>
            <div className="ico">{it.site[0]}</div>
            <div className="grow"><b>{it.site}</b><small>{it.user}</small></div>
            <code>{shown[it.id] ? it.pass : '••••••••'}</code>
            <button className="btn sec" onClick={() => setShown({ ...shown, [it.id]: !shown[it.id] })}>{shown[it.id] ? 'Hide' : 'Show'}</button>
            <button className="btn sec" onClick={() => share(it)}>Share</button>
                        <button className="btn sec" onClick={() => { setF({ site: it.site, user: it.user, pass: it.pass }); setEditId(it.id); window.scrollTo({ top: 0, behavior: 'smooth' }); }}>Edit</button>
            <button className="btn sec" onClick={() => del(it.id)}>Delete</button>
          </div>
        ))}
      </div>
            <div className="panel">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ margin: 0 }}>Encrypted files</h3>
          <label className="btn">
            Upload file
            <input type="file" hidden onChange={onPick} />
          </label>
        </div>
        <p className="note" style={{ marginTop: 12 }}>
          Pictures, audio, video and PDF up to {MAX_MB} MB. Files are encrypted in your browser before they are uploaded.
        </p>
        {fmsg && <p className="err">{fmsg}</p>}
        {files.length === 0 && <p className="note">No files yet.</p>}
        {files.map((f) => (
          <div className="item" key={f.id}>
            <div className="ico">{f.type.startsWith('image/') ? 'P' : f.type.startsWith('audio/') ? 'A' : f.type.startsWith('video/') ? 'V' : 'D'}</div>
            <div className="grow"><b>{f.name}</b><small>{(f.size / 1024).toFixed(0)} KB</small></div>
            <button className="btn sec" onClick={() => openFile(f)}>Open</button>
            <button className="btn sec" onClick={() => delFile(f.id)}>Delete</button>
          </div>
        ))}
        {preview && (
          <div className="preview">
            <b>{preview.name}</b>
            {preview.type.startsWith('image/') && <img src={preview.url} alt={preview.name} />}
            {preview.type.startsWith('audio/') && <audio controls src={preview.url} />}
            {preview.type.startsWith('video/') && <video controls src={preview.url} />}
            {preview.type === 'application/pdf' && <p className="note">PDF cannot be previewed here. Use Save.</p>}
            <div className="row">
              <a className="btn sec" href={preview.url} download={preview.name}>Save to computer</a>
              <button className="btn sec" onClick={() => setPreview(null)}>Close</button>
            </div>
          </div>
        )}
      </div>
            <div className="panel">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ margin: 0 }}>Recent activity</h3>
          <button className="btn sec" onClick={loadActivity}>Refresh</button>
        </div>
        {activity.length === 0 && <p className="note">No activity yet.</p>}
        {activity.map((a, i) => (
          <div className="item" key={i}>
            <div className="ico">{a.action === 'login' ? '✓' : '!'}</div>
            <div className="grow">
              <b>{a.action === 'login' ? 'Successful login' : 'Failed login attempt'}</b>
              <small>{new Date(a.created_at.replace(' ', 'T') + 'Z').toLocaleString()} · IP {a.ip_address}</small>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function Shared({ id }) {
  const [pw, setPw] = useState('');
  const [err, setErr] = useState('');
  const ran = useRef(false);
  useEffect(() => {
    if (ran.current) return; // stops the one-time link from being used twice in dev mode
    ran.current = true;
    api('/share/' + id)
      .then((d) => C.openShare(d.encrypted_blob, location.hash.slice(1)))
      .then(setPw)
      .catch(() => setErr('This link has expired or is invalid.'));
  }, []);
  return (
    <div className="center">
      <div className="card">
        <div className="brand"><Logo /> SecureVault</div>
        <h2>Shared password</h2>
        {pw ? (
          <>
            <code className="big">{pw}</code>
            <p className="note">This link will not open again. Copy the password now.</p>
          </>
        ) : (
          <p className="err">{err || 'Decrypting...'}</p>
        )}
      </div>
    </div>
  );
}