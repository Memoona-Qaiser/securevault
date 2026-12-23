const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const db = require('../db');
const { JWT_SECRET, SERVER_SECRET } = require('../config');

const DUMMY_HASH = bcrypt.hashSync('dummy', 12);
const ipLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, message: { error: 'Bohat zyada koshishein, baad mein try karo' } });
const log = (req, uid, action) =>
  db.prepare('INSERT INTO activity_log (user_id, action, ip_address, user_agent) VALUES (?,?,?,?)')
    .run(uid, action, req.ip, req.get('user-agent') || '');

// Browser ko PBKDF2 ke liye salt chahiye. Unknown email pe fake (lekin hamesha same) salt dete hain.
router.get('/salt', (req, res) => {
  const email = String(req.query.email || '').toLowerCase();
  const u = db.prepare('SELECT kdf_salt FROM users WHERE email = ?').get(email);
  const salt = u ? u.kdf_salt
    : crypto.createHmac('sha256', SERVER_SECRET).update(email).digest().subarray(0, 16).toString('base64');
  res.json({ kdf_salt: salt });
});

router.post('/signup', ipLimiter, async (req, res) => {
  const { email, kdf_salt, authKey } = req.body || {};
  if (![email, kdf_salt, authKey].every(v => typeof v === 'string') || !/^\S+@\S+\.\S+$/.test(email) || authKey.length < 20)
    return res.status(400).json({ error: 'Invalid data' });
  const e = email.toLowerCase();
  if (db.prepare('SELECT id FROM users WHERE email = ?').get(e)) return res.status(409).json({ error: 'Ye email pehle se registered hai' });
  const hash = await bcrypt.hash(authKey, 12);
  db.prepare('INSERT INTO users (email, kdf_salt, auth_hash) VALUES (?,?,?)').run(e, kdf_salt, hash);
  res.status(201).json({ ok: true });
});

router.post('/login', ipLimiter, async (req, res) => {
  const { email, authKey } = req.body || {};
  if (typeof email !== 'string' || typeof authKey !== 'string') return res.status(400).json({ error: 'Invalid data' });
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());
  const bad = { error: 'Email ya master password ghalat hai' };

  if (!u) { await bcrypt.compare(authKey, DUMMY_HASH); log(req, null, 'failed_login'); return res.status(401).json(bad); }
  if (u.locked_until > Date.now()) return res.status(423).json({ error: 'Account 15 minute ke liye lock hai' });

  if (!(await bcrypt.compare(authKey, u.auth_hash))) {
    const n = u.failed_attempts + 1;
    const lock = n >= 5 ? Date.now() + 15 * 60 * 1000 : 0;
    db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(lock ? 0 : n, lock, u.id);
    log(req, u.id, 'failed_login');
    return res.status(401).json(bad);
  }
  db.prepare('UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?').run(u.id);
  log(req, u.id, 'login');
  res.json({ token: jwt.sign({ uid: u.id }, JWT_SECRET, { expiresIn: '15m' }) });
});

module.exports = router;
