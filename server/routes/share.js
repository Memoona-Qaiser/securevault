const router = require('express').Router();
const crypto = require('crypto');
const db = require('../db');
const auth = require('../middleware/auth');

router.post('/', auth, (req, res) => {
  const { encrypted_blob, one_time = true } = req.body || {};
  if (typeof encrypted_blob !== 'string' || encrypted_blob.length > 5000) return res.status(400).json({ error: 'Invalid data' });
  const id = crypto.randomBytes(16).toString('hex');
  db.prepare('INSERT INTO shares (id, user_id, encrypted_blob, expires_at, one_time) VALUES (?,?,?,?,?)')
    .run(id, req.uid, encrypted_blob, Date.now() + 24 * 3600 * 1000, one_time ? 1 : 0);
  res.status(201).json({ id });
});

// Public: dost ke paas login nahi hota. Key URL #fragment mein hoti hai, server ko nahi milti.
router.get('/:id', (req, res) => {
  const s = db.prepare('SELECT * FROM shares WHERE id = ?').get(req.params.id);
  if (!s || s.expires_at < Date.now()) {
    if (s) db.prepare('DELETE FROM shares WHERE id = ?').run(s.id);
    return res.status(404).json({ error: 'Link expire ho chuka hai' });
  }
  if (s.one_time) db.prepare('DELETE FROM shares WHERE id = ?').run(s.id);
  res.json({ encrypted_blob: s.encrypted_blob });
});

router.delete('/:id', auth, (req, res) => {
  db.prepare('DELETE FROM shares WHERE id = ? AND user_id = ?').run(req.params.id, req.uid);
  res.json({ ok: true });
});

module.exports = router;
