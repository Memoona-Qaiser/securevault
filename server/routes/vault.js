const router = require('express').Router();
const db = require('../db');
const auth = require('../middleware/auth');
router.use(auth);

const ok = (b) => typeof b.site_name === 'string' && b.site_name.length < 200 && typeof b.password_blob === 'string';

router.get('/', (req, res) =>
  res.json(db.prepare('SELECT id, site_name, username_blob, password_blob, notes_blob FROM vault_items WHERE user_id = ? ORDER BY id DESC').all(req.uid)));

router.post('/', (req, res) => {
  const b = req.body || {};
  if (!ok(b)) return res.status(400).json({ error: 'Invalid data' });
  const r = db.prepare('INSERT INTO vault_items (user_id, site_name, username_blob, password_blob, notes_blob) VALUES (?,?,?,?,?)')
    .run(req.uid, b.site_name, b.username_blob || null, b.password_blob, b.notes_blob || null);
  res.status(201).json({ id: r.lastInsertRowid });
});

router.put('/:id', (req, res) => {
  const b = req.body || {};
  if (!ok(b)) return res.status(400).json({ error: 'Invalid data' });
  const r = db.prepare('UPDATE vault_items SET site_name=?, username_blob=?, password_blob=?, notes_blob=? WHERE id=? AND user_id=?')
    .run(b.site_name, b.username_blob || null, b.password_blob, b.notes_blob || null, req.params.id, req.uid);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found' });
});

router.delete('/:id', (req, res) => {
  const r = db.prepare('DELETE FROM vault_items WHERE id=? AND user_id=?').run(req.params.id, req.uid);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found' });
});

module.exports = router;
