const router = require('express').Router();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const db = require('../db');
const auth = require('../middleware/auth');

const DIR = path.join(__dirname, '..', 'uploads');
fs.mkdirSync(DIR, { recursive: true });
const MAX = 25 * 1024 * 1024; // 25 MB (encrypted size)

router.use(auth);

// List files (name and type are still encrypted)
router.get('/', (req, res) => {
  res.json(db.prepare('SELECT id, meta_blob, size, created_at FROM files WHERE user_id = ? ORDER BY created_at DESC').all(req.uid));
});

// Upload: body = raw encrypted bytes, encrypted name/type comes in a header
router.post('/', express.raw({ type: 'application/octet-stream', limit: MAX }), (req, res) => {
  const meta = req.get('x-meta');
  if (!Buffer.isBuffer(req.body) || !req.body.length || !meta || meta.length > 2000)
    return res.status(400).json({ error: 'Invalid upload' });
  const id = crypto.randomBytes(16).toString('hex'); // random name, never the real file name
  fs.writeFileSync(path.join(DIR, id), req.body);
  db.prepare('INSERT INTO files (id, user_id, meta_blob, size) VALUES (?,?,?,?)').run(id, req.uid, meta, req.body.length);
  res.status(201).json({ id });
});

// Download the encrypted bytes (only the owner)
router.get('/:id', (req, res) => {
  const f = db.prepare('SELECT id FROM files WHERE id = ? AND user_id = ?').get(req.params.id, req.uid);
  if (!f) return res.status(404).json({ error: 'File not found' });
  res.set('Content-Type', 'application/octet-stream');
  res.sendFile(path.join(DIR, f.id));
});

router.delete('/:id', (req, res) => {
  const r = db.prepare('DELETE FROM files WHERE id = ? AND user_id = ?').run(req.params.id, req.uid);
  if (!r.changes) return res.status(404).json({ error: 'File not found' });
  fs.rmSync(path.join(DIR, req.params.id), { force: true });
  res.json({ ok: true });
});

module.exports = router;