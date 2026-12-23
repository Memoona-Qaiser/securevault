const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const db = require('./db');
const auth = require('./middleware/auth');
const { CLIENT_ORIGIN, PORT } = require('./config');

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: '100kb' }));

app.use('/api/auth', require('./routes/auth'));
app.use('/api/vault', require('./routes/vault'));
app.use('/api/share', require('./routes/share'));
app.use('/api/files', require('./routes/files'));
app.get('/api/activity', auth, (req, res) =>
  res.json(db.prepare('SELECT action, ip_address, created_at FROM activity_log WHERE user_id = ? ORDER BY id DESC LIMIT 20').all(req.uid)));

app.listen(PORT, () => console.log(`SecureVault API: http://localhost:${PORT}`));
