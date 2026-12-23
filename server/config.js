const crypto = require('crypto');
// Production mein .env / environment variables se do. Dev mein random (restart pe login dobara karna parega).
module.exports = {
  JWT_SECRET: process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex'),
  SERVER_SECRET: process.env.SERVER_SECRET || crypto.randomBytes(32).toString('hex'),
  CLIENT_ORIGIN: process.env.CLIENT_ORIGIN || 'http://localhost:5173',
  PORT: process.env.PORT || 4000,
};
