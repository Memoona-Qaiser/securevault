const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('../config');
module.exports = (req, res, next) => {
  const h = req.get('authorization') || '';
  try {
    req.uid = jwt.verify(h.replace('Bearer ', ''), JWT_SECRET).uid;
    next();
  } catch {
    res.status(401).json({ error: 'Session expired, please log in again' });
  }
};
