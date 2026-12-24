// Session guard of the guarded Express fixture (VibeScan golden fixture).
module.exports = function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: 'sign in first' });
  }
  return next();
};
