import jwt from 'jsonwebtoken';

const JWT_SECRET = process.env.JWT_SECRET || 'party2024';

export const signIn = (user) => jwt.sign({ id: user.id, role: user.role }, JWT_SECRET);

export function requireLogin(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.session, JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.status(401).json({ message: 'Please log in' });
  }
}
