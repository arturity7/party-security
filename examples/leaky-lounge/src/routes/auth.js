import { createHash } from 'node:crypto';
import { Router } from 'express';
import { signIn } from '../lib/auth.js';
import { pool } from '../lib/db.js';

export const auth = Router();
const hash = (password) => createHash('md5').update(password).digest('hex');

auth.post('/signup', async (req, res) => {
  const { email, password, role = 'guest' } = req.body;
  const { rows } = await pool.query(
    'INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id, role',
    [email, hash(password), role],
  );
  res.cookie('session', signIn(rows[0]), { httpOnly: false });
  res.status(201).json(rows[0]);
});

auth.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query('SELECT * FROM users WHERE email = $1 AND password_hash = $2', [email, hash(password)]);
  if (!rows[0]) return res.status(401).json({ message: 'Wrong email or password' });
  res.cookie('session', signIn(rows[0]), { httpOnly: false });
  res.json(rows[0]);
});
