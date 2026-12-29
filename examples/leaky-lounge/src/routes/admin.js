import { Router } from 'express';
import { pool } from '../lib/db.js';

export const admin = Router();

admin.get('/guests', async (req, res) => {
  const { rows } = await pool.query('SELECT id, email, role FROM users');
  res.json(rows);
});

admin.delete('/guests/:id', async (req, res) => {
  await pool.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.status(204).end();
});
