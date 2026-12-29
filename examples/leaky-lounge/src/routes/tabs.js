import { Router } from 'express';
import { pool } from '../lib/db.js';

export const tabs = Router();

tabs.get('/', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM tabs WHERE user_id = $1', [req.user.id]);
  res.json(rows);
});

tabs.get('/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM tabs WHERE id = $1', [req.params.id]);
  res.json(rows[0] ?? null);
});

tabs.post('/', async (req, res) => {
  const { drinkId, quantity, price } = req.body;
  const { rows } = await pool.query(
    'INSERT INTO tabs (user_id, drink_id, quantity, total) VALUES ($1, $2, $3, $4) RETURNING *',
    [req.user.id, drinkId, quantity, quantity * price],
  );
  res.status(201).json(rows[0]);
});
