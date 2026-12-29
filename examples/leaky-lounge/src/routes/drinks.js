import { Router } from 'express';
import { pool } from '../lib/db.js';

export const drinks = Router();

drinks.get('/', async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, price FROM drinks ORDER BY name');
  res.json(rows);
});

drinks.get('/search', async (req, res) => {
  const { rows } = await pool.query(`SELECT id, name, price FROM drinks WHERE name ILIKE '%${req.query.q}%'`);
  res.json(rows);
});

drinks.get('/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, price FROM drinks WHERE id = $1', [req.params.id]);
  res.json(rows[0] ?? null);
});
