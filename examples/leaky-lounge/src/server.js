import cookieParser from 'cookie-parser';
import express from 'express';
import { requireLogin } from './lib/auth.js';
import { admin } from './routes/admin.js';
import { auth } from './routes/auth.js';
import { drinks } from './routes/drinks.js';
import { tabs } from './routes/tabs.js';

const app = express();

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

app.get('/health', (req, res) => res.json({ ok: true }));
app.use('/auth', auth);
app.use('/drinks', drinks);
app.use('/tabs', requireLogin, tabs);
app.use('/admin', admin);

app.use((err, req, res, next) => {
  res.status(500).json({ message: err.message, stack: err.stack });
});

app.listen(process.env.PORT ?? 3000);
