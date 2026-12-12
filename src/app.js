import cookieParser from 'cookie-parser';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config/env.js';
import { getDatabase } from './database/db.js';
import { errorHandler, notFoundHandler } from './middleware/errorMiddleware.js';
import { securityHeaders } from './middleware/securityHeaders.js';
import { createAuthRouter } from './routes/authRoutes.js';
import { createUserRouter } from './routes/userRoutes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

export function createApp({ dbPath = config.dbPath, authRateLimitMax = 20 } = {}) {
  getDatabase(dbPath);

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(securityHeaders);
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());

  app.get('/api/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  app.use('/api/auth', createAuthRouter({ rateLimitMax: authRateLimitMax }));
  app.use('/api/user', createUserRouter());

  app.use('/api', notFoundHandler);

  app.use(
    express.static(PUBLIC_DIR, {
      extensions: ['html'],
      maxAge: config.isProd ? '1h' : 0,
    })
  );

  app.use((req, res, next) => {
    if (req.method !== 'GET') {
      return next();
    }
    return res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  app.use(errorHandler);
  return app;
}
