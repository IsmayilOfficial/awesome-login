import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { closeAllUserStreams } from '../services/realtimeService.js';
import { clearPendingWebhookRetries } from '../services/webhookService.js';
import { initSchema } from './schema.js';

let activeDb = null;

export function createDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    fs.mkdirSync(dir, { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  initSchema(db);
  return db;
}

export function getDatabase(dbPath) {
  if (!activeDb) {
    activeDb = createDatabase(dbPath);
  }
  return activeDb;
}

export function setDatabase(db) {
  activeDb = db;
}

export function closeDatabase() {
  clearPendingWebhookRetries();
  closeAllUserStreams();
  if (activeDb) {
    activeDb.close();
    activeDb = null;
  }
}

