const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const databasePath = process.env.DATABASE_PATH || path.join(__dirname, 'data', 'privacyguard.db');
fs.mkdirSync(path.dirname(databasePath), { recursive: true });

const db = new Database(databasePath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS deletion_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT UNIQUE NOT NULL,
    requester_name TEXT NOT NULL,
    requester_email TEXT NOT NULL,
    request_type TEXT NOT NULL,
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Pending'
      CHECK(status IN ('Pending', 'Processing', 'Completed', 'Rejected')),
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT,
    action TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'System',
    details TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (request_id) REFERENCES deletion_requests(request_id) ON DELETE SET NULL
  );

  CREATE INDEX IF NOT EXISTS idx_request_status ON deletion_requests(status);
  CREATE INDEX IF NOT EXISTS idx_audit_request ON audit_logs(request_id);
  CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
`);

module.exports = db;
