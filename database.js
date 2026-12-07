const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const databasePath = process.env.DATABASE_PATH || path.join(__dirname, 'data', 'privacyguard.db');
fs.mkdirSync(path.dirname(databasePath), { recursive: true });

const db = new Database(databasePath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    role TEXT NOT NULL DEFAULT 'user',
    mfa_secret TEXT,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    recovery_hashes TEXT NOT NULL DEFAULT '[]'
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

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

  CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    file_type TEXT NOT NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    total_records INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'Low',
    scan_status TEXT NOT NULL DEFAULT 'Completed',
    counts_json TEXT NOT NULL DEFAULT '{}',
    findings_json TEXT NOT NULL DEFAULT '[]',
    risk_json TEXT NOT NULL DEFAULT '{}',
    compliance_score INTEGER NOT NULL DEFAULT 100,
    masked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS mask_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    file_name TEXT NOT NULL,
    mode TEXT NOT NULL,
    total_masked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS consent_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_label TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('Granted','Withdrawn','Pending')),
    notes TEXT DEFAULT '',
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS retention_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    record_label TEXT NOT NULL,
    data_category TEXT NOT NULL,
    retention_until TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Review','Expired','Disposed')),
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS user_preferences (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    theme TEXT NOT NULL DEFAULT 'dark' CHECK(theme IN ('light','dark')),
    theme_family TEXT NOT NULL DEFAULT 'violet',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
  CREATE INDEX IF NOT EXISTS idx_scans_user_date ON scans(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_alerts_user_date ON alerts(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_requests_date ON deletion_requests(created_at);
  CREATE INDEX IF NOT EXISTS idx_audit_date ON audit_logs(created_at);
`);

function addColumnIfMissing(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!columns.some(item => item.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

db.exec(`
  CREATE TABLE IF NOT EXISTS user_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'General',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS idx_notifications_user_date ON user_notifications(user_id, created_at);
  CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    email_hash TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS idx_login_attempts_user_date ON login_attempts(user_id, created_at);
`);

 // Non-destructive migration of the original integrated project.
addColumnIfMissing('deletion_requests', 'user_id', 'INTEGER REFERENCES users(id) ON DELETE CASCADE');
addColumnIfMissing('audit_logs', 'user_id', 'INTEGER REFERENCES users(id) ON DELETE CASCADE');
addColumnIfMissing('scans', 'total_records', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('scans', 'risk_score', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('scans', 'risk_level', "TEXT NOT NULL DEFAULT 'Low'");
addColumnIfMissing('scans', 'scan_status', "TEXT NOT NULL DEFAULT 'Completed'");
addColumnIfMissing('users', 'role', "TEXT NOT NULL DEFAULT 'user'");
addColumnIfMissing('users', 'mfa_secret', 'TEXT');
addColumnIfMissing('users', 'mfa_enabled', 'INTEGER NOT NULL DEFAULT 0');
addColumnIfMissing('users', 'recovery_hashes', "TEXT NOT NULL DEFAULT '[]'");
addColumnIfMissing('users', 'recovery_question', 'TEXT');
addColumnIfMissing('users', 'recovery_answer_hash', 'TEXT');
addColumnIfMissing('users', 'avatar_path', "TEXT NOT NULL DEFAULT ''");
addColumnIfMissing('user_preferences', 'theme_family', "TEXT NOT NULL DEFAULT 'violet'");


db.exec(`

  CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Medium',
    status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open','Investigating','Contained','Resolved')),
    description TEXT DEFAULT '',
    source_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );


`);

module.exports = db;

// Remove legacy OTP storage; account recovery now uses a bcrypt-hashed security answer.
db.exec('DROP TABLE IF EXISTS email_otps');
db.exec('DROP TABLE IF EXISTS policy_simulations');
db.exec('DROP TABLE IF EXISTS lineage_events');


db.exec(`
  CREATE TABLE IF NOT EXISTS data_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    connection_mode TEXT NOT NULL DEFAULT 'demo',
    status TEXT NOT NULL DEFAULT 'Connected',
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, source_name)
  );
  CREATE TABLE IF NOT EXISTS discovered_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_id INTEGER NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
    record_key TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    subject_email TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}',
    pii_types_json TEXT NOT NULL DEFAULT '[]',
    risk_level TEXT NOT NULL DEFAULT 'Medium',
    deleted_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(source_id, record_key)
  );
  CREATE TABLE IF NOT EXISTS dsr_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL UNIQUE,
    subject_email TEXT NOT NULL,
    request_type TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'Pending',
    workflow_status TEXT NOT NULL DEFAULT 'Submitted',
    result_json TEXT NOT NULL DEFAULT '{}',
    certificate_code TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_sources_user ON data_sources(user_id);
  CREATE INDEX IF NOT EXISTS idx_discovered_user_email ON discovered_records(user_id, subject_email);
  CREATE INDEX IF NOT EXISTS idx_dsr_user ON dsr_jobs(user_id, created_at);
  CREATE UNIQUE INDEX IF NOT EXISTS idx_dsr_user_request ON dsr_jobs(user_id, request_id);
`);

addColumnIfMissing('dsr_jobs', 'legacy_request_id', 'INTEGER REFERENCES deletion_requests(id) ON DELETE SET NULL');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_dsr_legacy_request ON dsr_jobs(user_id, legacy_request_id) WHERE legacy_request_id IS NOT NULL');

// DSR events use their own parent relationship. The legacy audit_logs table
// intentionally remains linked to deletion_requests for the original module.
db.exec(`
  CREATE TABLE IF NOT EXISTS dsr_audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'System',
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id, request_id) REFERENCES dsr_jobs(user_id, request_id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_dsr_events_user_date ON dsr_audit_events(user_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_dsr_events_request ON dsr_audit_events(request_id, id);
`);

// Repair legacy DSR audit tables whose FK pointed at the unrelated legacy
// deletion_requests table or omitted user_id from the composite parent key.
const dsrForeignKeys = db.prepare('PRAGMA foreign_key_list(dsr_audit_events)').all();
const dsrFkGroups = new Map();
for (const fk of dsrForeignKeys) {
  if (!dsrFkGroups.has(fk.id)) dsrFkGroups.set(fk.id, []);
  dsrFkGroups.get(fk.id).push(fk);
}
const dsrFkValid = [...dsrFkGroups.values()].some(group =>
  group.some(fk => fk.table === 'dsr_jobs' && fk.from === 'user_id' && fk.to === 'user_id') &&
  group.some(fk => fk.table === 'dsr_jobs' && fk.from === 'request_id' && fk.to === 'request_id')
);
if (!dsrFkValid) {
  db.pragma('foreign_keys = OFF');
  try {
    db.exec(`BEGIN IMMEDIATE;
      CREATE TABLE dsr_audit_events_rebuilt (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        request_id TEXT NOT NULL,
        action TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'System',
        details TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id, request_id) REFERENCES dsr_jobs(user_id, request_id) ON DELETE CASCADE
      );
      INSERT INTO dsr_audit_events_rebuilt (id,user_id,request_id,action,actor,details,created_at)
        SELECT e.id,e.user_id,e.request_id,e.action,e.actor,e.details,e.created_at
        FROM dsr_audit_events e JOIN dsr_jobs j ON j.user_id=e.user_id AND j.request_id=e.request_id;
      DROP TABLE dsr_audit_events;
      ALTER TABLE dsr_audit_events_rebuilt RENAME TO dsr_audit_events;
      CREATE INDEX IF NOT EXISTS idx_dsr_events_user_date ON dsr_audit_events(user_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_dsr_events_request ON dsr_audit_events(request_id, id);
    COMMIT;`);
  } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
  finally { db.pragma('foreign_keys = ON'); }
}

db.exec(`
  CREATE TABLE IF NOT EXISTS erased_subject_tombstones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_hash TEXT NOT NULL,
    erased_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, subject_hash)
  );
`);
