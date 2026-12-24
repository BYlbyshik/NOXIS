-- TgExport Core state database template.
-- Safe to execute repeatedly: all objects use IF NOT EXISTS.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_name', 'tgexport_core_state');
INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');

CREATE TABLE IF NOT EXISTS telegram_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    session_path TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    last_used_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS export_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL DEFAULT '',
    target_type TEXT NOT NULL DEFAULT 'unknown',
    last_seen_message_id INTEGER,
    last_exported_message_id INTEGER,
    last_exported_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS export_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_uuid TEXT NOT NULL UNIQUE,
    session_name TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'html-media',
    status TEXT NOT NULL DEFAULT 'queued',
    date_from TEXT NOT NULL DEFAULT '',
    date_to TEXT NOT NULL DEFAULT '',
    output_path TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    started_at TEXT,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_export_jobs_status ON export_jobs(status);
CREATE INDEX IF NOT EXISTS idx_export_jobs_target ON export_jobs(target_ref);

CREATE TABLE IF NOT EXISTS export_job_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES export_jobs(id) ON DELETE CASCADE,
    level TEXT NOT NULL DEFAULT 'info',
    stage TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    current_value INTEGER NOT NULL DEFAULT 0,
    total_value INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_export_job_events_job ON export_job_events(job_id, id);

CREATE TABLE IF NOT EXISTS exported_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ref TEXT NOT NULL,
    telegram_message_id INTEGER NOT NULL,
    message_date TEXT,
    author TEXT NOT NULL DEFAULT '',
    text_hash TEXT NOT NULL DEFAULT '',
    has_media INTEGER NOT NULL DEFAULT 0,
    local_path TEXT NOT NULL DEFAULT '',
    export_job_id INTEGER REFERENCES export_jobs(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(target_ref, telegram_message_id)
);

CREATE INDEX IF NOT EXISTS idx_exported_messages_target_msg ON exported_messages(target_ref, telegram_message_id);

CREATE TABLE IF NOT EXISTS exported_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_row_id INTEGER REFERENCES exported_messages(id) ON DELETE CASCADE,
    target_ref TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    mime TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_exported_files_target ON exported_files(target_ref);
CREATE INDEX IF NOT EXISTS idx_exported_files_sha256 ON exported_files(sha256);

-- ---------------------------------------------------------------------------
-- TgExport monitoring / server-mode state schema.
-- Version 2 keeps the old export tables and adds durable chat tracking,
-- crash-resumable media jobs, service status, and reconcile reports.
-- ---------------------------------------------------------------------------
INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '2', datetime('now'));

CREATE TABLE IF NOT EXISTS tg_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    chat_id INTEGER,
    target_ref TEXT NOT NULL,
    chat_title TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'unknown',
    source TEXT NOT NULL DEFAULT '',
    discovered_from TEXT NOT NULL DEFAULT '',
    discovered_via TEXT NOT NULL DEFAULT '',
    discovered_depth INTEGER NOT NULL DEFAULT 0,
    first_discovered_at TEXT,
    last_discovered_at TEXT,
    last_scanner_run_id INTEGER,
    discovery_count INTEGER NOT NULL DEFAULT 0,
    member_count INTEGER,
    member_count_updated_at TEXT,
    monitor_enabled INTEGER NOT NULL DEFAULT 0,
    download_media INTEGER NOT NULL DEFAULT 1,
    poll_interval_sec INTEGER NOT NULL DEFAULT 20,
    last_seen_message_id INTEGER NOT NULL DEFAULT 0,
    last_downloaded_message_id INTEGER NOT NULL DEFAULT 0,
    last_exported_message_id INTEGER NOT NULL DEFAULT 0,
    last_incremental_message_id INTEGER NOT NULL DEFAULT 0,
    incremental_enabled INTEGER NOT NULL DEFAULT 0,
    last_export_path TEXT NOT NULL DEFAULT '',
    incremental_export_path TEXT NOT NULL DEFAULT '',
    last_incremental_at TEXT,
    last_scan_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, target_ref)
);

CREATE INDEX IF NOT EXISTS idx_tg_targets_enabled ON tg_targets(monitor_enabled, session_name);
CREATE INDEX IF NOT EXISTS idx_tg_targets_chat ON tg_targets(session_name, chat_id);

CREATE TABLE IF NOT EXISTS tg_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    chat_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    target_ref TEXT NOT NULL DEFAULT '',
    sender_id INTEGER,
    sender_name TEXT NOT NULL DEFAULT '',
    message_date TEXT,
    text TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '',
    has_media INTEGER NOT NULL DEFAULT 0,
    seen_in_telegram INTEGER NOT NULL DEFAULT 1,
    stored_in_db INTEGER NOT NULL DEFAULT 1,
    deleted_in_telegram INTEGER NOT NULL DEFAULT 0,
    exported INTEGER NOT NULL DEFAULT 0,
    encrypted INTEGER NOT NULL DEFAULT 0,
    incremental_exported INTEGER NOT NULL DEFAULT 0,
    export_path TEXT NOT NULL DEFAULT '',
    media_path TEXT NOT NULL DEFAULT '',
    media_status TEXT NOT NULL DEFAULT '',
    export_error TEXT NOT NULL DEFAULT '',
    export_mode TEXT NOT NULL DEFAULT '',
    exported_at TEXT,
    stored_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, chat_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_tg_messages_target ON tg_messages(session_name, chat_id, message_id);
CREATE INDEX IF NOT EXISTS idx_tg_messages_status ON tg_messages(deleted_in_telegram, has_media, exported);

CREATE TABLE IF NOT EXISTS tg_media (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    chat_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    target_ref TEXT NOT NULL DEFAULT '',
    media_kind TEXT NOT NULL DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    part_path TEXT NOT NULL DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, chat_id, message_id, file_path)
);

CREATE INDEX IF NOT EXISTS idx_tg_media_status ON tg_media(status, session_name, chat_id);
CREATE INDEX IF NOT EXISTS idx_tg_media_msg ON tg_media(session_name, chat_id, message_id);

CREATE TABLE IF NOT EXISTS tg_download_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    chat_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    media_id INTEGER REFERENCES tg_media(id) ON DELETE SET NULL,
    target_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    priority INTEGER NOT NULL DEFAULT 100,
    last_error TEXT NOT NULL DEFAULT '',
    locked_by TEXT NOT NULL DEFAULT '',
    locked_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_tg_download_jobs_status ON tg_download_jobs(status, priority, id);
CREATE INDEX IF NOT EXISTS idx_tg_download_jobs_msg ON tg_download_jobs(session_name, chat_id, message_id);

CREATE TABLE IF NOT EXISTS tg_services (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'stopped',
    pid INTEGER,
    heartbeat_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tg_reconcile_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'done',
    total_checked INTEGER NOT NULL DEFAULT 0,
    missing_in_db INTEGER NOT NULL DEFAULT 0,
    missing_local INTEGER NOT NULL DEFAULT 0,
    deleted_in_telegram INTEGER NOT NULL DEFAULT 0,
    orphan_files INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tg_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tg_service_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service_name TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_tg_service_log_service ON tg_service_log(service_name, id);



-- ---------------------------------------------------------------------------
-- Server GUI release 3: export-only traffic graph, recursive chat scanner,
-- and GUI DB editor support tables.
-- ---------------------------------------------------------------------------
INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '3', datetime('now'));

CREATE TABLE IF NOT EXISTS tg_export_traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL DEFAULT 'export',
    bytes_delta INTEGER NOT NULL DEFAULT 0,
    job_id INTEGER,
    session_name TEXT NOT NULL DEFAULT '',
    target_ref TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_tg_export_traffic_samples_time ON tg_export_traffic_samples(created_at, id);
CREATE INDEX IF NOT EXISTS idx_tg_export_traffic_samples_source ON tg_export_traffic_samples(source, created_at);

CREATE TABLE IF NOT EXISTS tg_scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    start_target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    max_depth INTEGER NOT NULL DEFAULT 1,
    limit_per_chat INTEGER NOT NULL DEFAULT 500,
    max_results INTEGER NOT NULL DEFAULT 100,
    found_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tg_scan_runs_status ON tg_scan_runs(status, id);

CREATE TABLE IF NOT EXISTS tg_discovered_chats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES tg_scan_runs(id) ON DELETE SET NULL,
    session_name TEXT NOT NULL,
    source_target TEXT NOT NULL DEFAULT '',
    found_ref TEXT NOT NULL DEFAULT '',
    chat_id INTEGER,
    title TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    member_count INTEGER,
    depth INTEGER NOT NULL DEFAULT 0,
    via TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, chat_id)
);

CREATE INDEX IF NOT EXISTS idx_tg_discovered_chats_session ON tg_discovered_chats(session_name, updated_at);
CREATE INDEX IF NOT EXISTS idx_tg_discovered_chats_username ON tg_discovered_chats(username);


-- ---------------------------------------------------------------------------
-- Version 4: durable full-export history and incremental/server-side catch-up.
-- ---------------------------------------------------------------------------
INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '4', datetime('now'));

CREATE TABLE IF NOT EXISTS tg_incremental_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_uuid TEXT NOT NULL UNIQUE,
    session_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    targets_json TEXT NOT NULL DEFAULT '[]',
    indexed_messages INTEGER NOT NULL DEFAULT 0,
    downloaded_media INTEGER NOT NULL DEFAULT 0,
    skipped_media INTEGER NOT NULL DEFAULT 0,
    failed_media INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tg_incremental_runs_session ON tg_incremental_runs(session_name, id);
CREATE INDEX IF NOT EXISTS idx_tg_incremental_targets ON tg_targets(session_name, incremental_enabled, updated_at);

-- ---------------------------------------------------------------------------
-- Version 5: persistent scanner discovery catalog.
-- Every scanner result is promoted into tg_targets so all target selectors can
-- reuse it after restarts. tg_scan_findings keeps per-run discovery history.
-- ---------------------------------------------------------------------------
INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '5', datetime('now'));

CREATE TABLE IF NOT EXISTS tg_scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES tg_scan_runs(id) ON DELETE SET NULL,
    session_name TEXT NOT NULL,
    source_target TEXT NOT NULL DEFAULT '',
    found_ref TEXT NOT NULL DEFAULT '',
    chat_id INTEGER,
    title TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    member_count INTEGER,
    depth INTEGER NOT NULL DEFAULT 0,
    via TEXT NOT NULL DEFAULT '',
    found_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(run_id, session_name, source_target, chat_id, found_ref)
);

CREATE INDEX IF NOT EXISTS idx_tg_scan_findings_run ON tg_scan_findings(run_id, id);
CREATE INDEX IF NOT EXISTS idx_tg_scan_findings_session ON tg_scan_findings(session_name, found_at, id);
CREATE INDEX IF NOT EXISTS idx_tg_targets_source ON tg_targets(session_name, source, last_discovered_at, updated_at);

-- ---------------------------------------------------------------------------
-- Version 6: audience counters for Telegram channels/groups and task controls.
-- Columns on existing databases are added by state.py before this schema is run.
-- ---------------------------------------------------------------------------
INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '6', datetime('now'));


-- ---------------------------------------------------------------------------
-- Version 7: durable NØXIS telemetry/statistics. Metrics are intentionally
-- aggregate/operational and never store message bodies, keys or auth secrets.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS noxis_metric_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric TEXT NOT NULL,
    value REAL NOT NULL DEFAULT 1,
    session_name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_noxis_metric_events_metric_time ON noxis_metric_events(metric, created_at, id);
CREATE INDEX IF NOT EXISTS idx_noxis_metric_events_session_time ON noxis_metric_events(session_name, created_at, id);

INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '7', datetime('now'));

-- ---------------------------------------------------------------------------
-- Version 8: OSINT graph, Telegram Gifts provenance, corpus and media hashes.
-- Data is local to the operator's NØXIS database. Public gift lookups never
-- attempt to recover Telegram-hidden senders.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tg_osint_entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    peer_id INTEGER,
    kind TEXT NOT NULL DEFAULT 'unknown',
    username TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    source_tags TEXT NOT NULL DEFAULT '[]',
    raw_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, entity_key)
);
CREATE INDEX IF NOT EXISTS idx_tg_osint_entities_peer ON tg_osint_entities(session_name, peer_id);
CREATE INDEX IF NOT EXISTS idx_tg_osint_entities_username ON tg_osint_entities(session_name, username);

CREATE TABLE IF NOT EXISTS tg_osint_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    source_key TEXT NOT NULL,
    target_key TEXT NOT NULL,
    relation TEXT NOT NULL,
    evidence_type TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    evidence_text TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 1.0,
    depth INTEGER NOT NULL DEFAULT 0,
    scanner_run_id INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, source_key, target_key, relation, evidence_type, evidence_ref)
);
CREATE INDEX IF NOT EXISTS idx_tg_osint_edges_source ON tg_osint_edges(session_name, source_key, relation);
CREATE INDEX IF NOT EXISTS idx_tg_osint_edges_target ON tg_osint_edges(session_name, target_key, relation);

CREATE TABLE IF NOT EXISTS tg_osint_gift_cache (
    session_name TEXT NOT NULL,
    peer_key TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'PUBLIC_LOOKUP',
    total_count INTEGER NOT NULL DEFAULT 0,
    loaded_count INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY(session_name, peer_key, mode)
);

CREATE TABLE IF NOT EXISTS tg_osint_gifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    owner_key TEXT NOT NULL,
    saved_id TEXT NOT NULL DEFAULT '',
    gift_id TEXT NOT NULL DEFAULT '',
    gift_type TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL DEFAULT '',
    sender_key TEXT NOT NULL DEFAULT '',
    sender_hidden INTEGER NOT NULL DEFAULT 0,
    sender_username TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    stars INTEGER,
    convert_stars INTEGER,
    upgrade_stars INTEGER,
    transfer_stars INTEGER,
    limited INTEGER NOT NULL DEFAULT 0,
    collectible INTEGER NOT NULL DEFAULT 0,
    unique_number INTEGER,
    slug TEXT NOT NULL DEFAULT '',
    pinned INTEGER NOT NULL DEFAULT 0,
    unsaved INTEGER NOT NULL DEFAULT 0,
    collection_ids TEXT NOT NULL DEFAULT '[]',
    raw_json TEXT NOT NULL DEFAULT '{}',
    fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, owner_key, saved_id, gift_id, received_at, sender_key)
);
CREATE INDEX IF NOT EXISTS idx_tg_osint_gifts_owner ON tg_osint_gifts(session_name, owner_key, fetched_at);
CREATE INDEX IF NOT EXISTS idx_tg_osint_gifts_sender ON tg_osint_gifts(session_name, sender_key, fetched_at);

CREATE TABLE IF NOT EXISTS tg_osint_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    chat_key TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    author_key TEXT NOT NULL DEFAULT '',
    message_date TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    has_media INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL DEFAULT '{}',
    indexed_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, chat_key, message_id)
);
CREATE INDEX IF NOT EXISTS idx_tg_osint_messages_chat ON tg_osint_messages(session_name, chat_key, message_date, message_id);
CREATE INDEX IF NOT EXISTS idx_tg_osint_messages_author ON tg_osint_messages(session_name, author_key, message_date);

CREATE TABLE IF NOT EXISTS tg_osint_media (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    dhash TEXT NOT NULL DEFAULT '',
    source_entity_key TEXT NOT NULL DEFAULT '',
    message_id INTEGER,
    file_path TEXT NOT NULL DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    mime TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(session_name, sha256, source_entity_key, message_id, file_path)
);
CREATE INDEX IF NOT EXISTS idx_tg_osint_media_sha ON tg_osint_media(session_name, sha256);
CREATE INDEX IF NOT EXISTS idx_tg_osint_media_dhash ON tg_osint_media(session_name, dhash);

INSERT OR REPLACE INTO schema_meta(key, value, updated_at)
VALUES ('schema_version', '8', datetime('now'));
