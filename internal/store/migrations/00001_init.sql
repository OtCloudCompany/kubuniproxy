-- +goose Up
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    display_name  TEXT    NOT NULL DEFAULT '',
    email         TEXT    NOT NULL DEFAULT '',
    password_hash TEXT    NOT NULL DEFAULT '',
    role          TEXT    NOT NULL DEFAULT 'user'
                  CHECK (role IN ('user', 'super_admin', 'library_admin', 'stats_viewer')),
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_login_at TEXT
);

-- Resources and their stanzas. source records where a resource came from:
-- the config file, a harvested EZproxy stanza, or one an admin added.
CREATE TABLE resources (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    source     TEXT    NOT NULL CHECK (source IN ('config', 'harvested', 'custom')),
    start_url  TEXT    NOT NULL DEFAULT '',
    stanza     TEXT    NOT NULL DEFAULT '',
    origin_ref TEXT    NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (source, name)
);

-- Alias labels for publisher origins that cannot be flattened into one
-- hostname label (see docs/decisions/0005-hostname-mapping.md).
CREATE TABLE host_aliases (
    label      TEXT    PRIMARY KEY,
    scheme     TEXT    NOT NULL CHECK (scheme IN ('http', 'https')),
    host       TEXT    NOT NULL,
    port       INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- +goose Down
DROP TABLE host_aliases;
DROP TABLE resources;
DROP TABLE users;
