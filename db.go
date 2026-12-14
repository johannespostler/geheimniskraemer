package main

import (
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id                   INTEGER PRIMARY KEY,
	name                 TEXT NOT NULL UNIQUE,
	user_handle          BLOB NOT NULL UNIQUE, -- random WebAuthn user handle, returned by discoverable credentials
	recovery_verifier    BLOB,                 -- SHA-256 of the client-derived recovery verifier
	recovery_wrapped_key BLOB,                 -- vault key wrapped by the recovery-code KEK
	created_at           INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS sessions (
	id         TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
	id                TEXT PRIMARY KEY, -- base64url credential ID
	user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	credential_data   BLOB NOT NULL,    -- serialized webauthn.Credential
	wrapped_vault_key BLOB NOT NULL,    -- vault key wrapped by this passkey's PRF-derived KEK
	name              TEXT NOT NULL DEFAULT '',
	created_at        INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS entries (
	id         TEXT PRIMARY KEY, -- client-generated UUID
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	ciphertext BLOB NOT NULL,    -- AES-GCM encrypted entry JSON; opaque to the server
	updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS entries_user ON entries(user_id);

CREATE TABLE IF NOT EXISTS invites (
	token      TEXT PRIMARY KEY,
	username   TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_devices (
	id         TEXT PRIMARY KEY, -- SHA-256 of the cookie token (hashToken)
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	label      TEXT NOT NULL DEFAULT '', -- derived from User-Agent at creation
	created_at INTEGER NOT NULL DEFAULT (unixepoch()),
	last_seen  INTEGER NOT NULL DEFAULT (unixepoch()),
	expires_at INTEGER NOT NULL
);
`

func openDB(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// Additive migrations for databases created before these columns existed.
	for _, alter := range []string{
		`ALTER TABLE users ADD COLUMN recovery_verifier BLOB`,
		`ALTER TABLE users ADD COLUMN recovery_wrapped_key BLOB`,
		`ALTER TABLE users ADD COLUMN totp_secret BLOB`,       // RFC 6238 secret, NULL = not enrolled
		`ALTER TABLE users ADD COLUMN totp_last_step INTEGER`, // last accepted time-step, replay guard
		// Brute-force lockout for TOTP (persisted so a restart doesn't reset it).
		`ALTER TABLE users ADD COLUMN totp_fails INTEGER NOT NULL DEFAULT 0`,             // consecutive wrong codes
		`ALTER TABLE users ADD COLUMN totp_locked_until INTEGER`,                         // unix time; NULL = not locked
		`ALTER TABLE users ADD COLUMN totp_fails_since_login INTEGER NOT NULL DEFAULT 0`, // shown to the user at next login
		// Usage timestamps, shown in settings so unexpected use or tampering is visible.
		`ALTER TABLE credentials ADD COLUMN last_used_at INTEGER`, // last successful login assertion; NULL = never
		`ALTER TABLE users ADD COLUMN recovery_set_at INTEGER`,    // when the current recovery code was stored
		`ALTER TABLE users ADD COLUMN recovery_used_at INTEGER`,   // last completed recovery; NULL = never
	} {
		if _, err := db.Exec(alter); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			db.Close()
			return nil, fmt.Errorf("migrate: %w", err)
		}
	}
	return db, nil
}
