package migrations

import _ "embed"

// InitSQL embeds the initial idempotent PostgreSQL schema migration.
//
//go:embed 000001_init.sql
var InitSQL string
