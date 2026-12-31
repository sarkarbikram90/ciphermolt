package migrations

import _ "embed"

// InitSQL embeds the initial idempotent PostgreSQL schema migration.
//
//go:embed 000001_init.sql
var InitSQL string

// EnterpriseInternalSQL embeds the v2 enterprise internal crypto-agility schema migration.
//
//go:embed 000002_enterprise_internal.sql
var EnterpriseInternalSQL string

//go:embed 000003_service_versions.sql
var ServiceSQL string

// All returns ordered idempotent SQL migrations to apply on startup.
func All() []string {
	return []string{InitSQL, EnterpriseInternalSQL, ServiceSQL}
}
