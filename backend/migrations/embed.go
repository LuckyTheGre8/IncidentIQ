package migrations

import "embed"

// FS holds all ordered SQL migration files for IncidentIQ.
//
//go:embed *.sql
var FS embed.FS
