package incidents

import "strings"

const (
	StatusOpen          = "open"
	StatusAcknowledged  = "acknowledged"
	StatusInvestigating = "investigating"
	StatusResolved      = "resolved"
	StatusClosed        = "closed"

	SeverityCritical      = "critical"
	SeverityHigh          = "high"
	SeverityMedium        = "medium"
	SeverityLow           = "low"
	SeverityInformational = "informational"
)

var severityRanks = map[string]int{
	SeverityInformational: 1,
	SeverityLow:           2,
	SeverityMedium:        3,
	SeverityHigh:          4,
	SeverityCritical:      5,
}

// IsValidSeverity reports whether severity is one of IncidentIQ's documented severities.
func IsValidSeverity(severity string) bool {
	_, ok := severityRanks[strings.ToLower(strings.TrimSpace(severity))]
	return ok
}

// NormalizeSeverity canonicalizes a severity string or alert label to a valid severity.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SeverityCritical, "crit", "p1", "page":
		return SeverityCritical
	case SeverityHigh, "error", "err", "p2", "major":
		return SeverityHigh
	case SeverityMedium, "warning", "warn", "moderate", "p3":
		return SeverityMedium
	case SeverityLow, "minor", "p4":
		return SeverityLow
	case SeverityInformational, "info", "notice":
		return SeverityInformational
	default:
		return SeverityMedium
	}
}

// SeverityRank returns the comparison rank for escalation decisions (higher = more severe).
func SeverityRank(severity string) int {
	rank, ok := severityRanks[strings.ToLower(strings.TrimSpace(severity))]
	if !ok {
		return severityRanks[SeverityMedium]
	}
	return rank
}
