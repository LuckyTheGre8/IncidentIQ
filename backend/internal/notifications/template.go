package notifications

import (
	"fmt"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

const (
	EventIncidentOpened       = "incident.opened"
	EventIncidentEscalated    = "incident.escalated"
	EventIncidentAcknowledged = "incident.acknowledged"
	EventIncidentResolved     = "incident.resolved"
	EventManualNotify         = "incident.manual_notify"
)

// TemplateData provides structured incident context for notification formatting.
type TemplateData struct {
	IncidentID     string
	IncidentNumber int64
	Title          string
	Severity       string
	Status         string
	ServiceSlug    string
	EventType      string
	Note           string
}

// RenderNotification deterministically formats a redacted subject and body without dynamic template execution.
func RenderNotification(data TemplateData) (subject string, body string) {
	sev := strings.ToUpper(strings.TrimSpace(data.Severity))
	if sev == "" {
		sev = "MEDIUM"
	}
	title := strings.TrimSpace(security.RedactText(data.Title))
	if title == "" {
		title = "Untitled incident"
	}
	svc := strings.TrimSpace(data.ServiceSlug)
	if svc == "" {
		svc = "unspecified-service"
	}
	status := strings.TrimSpace(data.Status)
	if status == "" {
		status = "open"
	}

	subject = fmt.Sprintf("[IncidentIQ][%s] #%d %s (%s)", sev, data.IncidentNumber, title, status)
	if len(subject) > 200 {
		subject = subject[:200]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Event: %s\n", strings.TrimSpace(data.EventType))
	fmt.Fprintf(&b, "Incident: #%d — %s\n", data.IncidentNumber, title)
	fmt.Fprintf(&b, "Service: %s\n", svc)
	fmt.Fprintf(&b, "Severity: %s | Status: %s\n", sev, status)
	if note := strings.TrimSpace(security.RedactText(data.Note)); note != "" {
		fmt.Fprintf(&b, "Note: %s\n", note)
	}
	return subject, b.String()
}
