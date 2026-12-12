package notifications

import (
	"context"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig configures outbound email notifications. Leaving Host empty disables sending safely.
type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	Timeout  time.Duration
}

// SendMailFunc matches net/smtp.SendMail for deterministic dependency injection in tests.
type SendMailFunc func(addr string, a smtp.Auth, from string, to []string, msg []byte) error

// EmailAdapter delivers incident notifications via SMTP when explicitly configured.
type EmailAdapter struct {
	cfg      SMTPConfig
	sendMail SendMailFunc
}

// NewEmailAdapter constructs an EmailAdapter with safe defaults.
func NewEmailAdapter(cfg SMTPConfig, sendMail SendMailFunc) *EmailAdapter {
	if cfg.Port <= 0 {
		cfg.Port = 587
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if sendMail == nil {
		sendMail = smtp.SendMail
	}
	return &EmailAdapter{cfg: cfg, sendMail: sendMail}
}

// Channel identifies this adapter as the email channel.
func (a *EmailAdapter) Channel() string {
	return ChannelEmail
}

// Send formats and dispatches a redacted MIME email message over SMTP.
func (a *EmailAdapter) Send(ctx context.Context, msg Message, dest ResolvedDestination) error {
	if strings.TrimSpace(a.cfg.Host) == "" {
		return MarkPermanent(fmt.Errorf("smtp host is not configured; email delivery disabled"))
	}

	fromRaw := strings.TrimSpace(a.cfg.From)
	fromAddr, err := mail.ParseAddress(fromRaw)
	if err != nil || fromAddr.Address == "" {
		return MarkPermanent(fmt.Errorf("invalid SMTP_FROM address: %w", err))
	}

	toRaw := strings.TrimSpace(dest.Destination.TargetConfig["to"])
	toAddr, err := mail.ParseAddress(toRaw)
	if err != nil || toAddr.Address == "" {
		return MarkPermanent(fmt.Errorf("invalid destination email target: %w", err))
	}

	safeSubject := sanitizeHeaderValue(msg.Subject)
	safeBody := strings.ReplaceAll(msg.Body, "\r\n", "\n")
	rawMsg := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		fromAddr.Address, toAddr.Address, safeSubject, strings.ReplaceAll(safeBody, "\n", "\r\n"),
	)

	var auth smtp.Auth
	if a.cfg.Username != "" || a.cfg.Password != "" {
		auth = smtp.PlainAuth("", a.cfg.Username, a.cfg.Password, a.cfg.Host)
	}

	addr := net.JoinHostPort(a.cfg.Host, strconv.Itoa(a.cfg.Port))
	errCh := make(chan error, 1)
	go func() {
		errCh <- a.sendMail(addr, auth, fromAddr.Address, []string{toAddr.Address}, []byte(rawMsg))
	}()

	timer := time.NewTimer(a.cfg.Timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrTransient, ctx.Err())
	case <-timer.C:
		return fmt.Errorf("%w: smtp send timed out after %s", ErrTransient, a.cfg.Timeout)
	case sendErr := <-errCh:
		if sendErr != nil {
			return fmt.Errorf("%w: smtp send: %v", ErrTransient, sendErr)
		}
		return nil
	}
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
