package security

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

const (
	HeaderWebhookSignature = "X-IncidentIQ-Signature"
	HeaderWebhookTimestamp = "X-IncidentIQ-Timestamp"
	HeaderAlertSourceID    = "X-Alert-Source-ID"
	signaturePrefix        = "sha256="
)

var (
	ErrWebhookUnauthorized = errors.New("webhook authentication failed")
	ErrWebhookReplay       = errors.New("webhook timestamp outside allowed replay window")
)

// HashWebhookSecret computes the SHA-256 hex digest for storing webhook secrets without plaintext.
func HashWebhookSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// SignWebhookPayload computes an HMAC-SHA256 signature header value over "<unix>.<body>".
func SignWebhookPayload(secret string, ts time.Time, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(ts.UTC().Unix(), 10)))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookBearerHash validates an Authorization: Bearer token against a stored SHA-256 hex digest.
func VerifyWebhookBearerHash(secretHash string, r *http.Request) error {
	expectedHash := strings.ToLower(strings.TrimSpace(secretHash))
	if len(expectedHash) != sha256.Size*2 {
		return ErrWebhookUnauthorized
	}
	expectedBytes, err := hex.DecodeString(expectedHash)
	if err != nil {
		return ErrWebhookUnauthorized
	}

	provided, ok := extractBearerToken(r)
	if !ok {
		return ErrWebhookUnauthorized
	}
	providedDigest := sha256.Sum256([]byte(provided))
	if subtle.ConstantTimeCompare(expectedBytes, providedDigest[:]) != 1 {
		return ErrWebhookUnauthorized
	}
	return nil
}

func extractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	parts := strings.SplitN(authz, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	provided := strings.TrimSpace(parts[1])
	if provided == "" {
		return "", false
	}
	return provided, true
}

// VerifyWebhookRequest validates either an HMAC-SHA256 signature + timestamp (replay-protected)
// or a constant-time Bearer token against secret.
func VerifyWebhookRequest(secret string, r *http.Request, body []byte, now time.Time, replayWindow time.Duration) error {
	if secret == "" {
		return ErrWebhookUnauthorized
	}

	sigHeader := strings.TrimSpace(r.Header.Get(HeaderWebhookSignature))
	tsHeader := strings.TrimSpace(r.Header.Get(HeaderWebhookTimestamp))
	if sigHeader != "" || tsHeader != "" {
		return verifySignedWebhook(secret, sigHeader, tsHeader, body, now, replayWindow)
	}

	provided, ok := extractBearerToken(r)
	if !ok {
		return ErrWebhookUnauthorized
	}

	expectedDigest := sha256.Sum256([]byte(secret))
	providedDigest := sha256.Sum256([]byte(provided))
	if subtle.ConstantTimeCompare(expectedDigest[:], providedDigest[:]) != 1 {
		return ErrWebhookUnauthorized
	}
	return nil
}

func verifySignedWebhook(secret, sigHeader, tsHeader string, body []byte, now time.Time, replayWindow time.Duration) error {
	if sigHeader == "" || tsHeader == "" || !strings.HasPrefix(sigHeader, signaturePrefix) {
		return ErrWebhookUnauthorized
	}
	unixSec, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return ErrWebhookUnauthorized
	}
	ts := time.Unix(unixSec, 0).UTC()
	if replayWindow <= 0 {
		replayWindow = 5 * time.Minute
	}
	skew := now.UTC().Sub(ts)
	if skew < 0 {
		skew = -skew
	}
	if skew > replayWindow {
		return ErrWebhookReplay
	}

	providedHex := strings.TrimPrefix(sigHeader, signaturePrefix)
	providedMAC, err := hex.DecodeString(providedHex)
	if err != nil {
		return ErrWebhookUnauthorized
	}

	expectedSig := strings.TrimPrefix(SignWebhookPayload(secret, ts, body), signaturePrefix)
	expectedMAC, _ := hex.DecodeString(expectedSig)
	if !hmac.Equal(providedMAC, expectedMAC) {
		return ErrWebhookUnauthorized
	}
	return nil
}

// WebhookSourceSecretLookup resolves a stored SHA-256 secret hash for an active alert source ID.
type WebhookSourceSecretLookup func(ctx context.Context, sourceID string) (secretHash string, active bool, err error)

// WebhookAuthMiddleware enforces JSON Content-Type, body size cap, and secret/HMAC verification.
func WebhookAuthMiddleware(secret config.Secret, maxBodyBytes int64, replayWindow time.Duration, logger *slog.Logger) httpserver.Middleware {
	return WebhookAuthMiddlewareWithSources(secret, maxBodyBytes, replayWindow, logger, nil)
}

// WebhookAuthMiddlewareWithSources enforces JSON Content-Type, body size cap, and authentication
// using either a global shared secret (HMAC or Bearer) or per-source Bearer credential lookup when
// X-Alert-Source-ID is supplied.
func WebhookAuthMiddlewareWithSources(secret config.Secret, maxBodyBytes int64, replayWindow time.Duration, logger *slog.Logger, sourceLookup WebhookSourceSecretLookup) httpserver.Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 512 << 10
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				httpserver.WriteError(w, r, http.StatusUnsupportedMediaType, httpserver.CodeUnsupportedMediaType, "Content-Type must be application/json")
				return
			}

			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, "webhook payload exceeds maximum allowed size")
					return
				}
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "failed to read webhook payload")
				return
			}

			verifyErr := VerifyWebhookRequest(secret.Value(), r, body, time.Now().UTC(), replayWindow)
			if verifyErr != nil && sourceLookup != nil {
				if sourceID := strings.TrimSpace(r.Header.Get(HeaderAlertSourceID)); sourceID != "" {
					if secretHash, active, lookupErr := sourceLookup(r.Context(), sourceID); lookupErr == nil && active {
						if hashErr := VerifyWebhookBearerHash(secretHash, r); hashErr == nil {
							verifyErr = nil
						}
					}
				}
			}
			if verifyErr != nil {
				logging.FromContext(r.Context(), logger).Warn("webhook authentication rejected",
					slog.String("request_id", logging.RequestIDFromContext(r.Context())),
					slog.String("reason", fmt.Sprintf("%v", verifyErr)),
				)
				httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "invalid webhook credentials")
				return
			}

			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
		})
	}
}
