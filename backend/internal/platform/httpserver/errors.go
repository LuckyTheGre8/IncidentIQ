package httpserver

import (
	"net/http"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

// Machine-readable error codes for API error envelopes.
const (
	CodeBadRequest           = "bad_request"
	CodeUnauthorized         = "unauthorized"
	CodeForbidden            = "forbidden"
	CodeNotFound             = "not_found"
	CodeMethodNotAllowed     = "method_not_allowed"
	CodePayloadTooLarge      = "payload_too_large"
	CodeUnsupportedMediaType = "unsupported_media_type"
	CodeRateLimited          = "rate_limited"
	CodeServiceUnavailable   = "service_unavailable"
	CodeInternalError        = "internal_error"
)

// ErrorBody describes an API error with machine-readable code and request ID.
type ErrorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

// ErrorResponse is the standard JSON error envelope returned by IncidentIQ APIs.
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

// WriteError writes a structured JSON error envelope including the context request ID.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	var reqID string
	if r != nil {
		reqID = logging.RequestIDFromContext(r.Context())
	}
	WriteJSON(w, status, ErrorResponse{
		Error: ErrorBody{
			Code:      code,
			Message:   message,
			RequestID: reqID,
		},
	})
}
