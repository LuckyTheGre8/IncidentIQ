package evidence

import "testing"

func TestValidateBackendURLAndMaskSecret(t *testing.T) {
	u, err := ValidateBackendURL("https://prometheus.internal:9090/")
	if err != nil || u != "https://prometheus.internal:9090" {
		t.Fatalf("expected trimmed valid URL, got %q err=%v", u, err)
	}

	invalidURLs := []string{
		"",
		"ftp://prom.internal",
		"https://user:pass@prom.internal",
		"http://169.254.169.254/latest/meta-data",
		"http://metadata.google.internal/computeMetadata",
	}
	for _, raw := range invalidURLs {
		if _, err := ValidateBackendURL(raw); err == nil {
			t.Fatalf("expected error for invalid/unsafe backend URL %q", raw)
		}
	}

	if got := MaskBackendSecret(""); got != "" {
		t.Fatalf("expected empty mask for empty secret, got %q", got)
	}
	if got := MaskBackendSecret("abc"); got != "****" {
		t.Fatalf("expected **** for short secret, got %q", got)
	}
	if got := MaskBackendSecret("my-super-bearer-token-9876"); got != "****9876" {
		t.Fatalf("expected ****9876, got %q", got)
	}
}
