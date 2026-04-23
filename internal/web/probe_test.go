package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vibescan/internal/logging"
	"vibescan/internal/model"
)

// TestProbeAuthEnforcement_FiresOnUnauthenticatedAPI wires a synthetic
// captured-asset slice into RunProbes and asserts that the auth-replay
// probe raises a FindingMisconfig when an /api/users endpoint returns
// full data with no Authorization header.
func TestProbeAuthEnforcement_FiresOnUnauthenticatedAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/users":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"id": "1", "email": "alice@example.com"},
				{"id": "2", "email": "bob@example.com"},
				{"id": "3", "email": "carol@example.com"},
			})
		default:
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html>ok</html>"))
		}
	}))
	defer srv.Close()

	// Synthetic capture. We first fetch the endpoint ourselves to
	// learn its actual body size so the probe's delta-gate works
	// reliably regardless of json/encoder whitespace choices.
	probeSize := 0
	{
		resp, err := http.Get(srv.URL + "/api/users")
		if err != nil {
			t.Fatalf("warmup fetch: %v", err)
		}
		var buf [4096]byte
		n, _ := resp.Body.Read(buf[:])
		resp.Body.Close()
		probeSize = n
	}
	assets := []model.CapturedAsset{
		{
			URL:         srv.URL + "/api/users",
			Kind:        "xhr",
			Status:      200,
			ContentType: "application/json",
			Size:        probeSize,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings := RunProbes(
		ctx,
		srv.URL+"/",
		assets,
		ProbeConfig{
			Enabled:        true,
			UserAgent:      "vibescan-test",
			Timeout:        3 * time.Second,
			MaxAuthReplay:  3,
			RateLimitBurst: 5,
		},
		logging.New(false, false),
		nil,
	)

	sawAuth := false
	sawMiddleware := false
	for _, f := range findings {
		if f.Provider == "auth" {
			sawAuth = true
			if !strings.Contains(f.Evidence, "replay w/o auth") {
				t.Errorf("auth finding missing expected evidence, got %q", f.Evidence)
			}
		}
		if f.Provider == "next.js" {
			sawMiddleware = true
		}
	}
	if !sawAuth {
		t.Fatalf("expected auth-enforcement finding, got %d findings: %+v", len(findings), findings)
	}
	// Baseline / bypass responses are identical on this stub server
	// (no middleware), so the middleware-bypass probe must NOT fire
	// — confirming the CheckRedirect=never behaviour only triggers
	// on real divergence.
	if sawMiddleware {
		t.Errorf("middleware-bypass probe should not fire on a server without middleware, but did")
	}
}
