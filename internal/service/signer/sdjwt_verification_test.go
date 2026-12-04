package signer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSDJWTVerificationContract(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		status    int
		valid     bool
		wantError bool
	}{
		{"valid", `{"result":{"isValid":true,"isSignatureValid":true},"claims":{"fixture":true}}`, 200, true, false},
		{"invalid signature", `{"result":{"isValid":true,"isSignatureValid":false},"claims":{"fixture":true}}`, 200, false, false},
		{"invalid overall", `{"result":{"isValid":false}}`, 200, false, false},
		{"empty result", `{"result":{}}`, 200, false, true},
		{"missing overall", `{"result":{"isSignatureValid":true}}`, 200, false, true},
		{"null verdict", `{"result":{"isValid":true,"isSignatureValid":null}}`, 200, false, true},
		{"nonboolean verdict", `{"result":{"isValid":"true"}}`, 200, false, true},
		{"missing result", `{"claims":{"fixture":true}}`, 200, false, true},
		{"invalid json", `credential-secret`, 200, false, true},
		{"unavailable", `credential-secret`, 503, false, true},
		// The legacy service also uses 400 for dependency failures. It must not be
		// silently classified as a completed negative verification.
		{"ambiguous legacy rejection", `{"error":"credential-secret"}`, 400, false, true},
		{"oversized response", strings.Repeat("x", (1<<20)+1), 200, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/verify" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("unexpected verification transport")
				}
				var request map[string]interface{}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["sdjwt"] != "credential-secret" {
					t.Error("credential was not sent to the configured verifier")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			service := &Service{sdjwtServiceUrl: server.URL}
			result, err := service.verifySdJwt(context.Background(), []byte("credential-secret"), []string{}, false, "", "")
			if (err != nil) != tc.wantError {
				t.Fatalf("unexpected error outcome: %v", err)
			}
			if err != nil {
				if result != nil {
					t.Fatal("failure returned a verification result")
				}
				if strings.Contains(err.Error(), "credential-secret") {
					t.Fatal("credential leaked into error")
				}
				return
			}
			if result == nil || result.Valid != tc.valid {
				t.Fatal("incorrect verification verdict")
			}
			if !tc.valid && result.DisclosedCredential != nil {
				t.Fatal("rejected claims were returned")
			}
			if tc.valid && result.DisclosedCredential == nil {
				t.Fatal("verified claims were omitted")
			}
		})
	}
}

func TestSDJWTVerificationCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	result, err := (&Service{sdjwtServiceUrl: server.URL}).verifySdJwt(ctx, []byte("fixture"), []string{}, false, "", "")
	if err == nil || result != nil || time.Since(started) > time.Second {
		t.Fatal("caller cancellation was not honored")
	}
}

func TestSDJWTVerificationDoesNotFollowRedirect(t *testing.T) {
	contacted := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacted = true }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	result, err := (&Service{sdjwtServiceUrl: server.URL}).verifySdJwt(context.Background(), []byte("fixture"), []string{}, false, "", "")
	if err == nil || result != nil || contacted {
		t.Fatal("verification followed a redirect or claimed a verdict")
	}
}
