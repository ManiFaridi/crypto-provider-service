package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpserver "github.com/eclipse-xfsc/crypto-provider-service/v2/gen/http/signer/server"
	goahttp "goa.design/goa/v3/http"

	ariesjwk "github.com/hyperledger/aries-framework-go/component/kmscrypto/doc/jose/jwk"
	"github.com/hyperledger/aries-framework-go/pkg/doc/signature/verifier"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func TestStatusListJWTHTTPContract(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/credential/verify", strings.NewReader(`{"credential":"dG9rZW4="}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("x-format", "statuslist+jwt")
	request, err := httpserver.DecodeVerifyCredentialRequest(goahttp.NewMuxer(), goahttp.RequestDecoder)(r)
	if err != nil || request.XFormat != "statuslist+jwt" {
		t.Fatalf("HTTP contract rejected status JWT: %v", err)
	}
}

func TestStatusListJWTVerification(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "did:web:issuer.example#status"
	service := &Service{keyFetcher: func(did, keyID string) (*verifier.PublicKey, error) {
		if did != "did:web:issuer.example" || keyID != kid {
			t.Fatal("incorrect DID key resolution")
		}
		j := &ariesjwk.JWK{}
		j.Key = &key.PublicKey
		return &verifier.PublicKey{JWK: j}, nil
	}}
	for _, tc := range []struct {
		name, typ               string
		expired, otherKey, want bool
	}{
		{"valid", "statuslist+jwt", false, false, true},
		{"expired", "statuslist+jwt", true, false, false},
		{"signature mismatch", "statuslist+jwt", false, true, false},
		{"different token type", "JWT", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := jwt.New()
			_ = token.Set("iss", "https://issuer.example/status")
			_ = token.Set("sub", "https://issuer.example/status/1")
			_ = token.Set("iat", time.Now().Add(-time.Hour))
			expires := time.Now().Add(time.Hour)
			if tc.expired {
				expires = time.Now().Add(-time.Minute)
			}
			_ = token.Set("exp", expires)
			_ = token.Set("status_list", map[string]any{"bits": 1, "lst": "example"})
			header := jws.NewHeaders()
			_ = header.Set("kid", kid)
			_ = header.Set("typ", tc.typ)
			signingKey := key
			if tc.otherKey {
				signingKey = other
			}
			encoded, err := jwt.Sign(token, jwt.WithKey(jwa.ES256, signingKey, jws.WithProtectedHeaders(header)))
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.verifyStatusListJWT(context.Background(), encoded)
			if err != nil || result.Valid != tc.want {
				t.Fatalf("verification result %v, error %v", result, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.verifyStatusListJWT(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled operation continued")
	}
}
