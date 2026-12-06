package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpserver "github.com/eclipse-xfsc/crypto-provider-service/v2/gen/http/signer/server"
	goasigner "github.com/eclipse-xfsc/crypto-provider-service/v2/gen/signer"
	ariesjwk "github.com/hyperledger/aries-framework-go/component/kmscrypto/doc/jose/jwk"
	"github.com/hyperledger/aries-framework-go/pkg/doc/signature/verifier"
	"github.com/hyperledger/aries-framework-go/pkg/doc/verifiable"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"go.uber.org/zap"
	goahttp "goa.design/goa/v3/http"
)

type jwtRejectingVerifier struct{}

func (jwtRejectingVerifier) VerifyCredential(context.Context, *verifiable.Credential) error {
	return errors.New("configured credential verifier rejected fixture")
}
func (jwtRejectingVerifier) VerifyPresentation(context.Context, *verifiable.Presentation) error {
	return nil
}

func TestJWTCredentialHTTPContract(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/credential/verify", strings.NewReader(`{"credential":"dG9rZW4="}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("x-format", "jwt_vc_json")
	request, err := httpserver.DecodeVerifyCredentialRequest(goahttp.NewMuxer(), goahttp.RequestDecoder)(r)
	if err != nil || request.XFormat != "jwt_vc_json" {
		t.Fatalf("HTTP contract rejected JWT VC: %v", err)
	}
}

func TestJWTCredentialVerification(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "did:web:issuer.example"
	const kid = issuer + "#credential"
	service := &Service{logger: zap.NewNop(), keyFetcher: func(did, keyID string) (*verifier.PublicKey, error) {
		if did != issuer || (keyID != kid && keyID != "credential") {
			return nil, errors.New("unexpected verification method")
		}
		j := &ariesjwk.JWK{}
		j.Key = &key.PublicKey
		return &verifier.PublicKey{JWK: j, Type: "JsonWebKey2020"}, nil
	}}
	baseFetcher := service.keyFetcher
	for _, name := range []string{"valid", "signature mismatch", "expired", "not yet valid", "missing vc", "wrong type", "additional verifier", "flat valid", "flat expired", "flat signature mismatch", "flat wrong type", "resolver unavailable"} {
		t.Run(name, func(t *testing.T) {
			vc := map[string]any{"@context": []string{"https://www.w3.org/2018/credentials/v1"},
				"type": []string{"VerifiableCredential"}, "credentialSubject": map[string]any{"id": "did:web:holder.example"}}
			claims := map[string]any{"iss": issuer, "iat": time.Now().Add(-time.Hour).Unix(),
				"nbf": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(time.Hour).Unix(), "vc": vc}
			if name == "expired" {
				claims["exp"] = time.Now().Add(-time.Minute).Unix()
			}
			if name == "not yet valid" {
				claims["nbf"] = time.Now().Add(time.Hour).Unix()
			}
			if name == "missing vc" {
				delete(claims, "vc")
			}
			if name == "wrong type" {
				vc["type"] = []string{"NotACredential"}
			}
			if strings.HasPrefix(name, "flat ") {
				claims = vc
				claims["@context"] = []string{"https://www.w3.org/ns/credentials/v2"}
				claims["issuer"] = issuer
				claims["validFrom"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
				claims["validUntil"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
				if name == "flat expired" {
					claims["validUntil"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
				}
				if name == "flat wrong type" {
					claims["type"] = []string{"NotACredential"}
				}
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			header := jws.NewHeaders()
			_ = header.Set("typ", "JWT")
			if strings.HasPrefix(name, "flat ") {
				_ = header.Set("typ", "vc+jwt")
			}
			_ = header.Set("kid", kid)
			signingKey := key
			if strings.Contains(name, "signature mismatch") {
				signingKey = other
			}
			raw, err := jws.Sign(payload, jws.WithKey(jwa.ES256, signingKey, jws.WithProtectedHeaders(header)))
			if err != nil {
				t.Fatal(err)
			}
			service.verifiers = nil
			service.keyFetcher = baseFetcher
			if name == "resolver unavailable" {
				service.keyFetcher = func(string, string) (*verifier.PublicKey, error) { return nil, errors.New("resolver unavailable") }
			}
			if name == "additional verifier" {
				service.verifiers = []Verifier{jwtRejectingVerifier{}}
			}
			result, err := service.VerifyCredential(context.Background(), &goasigner.VerifyCredentialRequest{XFormat: "jwt_vc_json", Credential: raw})
			if name == "resolver unavailable" {
				if err == nil || result != nil {
					t.Fatalf("unavailable resolver must be an operation error, got %v, %v", result, err)
				}
				return
			}
			if err != nil || result.Valid != (name == "valid" || name == "flat valid") {
				t.Fatalf("result %v, error %v", result, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.verifyJWTCredential(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled operation continued")
	}
}
