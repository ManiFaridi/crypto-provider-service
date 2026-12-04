package signer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/hyperledger/aries-framework-go/pkg/doc/util"
	"github.com/hyperledger/aries-framework-go/pkg/doc/verifiable"
)

func TestSDJWTIssuanceSubjectRepresentations(t *testing.T) {
	publicKey := map[string]interface{}{"kty": "OKP", "crv": "Ed25519", "x": "fixture-public-key"}
	for _, array := range []bool{false, true} {
		for _, mode := range []string{"jwk", "kid", "bare-jwk"} {
			t.Run(mode+map[bool]string{false: "/object", true: "/array"}[array], func(t *testing.T) {
				confirmation := map[string]interface{}{"jwk": publicKey}
				var input interface{} = confirmation
				if mode == "kid" {
					confirmation = map[string]interface{}{"kid": "did:jwk:fixture#0"}
					input = confirmation
				}
				if mode == "bare-jwk" {
					input = publicKey
				}
				subject := verifiable.Subject{CustomFields: map[string]interface{}{"vct": "Membership", "cnf": input, "allow": true}}
				var representation interface{} = subject
				if array {
					representation = []verifiable.Subject{subject}
				}
				var received map[string]interface{}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/issue" {
						t.Error("unexpected issuance route")
					}
					if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
						t.Error(err)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"sdjwt":"transport-fixture"}`))
				}))
				defer server.Close()
				svc := &Service{sdjwtServiceUrl: server.URL}
				vc := &verifiable.Credential{Subject: representation, Types: []string{"VerifiableCredential"}, Issuer: verifiable.Issuer{ID: "did:jwk:fixture"}, Issued: util.NewTime(time.Now())}
				_, err := svc.createSdJwt(vc, "", "", "transit", "", "test", "EdDSA", nil, "", nil, "", vc.Issuer.ID, nil)
				if err != nil {
					t.Fatal(err)
				}
				if received["vct"] != "Membership" {
					t.Fatalf("subject vct was lost: %v", received["vct"])
				}
				holder := received["holder"].(map[string]interface{})
				if !reflect.DeepEqual(holder["cnf"], confirmation) {
					t.Fatalf("confirmation changed shape: %#v", holder["cnf"])
				}
			})
		}
	}
}
