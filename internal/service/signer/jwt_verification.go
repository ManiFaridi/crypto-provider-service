package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/eclipse-xfsc/crypto-provider-service/v2/gen/signer"
	"github.com/hyperledger/aries-framework-go/pkg/doc/signature/verifier"
	"github.com/hyperledger/aries-framework-go/pkg/doc/verifiable"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// JWT VC proof is the enclosing JWS, so it has no JSON-LD proof member.
// Keep verification in the native Signer and use its configured key resolver
// and additional credential verifiers, as for linked-data credentials.
func (s *Service) verifyJWTCredential(ctx context.Context, raw []byte) (*signer.VerifyResult, error) {
	invalid := &signer.VerifyResult{Valid: false}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.Count(string(raw), ".") != 2 || strings.Contains(string(raw), "~") {
		return invalid, nil
	}
	// This preliminary parse only checks the representation and registered
	// dates. It is not a proof verdict; parseCredential below verifies the JWS.
	token, err := jwt.Parse(raw, jwt.WithVerify(false), jwt.WithValidate(true))
	if err != nil {
		return invalid, nil
	}
	claim, present := token.Get("vc")
	vcClaim, object := claim.(map[string]interface{})
	// An unavailable resolver is an operation failure, not a negative proof.
	var keyError error
	operation := *s
	operation.keyFetcher = func(issuer, keyID string) (*verifier.PublicKey, error) {
		key, err := s.keyFetcher(issuer, keyID)
		if err != nil || key == nil {
			keyError = fmt.Errorf("credential verification key unavailable")
		}
		return key, err
	}
	var vc *verifiable.Credential
	if present {
		if !object || len(vcClaim) == 0 || token.Issuer() == "" {
			return invalid, nil
		}
		vc, err = operation.parseCredential(raw, true)
	} else {
		vc, err = operation.parseFlatJWTCredential(raw)
	}
	if keyError != nil {
		return nil, keyError
	}
	if err != nil || vc == nil || vc.JWT == "" || vc.Issuer.ID == "" {
		return invalid, nil
	}
	isCredential := false
	for _, typ := range vc.Types {
		isCredential = isCredential || typ == verifiable.VCType
	}
	if !isCredential || validateCredentialSubject(vc.Subject) != nil {
		return invalid, nil
	}
	for _, verifier := range s.verifiers {
		if err := verifier.VerifyCredential(ctx, vc); err != nil {
			return invalid, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &signer.VerifyResult{Valid: true}, nil
}

// The Clearing Center's vc+jwt representation carries the VC 2.0 fields at
// the top level, rather than under a legacy "vc" claim. Verify its JWS first,
// then adapt the authenticated fields to the native credential verifier model.
func (s *Service) parseFlatJWTCredential(raw []byte) (*verifiable.Credential, error) {
	message, err := jws.Parse(raw)
	if err != nil || len(message.Signatures()) != 1 {
		return nil, fmt.Errorf("invalid compact credential")
	}
	header := message.Signatures()[0].ProtectedHeaders()
	if header.Type() != "vc+jwt" {
		return nil, fmt.Errorf("expected vc+jwt credential")
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(message.Payload(), &fields); err != nil {
		return nil, err
	}
	issuer, _ := fields["issuer"].(string)
	if object, ok := fields["issuer"].(map[string]interface{}); ok {
		issuer, _ = object["id"].(string)
	}
	if !strings.HasPrefix(issuer, "did:") {
		return nil, fmt.Errorf("credential issuer DID is required")
	}
	keyID := header.KeyID()
	if strings.HasPrefix(keyID, "#") {
		keyID = issuer + keyID
	}
	if !strings.HasPrefix(keyID, issuer+"#") {
		return nil, fmt.Errorf("issuer verification method is required")
	}
	switch header.Algorithm() {
	case jwa.ES256, jwa.ES384, jwa.ES512, jwa.EdDSA, jwa.PS256, jwa.PS384, jwa.PS512, jwa.RS256, jwa.RS384, jwa.RS512:
	default:
		return nil, fmt.Errorf("unsupported credential algorithm")
	}
	publicKey, err := s.keyFetcher(issuer, keyID)
	if err != nil || publicKey == nil {
		return nil, fmt.Errorf("credential verification key unavailable")
	}
	var key any
	if publicKey.JWK != nil {
		key = publicKey.JWK.Key
	} else if header.Algorithm() == jwa.EdDSA && len(publicKey.Value) == ed25519.PublicKeySize {
		key = ed25519.PublicKey(publicKey.Value)
	} else {
		return nil, fmt.Errorf("unsupported credential verification key")
	}
	if _, err := jwt.Parse(raw, jwt.WithKey(header.Algorithm(), key)); err != nil {
		return nil, err
	}
	now := time.Now()
	for _, mapping := range [][2]string{{"validFrom", "issuanceDate"}, {"validUntil", "expirationDate"}} {
		if value, exists := fields[mapping[0]]; exists {
			text, ok := value.(string)
			date, err := time.Parse(time.RFC3339, text)
			if !ok || err != nil || (mapping[0] == "validFrom" && date.After(now)) || (mapping[0] == "validUntil" && !date.After(now)) {
				return nil, fmt.Errorf("credential is outside its validity period")
			}
			fields[mapping[1]] = text
		}
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	// The signature was checked above. Aries' JSON-LD 1.1 schema validator
	// does not understand the VC 2.0 context; parse its model without fetching
	// or rewriting that context, then apply our common native checks.
	vc, err := verifiable.ParseCredential(payload, verifiable.WithDisabledProofCheck(), verifiable.WithCredDisableValidation())
	if err != nil {
		return nil, err
	}
	vc.JWT = string(raw)
	return vc, nil
}
