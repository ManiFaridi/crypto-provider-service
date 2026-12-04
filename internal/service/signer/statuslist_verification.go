package signer

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/eclipse-xfsc/crypto-provider-service/v2/gen/signer"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// Status list JWTs are ordinary signed JWTs, not SD-JWT credentials. Resolve
// their DID verification method using the same resolver as linked-data proofs.
func (s *Service) verifyStatusListJWT(ctx context.Context, credential []byte) (*signer.VerifyResult, error) {
	invalid := &signer.VerifyResult{Valid: false}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	message, err := jws.Parse(credential)
	if err != nil || len(message.Signatures()) != 1 {
		return invalid, nil
	}
	header := message.Signatures()[0].ProtectedHeaders()
	if header.Type() != "statuslist+jwt" {
		return invalid, nil
	}
	did, fragment, ok := strings.Cut(header.KeyID(), "#")
	if !ok || !strings.HasPrefix(did, "did:") || fragment == "" {
		return invalid, nil
	}
	switch header.Algorithm() {
	case jwa.ES256, jwa.ES384, jwa.ES512, jwa.EdDSA, jwa.PS256, jwa.PS384, jwa.PS512, jwa.RS256, jwa.RS384, jwa.RS512:
	default:
		return invalid, nil
	}
	publicKey, err := s.keyFetcher(did, header.KeyID())
	if err != nil || publicKey == nil {
		return nil, fmt.Errorf("status list verification key unavailable")
	}
	var key any
	if publicKey.JWK != nil {
		key = publicKey.JWK.Key
	} else if header.Algorithm() == jwa.EdDSA && len(publicKey.Value) == ed25519.PublicKeySize {
		key = ed25519.PublicKey(publicKey.Value)
	} else {
		return nil, fmt.Errorf("unsupported status list verification key")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := jwt.Parse(credential, jwt.WithKey(header.Algorithm(), key))
	if err != nil {
		return invalid, nil
	}
	if token.Subject() == "" || token.IssuedAt().IsZero() || token.Expiration().IsZero() {
		return invalid, nil
	}
	if _, ok := token.Get("status_list"); !ok {
		return invalid, nil
	}
	return &signer.VerifyResult{Valid: true}, nil
}
