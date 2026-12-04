package integration

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/crypto-provider-core/v2/types"
	api "github.com/eclipse-xfsc/crypto-provider-service/v2/gen/signer"
	"github.com/eclipse-xfsc/crypto-provider-service/v2/internal/service/signer"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestCredentialProofPropagatesStatusAllocationFailure(t *testing.T) {
	initTests(t)
	var credential map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(credentialWithSubjectID), &credential))
	credential["expirationDate"] = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	status := true
	// The native key is available, but no Status topic is configured. A proof
	// must not be returned after failing to attach the requested status entry.
	svc := signer.New(*cryptoProvider, []signer.Verifier{}, []string{string(types.Ecdsap256)}, loader, zap.NewNop(), "", "", "", &sync.WaitGroup{}, "")
	result, err := svc.CredentialProof(context.Background(), &api.CredentialProofRequest{
		Namespace: "transit", Key: "eckey", Format: "ldp_vc", SignatureType: "jsonwebsignature2020", Credential: credential, Status: &status,
	})
	require.ErrorContains(t, err, "status service nats topic not set")
	require.Nil(t, result)
}
