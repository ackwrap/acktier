package control

import (
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestKeylessJoinProofBindsBothKeysAndRejectsReplay(t *testing.T) {
	a := keylessJoinAuth{challenges: newControllerAuth()}
	challenge := a.challenges.issue()
	serverKey := a.challengeKey(challenge).Public()
	deviceKey := func() (types.PublicKey, [types.KeySize]byte) {
		t.Helper()
		key, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := key.SharedSecret(serverKey)
		if err != nil {
			t.Fatal(err)
		}
		return key.Public(), secret
	}
	machineKey, machineSecret := deviceKey()
	nodeKey, nodeSecret := deviceKey()
	req := types.RegisterRequest{
		MachineKey: machineKey, NodeKey: nodeKey, OwnerNetworkID: "owner-network",
		KeylessProof: &types.KeylessJoinProof{Challenge: challenge, Recovery: strings.Repeat("aa", 32)},
	}
	mac, err := enrollmentproof.MAC(req, machineSecret, nodeSecret)
	if err != nil {
		t.Fatal(err)
	}
	req.KeylessProof.MAC = mac
	otherKey, _ := deviceKey()
	for _, changed := range []types.RegisterRequest{
		{MachineKey: otherKey, NodeKey: nodeKey, OwnerNetworkID: req.OwnerNetworkID, KeylessProof: req.KeylessProof},
		{MachineKey: machineKey, NodeKey: otherKey, OwnerNetworkID: req.OwnerNetworkID, KeylessProof: req.KeylessProof},
	} {
		if a.verify(changed) {
			t.Fatal("registration proof accepted a different device key")
		}
	}
	if !a.verify(req) || a.verify(req) {
		t.Fatal("valid registration proof must be accepted exactly once")
	}
}
