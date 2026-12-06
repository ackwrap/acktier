package control

import (
	"errors"
	"net/http"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// CreateEnrollmentKey delivers the public trust with newly issued managed
// codes. The database still stores only the hash of the registration secret.
func (rt *tenantRuntime) CreateEnrollmentKey(label string, reusable, ephemeral bool, tags []string, ttl time.Duration, audit ...store.AuditEntry) (types.PreAuthKey, error) {
	var suffix string
	if rt.OwnerMode() == "managed" {
		trust, ok := rt.ExportCurrentTrust()
		if !ok {
			return types.PreAuthKey{}, errors.New("managed owner trust is not available")
		}
		var err error
		suffix, err = owner.EnrollmentTrustSuffix(trust)
		if err != nil {
			return types.PreAuthKey{}, err
		}
	}
	key, err := rt.store.CreatePreAuthKey(label, reusable, ephemeral, tags, ttl, audit...)
	if err != nil {
		return types.PreAuthKey{}, err
	}
	key.Key += suffix
	return key, nil
}

// Older nodes with an independently provisioned trust file can present the
// whole managed code. They must still declare the correct owner network.
func (rt *tenantRuntime) checkRegistrationKey(w http.ResponseWriter, req *types.RegisterRequest) bool {
	secret, trust, err := owner.SplitEnrollmentCode(req.AuthKey)
	if err != nil || (trust != nil && (rt.OwnerMode() != "managed" || trust.NetworkID() != req.OwnerNetworkID)) {
		writeError(w, http.StatusUnauthorized, "invalid managed enrollment code for this network")
		return false
	}
	req.AuthKey = secret
	return true
}
