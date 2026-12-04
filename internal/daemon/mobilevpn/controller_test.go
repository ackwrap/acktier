package mobilevpn

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
)

func TestMobileTransportSettingsPersistIndependentlyFromNodeState(t *testing.T) {
	dir := t.TempDir()
	ctrl := New(dir)
	listeners, err := ctrl.LoadTransportListeners()
	if err != nil || listeners.UDP == "" || listeners.HY2 == "" || listeners.TCP == "" || listeners.AnyTLS == "" {
		t.Fatalf("existing mobile profiles lost their default listeners: %+v (%v)", listeners, err)
	}
	listeners.UDP, listeners.TCP, listeners.AnyTLS = "", "", ""
	if err := ctrl.SaveTransportListeners(listeners); err != nil {
		t.Fatal(err)
	}
	actual, err := New(dir).LoadTransportListeners()
	if err != nil || actual != listeners {
		t.Fatalf("mobile VPN process cannot read saved listener preferences: %+v (%v)", actual, err)
	}
}

func TestMobileControllerNodeKeyTrustPreferencesAndTrustedStatus(t *testing.T) {
	dir := t.TempDir()
	ctrl := New(dir)

	key, err := ctrl.EnsureNodeKey()
	if err != nil || !strings.HasPrefix(key, "nodekey:") {
		t.Fatalf("expected generated node key, got %q (%v)", key, err)
	}

	if err := ctrl.SavePreferences(UIPreferences{Language: "zh", ThemeMode: "dark"}); err != nil {
		t.Fatal(err)
	}

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 2)
	rawTrust, err := json.Marshal(trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ImportTrust(rawTrust); err != nil {
		t.Fatal(err)
	}

	if err := trustednode.Prepare(ctrl.TrustedDir()); err != nil {
		t.Fatal(err)
	}
	signer, pin, err := trustednode.LoadSigner(ctrl.TrustedDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := trustednode.IssuePolicy(
		ctrl.TrustedDir(),
		signer,
		pin,
		filepath.Join(ctrl.TrustedDir(), trustednode.PolicyFile),
		nil,
		24*time.Hour,
	); err != nil {
		t.Fatal(err)
	}
	if err := trustednode.SaveConnection(ctrl.TrustedDir(), "https://mesh.example.com:8443"); err != nil {
		t.Fatal(err)
	}

	st, err := ctrl.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.NodeKey != key {
		t.Fatalf("status nodeKey = %q, want %q", st.NodeKey, key)
	}
	if !st.TrustImported || st.TrustPublicKey != trust.PublicKey || st.TrustNetworkID != trust.NetworkID() {
		t.Fatalf("unexpected imported trust metadata: %+v", st)
	}
	if st.Preferences == nil || st.Preferences.Language != "zh" || st.Preferences.ThemeMode != "dark" {
		t.Fatalf("unexpected preferences: %+v", st.Preferences)
	}
	if st.Trusted == nil || !st.Trusted.Paired || st.Trusted.Version != 1 || st.Trusted.CenterURL != "https://mesh.example.com:8443" || st.Trusted.ExpiresAt == "" {
		t.Fatalf("unexpected trusted status: %+v", st.Trusted)
	}
}
