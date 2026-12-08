package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExitLANAccessPreference(t *testing.T) {
	for _, tc := range []struct {
		name, saved string
		want        bool
	}{
		{name: "fresh", want: true},
		{name: "old direct", saved: `{"hostname":"old"}`, want: true},
		{name: "old isolated exit", saved: `{"exitNode":"gateway"}`},
		{name: "old exit with LAN", saved: `{"exitNode":"gateway","allowLanAccess":true}`, want: true},
		{name: "explicitly off", saved: `{"allowLanAccess":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if tc.saved != "" {
				if err := os.WriteFile(path, []byte(tc.saved), 0600); err != nil {
					t.Fatal(err)
				}
			}
			m, err := LoadOrCreate(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Get().AllowLANAccess; got != tc.want {
				t.Fatalf("LAN access = %v, want %v", got, tc.want)
			}
			if len(m.Get().ExitBypass) != 0 {
				t.Fatal("exit bypass list must be empty by default")
			}
			if err := m.Update(func(s *ConfigState) {
				s.ExitNode = ""
				s.AllowLANAccess = false
			}); err != nil {
				t.Fatal(err)
			}
			reloaded, err := LoadOrCreate(path)
			if err != nil {
				t.Fatal(err)
			}
			if reloaded.Get().AllowLANAccess {
				t.Fatal("explicit LAN opt-out was lost after clearing the exit and reloading")
			}
		})
	}
}

func TestExitDirectBypassStatePersistenceAndClone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Update(func(s *ConfigState) {
		s.ExitBypassDomains = []string{"bilibili.com", ".cn"}
		s.ExitBypassCN = true
		s.ExitBypassDNS = []string{"223.5.5.5", "119.29.29.29"}
	}); err != nil {
		t.Fatal(err)
	}

	got := m.Get()
	got.ExitBypassDomains[0] = "mutated.com"
	got.ExitBypassDNS[0] = "1.1.1.1"
	if m.Get().ExitBypassDomains[0] != "bilibili.com" || m.Get().ExitBypassDNS[0] != "223.5.5.5" {
		t.Fatal("ConfigState slice fields were not deep-cloned on Get()")
	}

	reloaded, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	rg := reloaded.Get()
	if !rg.ExitBypassCN || len(rg.ExitBypassDomains) != 2 || len(rg.ExitBypassDNS) != 2 {
		t.Fatalf("reloaded state mismatch: %+v", rg)
	}
}
