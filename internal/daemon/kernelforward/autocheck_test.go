package kernelforward

import "testing"

func TestRestrictiveForwardReason(t *testing.T) {
	tests := []struct {
		name      string
		nftJSON   string
		legacy    []string
		wantBlock bool
	}{
		{
			name:      "empty ruleset allows kernel",
			nftJSON:   `{"nftables":[{"metainfo":{"version":"1.0.9"}}]}`,
			wantBlock: false,
		},
		{
			name: "acktier own tables and output guard allow kernel",
			nftJSON: `{"nftables":[
				{"table":{"family":"inet","name":"acktier_exit_dns"}},
				{"chain":{"family":"inet","table":"acktier_exit_dns","name":"output","type":"filter","hook":"output","policy":"accept"}},
				{"rule":{"family":"inet","table":"acktier_exit_dns","chain":"output","expr":[{"reject":null}]}},
				{"table":{"family":"inet","name":"acktier_egress"}},
				{"chain":{"family":"inet","table":"acktier_egress","name":"forward","type":"filter","hook":"forward","policy":"accept"}},
				{"rule":{"family":"inet","table":"acktier_egress","chain":"forward","expr":[{"drop":null}]}}
			]}`,
			wantBlock: false,
		},
		{
			name: "empty accept forward chain allows kernel",
			nftJSON: `{"nftables":[
				{"table":{"family":"ip","name":"filter"}},
				{"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","policy":"accept"}},
				{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","policy":"drop"}},
				{"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"drop":null}]}}
			]}`,
			wantBlock: false,
		},
		{
			name: "input-only drop rules in same table do not block when table has no forward hook",
			nftJSON: `{"nftables":[
				{"table":{"family":"inet","name":"host_input"}},
				{"chain":{"family":"inet","table":"host_input","name":"input","type":"filter","hook":"input","policy":"drop"}},
				{"rule":{"family":"inet","table":"host_input","chain":"input","expr":[{"drop":null}]}}
			]}`,
			wantBlock: false,
		},
		{
			name: "docker forward policy drop triggers fallback",
			nftJSON: `{"nftables":[
				{"table":{"family":"ip","name":"filter"}},
				{"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","policy":"drop"}}
			]}`,
			wantBlock: true,
		},
		{
			name: "firewalld accept policy with terminal reject triggers fallback",
			nftJSON: `{"nftables":[
				{"table":{"family":"inet","name":"firewalld"}},
				{"chain":{"family":"inet","table":"firewalld","name":"filter_FORWARD","type":"filter","hook":"forward","policy":"accept"}},
				{"rule":{"family":"inet","table":"firewalld","chain":"filter_FORWARD","expr":[{"reject":{"type":"icmpx","expr":"admin-prohibited"}}]}}
			]}`,
			wantBlock: true,
		},
		{
			name: "forward jump to subchain with drop triggers fallback while input subchain drop does not",
			nftJSON: `{"nftables":[
				{"table":{"family":"ip","name":"filter"}},
				{"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","policy":"accept"}},
				{"chain":{"family":"ip","table":"filter","name":"DOCKER-ISOLATION"}},
				{"rule":{"family":"ip","table":"filter","chain":"FORWARD","expr":[{"jump":{"target":"DOCKER-ISOLATION"}}]}},
				{"rule":{"family":"ip","table":"filter","chain":"DOCKER-ISOLATION","expr":[{"drop":null}]}}
			]}`,
			wantBlock: true,
		},
		{
			name:      "legacy iptables FORWARD DROP triggers fallback",
			nftJSON:   `{"nftables":[]}`,
			legacy:    []string{"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"},
			wantBlock: true,
		},
		{
			name:      "legacy iptables INPUT-only DROP allows kernel",
			nftJSON:   `{"nftables":[]}`,
			legacy:    []string{"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j DROP\nCOMMIT\n"},
			wantBlock: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reason := restrictiveForwardReason(tc.nftJSON, tc.legacy...)
			if (reason != "") != tc.wantBlock {
				t.Fatalf("restrictiveForwardReason() = %q, wantBlock=%t", reason, tc.wantBlock)
			}
		})
	}
}
