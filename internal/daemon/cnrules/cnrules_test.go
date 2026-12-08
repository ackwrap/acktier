package cnrules

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeDomainRules(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"  Baidu.COM. ", "baidu.com"},
		{".baidu.com", "baidu.com"},
		{"*.baidu.com", "baidu.com"},
		{"*.API.Bilibili.com.", "api.bilibili.com"},
		{"cn", ".cn"},
		{".CN.", ".cn"},
		{"*.cn", ".cn"},
		{"xn--fiqs8s", ".xn--fiqs8s"},
		{"*.xn--fiqs8s.", ".xn--fiqs8s"},
		{"full:IP.CN.", "full:ip.cn"},
		{"=ip.cn", "full:ip.cn"},
		{"=My.Example.COM.", "full:my.example.com"},
		{"keyword:Baidu", "keyword:baidu"},
		{"keyword:sf-express.", "keyword:sf-express"},
	}
	for _, tc := range cases {
		got, err := NormalizeDomainRule(tc.raw)
		if err != nil {
			t.Fatalf("NormalizeDomainRule(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeDomainRule(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	deduped, err := NormalizeDomainRules([]string{
		"*.baidu.com",
		"  ",
		".BAIDU.com.",
		"=ip.cn",
		"full:IP.cn",
		"*.cn",
		"cn",
		"keyword:bili",
	})
	if err != nil {
		t.Fatalf("NormalizeDomainRules error: %v", err)
	}
	wantList := []string{"baidu.com", "full:ip.cn", ".cn", "keyword:bili"}
	if !reflect.DeepEqual(deduped, wantList) {
		t.Fatalf("NormalizeDomainRules = %v, want %v", deduped, wantList)
	}
}

func TestNormalizeDomainRuleRejections(t *testing.T) {
	bad := []struct {
		raw     string
		wantSub string
	}{
		{"", "empty"},
		{"   ", "empty"},
		{"https://baidu.com", "scheme"},
		{"http://baidu.com/path", "scheme"},
		{"baidu.com/api", "path"},
		{"baidu.com:443", "port"},
		{"full:baidu.com:8080", "port"},
		{"*", "wildcard"},
		{"ba*du.com", "wildcard"},
		{"*baidu.com", "wildcard"},
		{"*.*.baidu.com", "wildcard"},
		{"-baidu.com", "hyphen"},
		{"baidu-.com", "hyphen"},
		{"baidu..com", "label"},
		{"baidu.com..", ""},
		{"ba_idu.com", "character"},
		{"baidu com", "whitespace"},
		{"keyword:a", "at least 2"},
		{"keyword:-bad", "hyphen"},
		{"keyword:bad_char", "character"},
		{"domain:baidu.com", "unsupported prefix"},
		{"223.5.5.5", "exitBypass"},
		{"114.114.114.0/24", "exitBypass"},
		{"2400:3200::1", "exitBypass"},
		{"[2400:3200::1]", "exitBypass"},
		{"full:1.2.3.4", "exitBypass"},
		{"=192.168.1.1", "exitBypass"},
	}
	for _, tc := range bad {
		got, err := NormalizeDomainRule(tc.raw)
		if err == nil {
			t.Fatalf("NormalizeDomainRule(%q) unexpectedly succeeded with %q", tc.raw, got)
		}
		if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("NormalizeDomainRule(%q) error = %q, want substring %q", tc.raw, err.Error(), tc.wantSub)
		}
	}
}

func TestCompiledRulesMatching(t *testing.T) {
	compiled, _, err := CompileDomainRules([]string{
		"*.bilibili.com",
		".cn",
		"full:ip.sb",
		"keyword:alicdn",
	})
	if err != nil {
		t.Fatalf("CompileDomainRules: %v", err)
	}

	hits := []string{
		"bilibili.com",
		"www.bilibili.com.",
		"API.LIVE.BILIBILI.COM",
		"gov.cn",
		"www.12306.cn.",
		"cn",
		"ip.sb",
		"IP.SB.",
		"img.alicdn.com",
		"my-alicdn-mirror.net",
	}
	for _, q := range hits {
		if !compiled.MatchesDomain(q) {
			t.Errorf("expected MatchesDomain(%q) == true", q)
		}
	}

	misses := []string{
		"",
		"mybilibili.com",
		"bilibili.com.evil.org",
		"api.ip.sb",
		"sub.ip.sb",
		"google.com",
		"cnn.com",
	}
	for _, q := range misses {
		if compiled.MatchesDomain(q) {
			t.Errorf("expected MatchesDomain(%q) == false", q)
		}
	}
}

func TestMatchCNDomain(t *testing.T) {
	cnHits := []string{
		"www.gov.cn",
		"12306.cn.",
		"nic.xn--fiqs8s",
		"test.xn--fiqz9s",
		"baidu.com",
		"www.baidu.com",
		"v.qq.com",
		"api.bilibili.com",
		"upos-sz-mirrorali.bilivideo.com",
		"item.taobao.com",
		"img.alicdn.com",
		"jd.com",
		"douyin.com",
		"music.163.com",
		"zhihu.com",
		"xiaohongshu.com",
		"gitee.com",
		"mihoyo.com",
		"cmbchina.com",
	}
	for _, d := range cnHits {
		if !MatchCNDomain(d) {
			t.Errorf("expected MatchCNDomain(%q) == true", d)
		}
	}

	nonCN := []string{
		"",
		"google.com",
		"www.google.com",
		"github.com",
		"api.github.com",
		"cloudflare.com",
		"youtube.com",
		"wikipedia.org",
		"openai.com",
		"huggingface.co",
		"trip.com",
		"tiktok.com",
		"hoyoverse.com",
		"fakebaidu.com",
	}
	for _, d := range nonCN {
		if MatchCNDomain(d) {
			t.Errorf("expected MatchCNDomain(%q) == false", d)
		}
	}
}

func TestIsCNIPAndStrictExclusions(t *testing.T) {
	// Verify internal range tables are strictly sorted and disjoint.
	for i := 1; i < len(cnIPv4Ranges); i++ {
		if cnIPv4Ranges[i][0] <= cnIPv4Ranges[i-1][1] {
			t.Fatalf("cnIPv4Ranges not disjoint at %d: %v vs %v", i, cnIPv4Ranges[i-1], cnIPv4Ranges[i])
		}
	}
	for i := 1; i < len(cnIPv6Ranges); i++ {
		if cnIPv6Ranges[i][0] <= cnIPv6Ranges[i-1][1] {
			t.Fatalf("cnIPv6Ranges not disjoint at %d: %v vs %v", i, cnIPv6Ranges[i-1], cnIPv6Ranges[i])
		}
	}

	cnIPs := []string{
		"223.5.5.5",       // AliDNS
		"223.6.6.6",       // AliDNS
		"119.29.29.29",    // DNSPod
		"114.114.114.114", // 114DNS
		"180.76.76.76",    // Baidu DNS
		"1.2.4.8",         // CNNIC DNS
		"110.242.68.66",   // Baidu
		"14.215.177.39",   // China Telecom / Baidu
		"39.156.66.10",    // China Mobile
		"47.96.10.20",     // Alibaba Cloud CN
		"2400:3200::1",    // AliDNS IPv6
		"2402:4e00::",     // DNSPod IPv6
		"2408:8200::1",    // China Unicom IPv6
		"2409:8080::1",    // China Mobile IPv6
		"240e:0080::1",    // China Telecom IPv6
		"2001:da8::1",     // CERNET2
	}
	for _, s := range cnIPs {
		ip := netip.MustParseAddr(s)
		if !IsCNIP(ip) {
			t.Errorf("expected IsCNIP(%s) == true", s)
		}
	}

	excludedOrForeign := []string{
		// Non-CN public Internet IPs
		"1.1.1.1",
		"1.0.0.1",
		"8.8.8.8",
		"8.8.4.4",
		"9.9.9.9",
		"93.184.216.34",
		"140.82.121.4",
		"142.250.190.46",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",

		// Private, loopback, link-local, multicast, unspecified
		"0.0.0.0",
		"127.0.0.1",
		"10.0.0.1",
		"10.77.0.5",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"169.254.10.20",
		"224.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"fe80::1",
		"ff02::1",

		// CGNAT / AckTier overlay pools
		"100.64.0.1",
		"100.100.100.100",
		"100.127.255.254",
		"fd7a:115c:a1e0::1",
		"fc00::1",

		// Benchmark / Fake-IP & RFC 5737 / RFC 3849 test/doc ranges (CRITICAL for E2Es!)
		"198.18.0.1",
		"198.19.255.254",
		"192.0.2.1",
		"198.51.100.1",
		"198.51.100.42",
		"203.0.113.1",
		"203.0.113.254",
		"2001:db8::1",
	}
	for _, s := range excludedOrForeign {
		ip := netip.MustParseAddr(s)
		if IsCNIP(ip) {
			t.Errorf("expected IsCNIP(%s) == false", s)
		}
	}
	if IsCNIP(netip.Addr{}) {
		t.Error("expected IsCNIP(invalid) == false")
	}
}
