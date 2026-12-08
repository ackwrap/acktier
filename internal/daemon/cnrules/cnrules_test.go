package cnrules

import (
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
