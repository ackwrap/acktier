package relay

import (
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestSlowRefreshReleasesSessionTable(t *testing.T) {
	s := NewServer(func(types.PublicKey, string) bool { return true }, false)
	bindTenantRelayClient(t, s, types.PublicKey{1}, "test")
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		s.RefreshAuthorizations(func(types.PublicKey, time.Time) (time.Time, bool) {
			close(started)
			<-release
			return time.Time{}, false
		})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("refresh not started")
	}
	stats := make(chan int, 1)
	go func() { n, _, _ := s.Stats(); stats <- n }()
	select {
	case n := <-stats:
		if n != 1 {
			t.Errorf("active sessions=%d", n)
		}
	case <-time.After(time.Second):
		t.Error("policy evaluation blocked table reads")
	}
	close(release)
	<-done
	if n, _, _ := s.Stats(); n != 0 {
		t.Fatal("revoked session survived")
	}
}
