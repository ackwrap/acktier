package engine

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

type stalledTCPDriver struct {
	*transport.TCPDriver
	stalled bool
}

func (d *stalledTCPDriver) TCPWriteStalled(string, time.Time) bool {
	return d.stalled
}

func TestDirectUDPFallbackRequiresCongestionAndVerifiedStandby(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{hub: transport.NewHub(), selector: transport.NewSelector()}
		driver := &stalledTCPDriver{TCPDriver: transport.NewTCPDriver(nil, nil, nil)}
		e.hub.Register(driver)
		e.hub.Register(&recordingUDP{})
		defer e.hub.Close()
		pr := &peerRuntime{nodeKey: types.PublicKey{1}}
		tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.2:8200"}
		udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:8200"}
		best := transport.PathQuality{Endpoint: tcp, EffectiveCostMs: 77, RTTMillis: 74}
		try := func(concurrent bool) (types.Endpoint, bool) {
			return e.tryDirectUDPFallback(pr, tcp, best.RTTMillis, time.Now(), concurrent)
		}
		e.selector.SetCandidates(pr.nodeKey, []types.Endpoint{udp})
		driver.stalled = true
		if _, ok := try(true); ok {
			t.Fatal("selected UDP from an unverified candidate hint")
		}
		e.selector.RecordRx(pr.nodeKey, udp, 105*time.Millisecond)
		time.Sleep(directUDPFallbackRetry)
		if _, ok := try(false); ok {
			t.Fatal("single TCP flow was steered to UDP")
		}
		driver.stalled = false
		if _, ok := try(true); ok {
			t.Fatal("healthy TCP stream was steered to UDP")
		}

		driver.stalled = true
		if got, ok := try(true); !ok || got != udp {
			t.Fatalf("congested multi-flow send picked %v, verified UDP=%v", got, ok)
		}
		driver.stalled = false
		time.Sleep(directUDPFallbackRetry)
		pr.refreshDirectUDPFallback(udp)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != udp {
			t.Fatal("TCP recovery interrupted a healthy active UDP transfer")
		}

		e.selector.RecordRx(pr.nodeKey, udp, 420*time.Millisecond)
		_ = e.preferDirectUDPFallback(pr, best)
		time.Sleep(directUDPFallbackDegrade)
		pr.refreshDirectUDPFallback(udp)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != udp {
			t.Fatal("jitter alone interrupted the UDP transfer")
		}
		e.selector.RecordRx(pr.nodeKey, udp, 700*time.Millisecond)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != udp {
			t.Fatal("one slow probe interrupted a UDP transfer")
		}
		time.Sleep(directUDPFallbackDegrade)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != tcp {
			t.Fatal("sustained UDP degradation should return to the ordinary path")
		}
		driver.stalled = true
		if _, ok := try(true); ok {
			t.Fatal("fallback restarted before its cooldown")
		}

		time.Sleep(directUDPFallbackRetry)
		for range 16 {
			e.selector.RecordRx(pr.nodeKey, udp, 105*time.Millisecond)
		}
		if got, ok := try(true); !ok || got != udp {
			t.Fatal("healthy, freshly verified standby did not recover")
		}
		e.selector.RecordSendFailure(pr.nodeKey, udp)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != tcp {
			t.Fatal("loss of UDP reachability did not immediately return to TCP")
		}

		time.Sleep(directUDPFallbackRetry)
		e.selector.RecordRx(pr.nodeKey, udp, 105*time.Millisecond)
		if _, ok := try(true); !ok {
			t.Fatal("fresh probe did not restore the standby after cooldown")
		}
		time.Sleep(directUDPFallbackIdle)
		if got := e.preferDirectUDPFallback(pr, best); got.Endpoint != tcp {
			t.Fatal("idle UDP preference outlived the transfer")
		}
	})
}
