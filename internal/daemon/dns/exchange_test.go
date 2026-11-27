package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestExchangeTCPFallbackGetsSeparateTimeout(t *testing.T) {
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	reply, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Truncated = true
	truncated, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	dial := func(_ context.Context, network, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if network == "tcp" {
				if _, err := readTCPMessage(server); err == nil {
					time.Sleep(1200 * time.Millisecond)
					_ = writeTCPMessage(server, reply)
				}
				return
			}
			if _, err := server.Read(make([]byte, 512)); err == nil {
				time.Sleep(1200 * time.Millisecond)
				_, _ = server.Write(truncated)
			}
		}()
		return client, nil
	}
	raw, err := Exchange(ctx, query, []string{"192.0.2.53"}, dial)
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.Unpack(raw); err != nil || msg.Truncated {
		t.Fatalf("TCP fallback gave an incomplete reply: %+v (%v)", msg, err)
	}
}
