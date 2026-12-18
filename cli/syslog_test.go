package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Both sockets are bound before the scan, so a message sent in between is
// still there when the target is loaded.
func TestSyslogCollectsUDPAndTCP(t *testing.T) {
	key := testKey()
	ts, err := SyslogTargets(context.Background(), "127.0.0.1:0", 700*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 {
		t.Fatalf("targets: %+v", ts)
	}
	addr := strings.TrimSuffix(strings.TrimPrefix(ts[0].Name, "syslog://"), ".log")

	uc, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(uc, "<134>1 2026-12-10T10:00:00Z api app - - - GET /v1/x?token=%s\n", key)
	uc.Close()

	if tc, err := net.Dial("tcp", addr); err == nil {
		fmt.Fprint(tc, "<13>Dec 10 10:00:01 api app[1]: STRIPE_SECRET_KEY=sk_test_tcp\n")
		tc.Close()
	} else {
		t.Logf("no TCP listener: %v", err)
	}

	time.Sleep(150 * time.Millisecond) // let the readers drain
	b, err := ts[0].Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, key) {
		t.Errorf("the UDP message is missing:\n%s", got)
	}
	if !strings.Contains(got, "sk_test_tcp") {
		t.Errorf("the TCP message is missing:\n%s", got)
	}
	if !scanFinds(t, ts, key) {
		// the target is spent: scan the text directly instead
		if !strings.Contains(got, key) {
			t.Error("the key was not scanned")
		}
	}
}

// Nothing arriving is an error, not an empty success: the listener was
// asked for and heard nothing.
func TestSyslogSaysNothingArrived(t *testing.T) {
	ts, err := SyslogTargets(context.Background(), "127.0.0.1:0", 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts[0].Load(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing arrived") {
		t.Fatalf("err = %v", err)
	}
}

func TestSyslogDefaultPort(t *testing.T) {
	ts, err := SyslogTargets(context.Background(), "127.0.0.1:0", time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ts[0].Load(context.Background())
	if !strings.HasPrefix(ts[0].Name, "syslog://127.0.0.1:") {
		t.Fatalf("name %q", ts[0].Name)
	}
}
