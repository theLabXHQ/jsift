package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// A log line is where a credential shows up after it was used: a service
// prints a request URL with its token, a container logs its environment.
// --syslog listens for a while and scans what arrives, over UDP and TCP
// at the same address (RFC 3164 and RFC 5424 both put the message in
// plain text, so the lines are scanned as text and the structured fields
// come along with them).
//
//	--syslog :5140          listen on every interface, port 5140
//	--syslog 127.0.0.1:5140 one interface
//
// Both sockets are bound while the target list is built, so nothing sent
// between that and the scan is lost.

var (
	// SyslogWait is how long the listener collects before scanning.
	SyslogWait = 30 * time.Second
	// MaxSyslogBytes bounds what one listener collects.
	MaxSyslogBytes = 16 << 20
)

// syslogSink collects the lines of both sockets.
type syslogSink struct {
	mu  sync.Mutex
	buf strings.Builder
	n   int
}

func (s *syslogSink) add(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n >= MaxSyslogBytes {
		return
	}
	s.n += len(b)
	s.buf.Write(b)
	if len(b) == 0 || b[len(b)-1] != '\n' {
		s.buf.WriteByte('\n')
	}
}

func (s *syslogSink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// SyslogTargets binds the listener and returns the target that scans what
// it collected. The target's name says where it is listening.
func SyslogTargets(ctx context.Context, spec string, wait time.Duration) ([]Target, error) {
	addr := strings.TrimSpace(spec)
	if addr == "" || addr == "-" {
		addr = ":5140"
	}
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	if wait <= 0 {
		wait = SyslogWait
	}

	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("syslog: %v", err)
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("syslog: %v", err)
	}
	bound := uc.LocalAddr().String()
	sink := &syslogSink{}

	// TCP on the same port; a port already taken by something else is not
	// fatal, UDP alone still collects.
	var tl net.Listener
	if l, err := net.Listen("tcp", bound); err == nil {
		tl = l
	}

	done := make(chan struct{})
	go func() { // UDP datagrams
		b := make([]byte, 64<<10)
		for {
			select {
			case <-done:
				return
			default:
			}
			uc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, _, err := uc.ReadFrom(b)
			if n > 0 {
				sink.add(b[:n])
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
	}()
	if tl != nil {
		go func() { // TCP streams, one goroutine per sender
			for {
				c, err := tl.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					b, _ := io.ReadAll(io.LimitReader(c, int64(MaxSyslogBytes)))
					sink.add(b)
				}(c)
			}
		}()
	}

	// Load may be called more than once (a target reloaded for a second
	// pass): stop the listener once, and answer with what was collected.
	var stop sync.Once
	t := Target{
		Name: "syslog://" + bound + ".log",
		Load: func(ctx context.Context) ([]byte, error) {
			defer stop.Do(func() {
				close(done)
				uc.Close()
				if tl != nil {
					tl.Close()
				}
			})
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
			txt := sink.text()
			if txt == "" {
				return nil, fmt.Errorf("syslog: nothing arrived on %s in %s", bound, wait)
			}
			return []byte(txt), nil
		},
	}
	return []Target{t}, nil
}
