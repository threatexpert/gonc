package apps

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v2/netx"
)

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Two link clients share one linkagent config; each log line must name its client.
func TestLinkAgentLogsIdentifyClient(t *testing.T) {
	newTarget := func() string {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		return ln.Addr().String()
	}

	agent, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	logs := &lockedLogBuffer{}
	config := &AppMuxConfig{Logger: log.New(logs, "[:mux] ", log.Lmsgprefix), Engine: "smux", AppMode: "linkagent"}
	go func() {
		for {
			c, err := agent.Accept()
			if err != nil {
				return
			}
			go App_mux_main_withconfig(c, config)
		}
	}()

	connect := func() (string, interface{}) {
		conn, err := net.Dial("tcp4", agent.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("none?peer_active=1\n")); err != nil {
			t.Fatal(err)
		}
		if ack, err := netx.ReadString(conn, '\n', 1024); err != nil || !strings.HasPrefix(ack, "OK") {
			t.Fatalf("ack = %q, err = %v", ack, err)
		}
		session, err := createMuxSession("smux", conn, true)
		if err != nil {
			t.Fatal(err)
		}
		return conn.LocalAddr().String(), session
	}
	request := func(session interface{}, addr string) {
		stream, err := openMuxStream(session)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := stream.Write([]byte(TUNNEL_REQ_TCP + addr + "\n")); err != nil {
			t.Fatal(err)
		}
		if reply, err := netx.ReadString(stream, '\n', 1024); err != nil || strings.TrimSpace(reply) != "OK" {
			t.Fatalf("reply = %q, err = %v", reply, err)
		}
	}

	first := linkAgentSessionSeq.Load() + 1
	// Both sessions stay open, and the older one sends last.
	addrA, sessionA := connect()
	addrB, sessionB := connect()
	targetA, targetB := newTarget(), newTarget()
	request(sessionB, targetB)
	request(sessionA, targetA)

	got := logs.String()
	for _, want := range []string{
		fmt.Sprintf("[:mux] [#%d %s] [linkagent] Session established.", first, addrA),
		fmt.Sprintf("[:mux] [#%d %s] [linkagent] Session established.", first+1, addrB),
		fmt.Sprintf("[:mux] [#%d %s] TCP-Connect: %s\n", first, addrA, targetA),
		fmt.Sprintf("[:mux] [#%d %s] TCP-Connect: %s\n", first+1, addrB, targetB),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in logs:\n%s", want, got)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(line, "[:mux] [#") {
			t.Errorf("log line without a client tag: %q", line)
		}
	}
	if prefix := config.Logger.Prefix(); prefix != "[:mux] " {
		t.Errorf("shared logger prefix changed to %q", prefix)
	}
}
