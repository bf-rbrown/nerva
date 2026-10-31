// Copyright 2026 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package scan

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// fastRedial shrinks the retry pause for the duration of a test.
func fastRedial(t *testing.T) {
	t.Helper()
	old := dialRetryPause
	dialRetryPause = time.Millisecond
	t.Cleanup(func() { dialRetryPause = old })
}

// failingDial fails the first n calls, then returns a pipe end, and counts calls.
func failingDial(n int, calls *int) func(plugins.Target) (net.Conn, error) {
	return func(plugins.Target) (net.Conn, error) {
		*calls++
		if *calls <= n {
			return nil, errors.New("connection refused")
		}
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
}

func TestRedial(t *testing.T) {
	fastRedial(t)

	tests := []struct {
		name      string
		failures  int
		wantErr   bool
		wantCalls int
	}{
		{"connects first time", 0, false, 1},
		{"recovers from refusals", dialRetries, false, dialRetries + 1},
		{"gives up after retries", dialRetries + 1, true, dialRetries + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			conn, err := redial(failingDial(tt.failures, &calls), plugins.Target{})
			if conn != nil {
				_ = conn.Close()
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if calls != tt.wantCalls {
				t.Fatalf("dialed %d times, want %d", calls, tt.wantCalls)
			}
		})
	}
}

// TestIntegration_SimpleScanTarget_RecoversFromRefusedConnection closes the
// listener after the first connection and reopens it shortly after, so the
// slow lane's first plugin dial is refused. The scan should retry and still
// identify the service instead of returning "unable to connect".
func TestIntegration_SimpleScanTarget_RecoversFromRefusedConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()

	reopened := make(chan net.Listener, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = ln.Close() // refuse everything until the reopen below
		time.AfterFunc(250*time.Millisecond, func() {
			ln2, err := net.Listen("tcp", addr)
			if err != nil {
				close(reopened)
				return
			}
			reopened <- ln2
			for {
				c, err := ln2.Accept()
				if err != nil {
					return
				}
				go handleSSHBanner(c)
			}
		})
		handleSSHBanner(conn)
	}()
	t.Cleanup(func() {
		if ln2, ok := <-reopened; ok {
			_ = ln2.Close()
		}
	})

	cfg := Config{FastMode: false, DefaultTimeout: 200 * time.Millisecond}
	services, err := cfg.SimpleScanTarget(plugins.Target{Address: netip.MustParseAddrPort(addr)})
	if err != nil {
		t.Fatalf("SimpleScanTarget returned error: %v", err)
	}
	for _, s := range services {
		if strings.Contains(strings.ToLower(s.Protocol), "ssh") {
			return
		}
	}
	t.Fatalf("expected an SSH service, got %v", services)
}
