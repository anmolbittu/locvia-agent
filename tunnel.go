package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

var cloudHost = regexp.MustCompile(`https://([a-z0-9-]+\.trycloudflare\.com)(?:[\s|]|$)`)
var idPattern = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

type Tunnel struct {
	id, host, challenge string
	ready               bool
	server              *http.Server
	cmd                 *exec.Cmd
	cancel              context.CancelFunc
	mu                  sync.RWMutex
}
type Tunnels struct {
	mu                     sync.Mutex
	entries                map[string]*Tunnel
	retry                  map[string]time.Time
	api, token, executable string
	ctx                    context.Context
}

func newTunnels(ctx context.Context, api, token, exe string) *Tunnels {
	return &Tunnels{entries: map[string]*Tunnel{}, retry: map[string]time.Time{}, api: api, token: token, executable: exe, ctx: ctx}
}
func randomHex(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (t *Tunnels) heartbeat() []Heartbeat {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []Heartbeat{}
	for _, e := range t.entries {
		e.mu.RLock()
		if e.ready {
			out = append(out, Heartbeat{e.id, e.host})
		}
		e.mu.RUnlock()
	}
	return out
}
func (t *Tunnels) ports() map[int]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := map[int]bool{}
	for _, e := range t.entries {
		e.mu.RLock()
		if e.server != nil {
			_, p, _ := net.SplitHostPort(e.server.Addr)
			var n int
			fmt.Sscan(p, &n)
			m[n] = true
		}
		e.mu.RUnlock()
	}
	return m
}
func (t *Tunnels) sync(desired []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	want := map[string]bool{}
	for _, id := range desired {
		if idPattern.MatchString(id) {
			want[id] = true
		}
	}
	for id, e := range t.entries {
		if !want[id] {
			e.cancel()
			delete(t.entries, id)
		}
	}
	for id := range t.retry {
		if !want[id] {
			delete(t.retry, id)
		}
	}
	if t.executable == "" {
		return
	}
	for id := range want {
		if len(t.entries) >= 5 {
			break
		}
		if t.entries[id] != nil || time.Now().Before(t.retry[id]) {
			continue
		}
		ctx, cancel := context.WithCancel(t.ctx)
		e := &Tunnel{id: id, challenge: randomHex(24), cancel: cancel}
		t.entries[id] = e
		go func() {
			t.launch(ctx, e)
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.entries[e.id] == e {
				delete(t.entries, e.id)
				t.retry[e.id] = time.Now().Add(30 * time.Second)
			}
		}()
	}
}
func (t *Tunnels) close() { t.sync(nil) }
func (t *Tunnels) launch(ctx context.Context, e *Tunnel) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	sem := make(chan struct{}, 4)
	srv := &http.Server{Addr: ln.Addr().String(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	e.mu.Lock()
	e.server = srv
	e.mu.Unlock()
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.RLock()
		host, challenge, ready := e.host, e.challenge, e.ready
		e.mu.RUnlock()
		if host == "" || !strings.EqualFold(r.Host, host) {
			http.Error(w, "Not found", 404)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/__locvia_tunnel_probe") {
			if r.Method == "GET" && challenge != "" && r.URL.RequestURI() == "/__locvia_tunnel_probe?challenge="+challenge {
				w.Header().Set("Cache-Control", "no-store")
				io.WriteString(w, "locvia:"+challenge)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if !ready {
			http.NotFound(w, r)
			return
		}
		if !validMethod(r.Method) || !validPath(r.URL.RequestURI()) || r.Header.Get("Upgrade") != "" || strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			http.Error(w, "Unsupported", 501)
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "Busy", 429)
			return
		}
		b, err := readLimited(r.Body, limit)
		if err != nil {
			http.Error(w, "Too large", 413)
			return
		}
		if b == nil {
			b = []byte{}
		}
		in := map[string]any{"id": e.id, "hostname": host, "method": r.Method, "path": r.URL.RequestURI(), "headers": clean(r.Header), "body": b}
		var wire struct {
			Status  int                        `json:"status"`
			Headers map[string]json.RawMessage `json:"headers"`
			Body    []byte                     `json:"body"`
		}
		if err = call(r.Context(), t.api, t.token, "tunnel/relay", in, &wire); err != nil {
			var a APIError
			if errors.As(err, &a) {
				http.Error(w, "Preview unavailable", int(a))
			} else {
				http.Error(w, "Preview unavailable", 503)
			}
			return
		}
		if wire.Status < 200 || wire.Status > 599 || len(wire.Body) > limit {
			http.Error(w, "Invalid response", 502)
			return
		}
		for k, v := range clean(decodeHeaders(wire.Headers)) {
			for _, s := range v {
				w.Header().Add(k, s)
			}
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(wire.Status)
		if r.Method != "HEAD" && wire.Status != 204 && wire.Status != 304 {
			w.Write(wire.Body)
		}
	})
	go srv.Serve(ln)
	defer srv.Close()
	cmd := exec.CommandContext(ctx, t.executable, "tunnel", "--url", "http://"+ln.Addr().String(), "--no-autoupdate")
	hideCommand(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return
	}
	if cmd.Start() != nil {
		return
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		e.mu.Lock()
		host := e.host
		e.ready = false
		e.mu.Unlock()
		if host != "" {
			c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = call(c, t.api, t.token, "tunnel/offline", map[string]string{"id": e.id, "hostname": host}, nil)
		}
	}()
	logs := make(chan string, 64)
	done := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(2)
	scan := func(r io.Reader) {
		defer readers.Done()
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 4096), 64*1024)
		for s.Scan() {
			select {
			case logs <- s.Text():
			case <-ctx.Done():
				return
			}
		}
	}
	go scan(stdout)
	go scan(stderr)
	go func() { readers.Wait(); close(done) }()
	connected := false
	deadline := time.NewTimer(65 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-deadline.C:
			e.mu.RLock()
			ready := e.ready
			e.mu.RUnlock()
			if !ready {
				return
			}
		case line := <-logs:
			if m := cloudHost.FindStringSubmatch(line + " "); len(m) > 1 {
				e.mu.Lock()
				if e.host == "" {
					e.host = m[1]
				}
				e.mu.Unlock()
			}
			if strings.Contains(line, "Registered tunnel connection") {
				connected = true
			}
		case <-ticker.C:
			e.mu.RLock()
			host, ready, challenge := e.host, e.ready, e.challenge
			e.mu.RUnlock()
			if !connected || host == "" || ready {
				continue
			}
			pc, cancel := context.WithTimeout(ctx, 4*time.Second)
			req, _ := http.NewRequestWithContext(pc, "GET", "https://"+host+"/__locvia_tunnel_probe?challenge="+challenge, nil)
			res, err := apiClient.Do(req)
			ok := false
			if err == nil {
				b, _ := readLimited(res.Body, 100)
				res.Body.Close()
				ok = res.StatusCode == 200 && string(b) == "locvia:"+challenge
			}
			cancel()
			if ok {
				if call(ctx, t.api, t.token, "tunnel/register", map[string]string{"id": e.id, "hostname": host}, nil) == nil {
					e.mu.Lock()
					e.ready = true
					e.challenge = ""
					e.mu.Unlock()
				}
			}
		}
	}
}
