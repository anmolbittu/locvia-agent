package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed assets/* ui.html
var assets embed.FS
var version = "2.1.0-beta.1"
var defaultAPI = "https://locvia-backend-uhcl.onrender.com"
var defaultWeb = "https://locvia.netlify.app"
var releasePublicKey = ""
var releaseRepo = "anmolbittu/locvia-agent"

type Agent struct {
	mu                                                   sync.Mutex
	api, web, exe, origin, csrf, nonce, status, deviceID string
	approved                                             []Target
	paired, connecting                                   bool
	cancel                                               context.CancelFunc
	tunnels                                              *Tunnels
	static                                               *http.Server
	staticPort                                           int
	quit                                                 chan struct{}
	quitOnce                                             sync.Once
}

var pairPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func dataDir() (string, error) {
	d, e := os.UserConfigDir()
	if e != nil {
		return "", e
	}
	d = filepath.Join(d, "Locvia")
	e = os.MkdirAll(d, 0700)
	return d, e
}
func bundledTunnel(explicit string) (string, error) {
	if explicit != "" {
		path, e := filepath.Abs(explicit)
		if e != nil {
			return "", e
		}
		st, e := os.Stat(path)
		if e != nil || !st.Mode().IsRegular() {
			return "", errors.New("Cloudflare executable not found.")
		}
		return path, nil
	}
	b, e := assets.ReadFile("assets/cloudflared.exe")
	if e == nil && len(b) > 1024 {
		hash := sha256.Sum256(b)
		d, e := dataDir()
		if e != nil {
			return "", e
		}
		dir := filepath.Join(d, "runtime", hex.EncodeToString(hash[:8]))
		if e = os.MkdirAll(dir, 0700); e != nil {
			return "", e
		}
		path := filepath.Join(dir, "cloudflared.exe")
		if old, e := os.ReadFile(path); e == nil && sha256.Sum256(old) == hash {
			return path, nil
		}
		tmp, e := os.CreateTemp(dir, "cloudflared-*.tmp")
		if e != nil {
			return "", e
		}
		name := tmp.Name()
		defer os.Remove(name)
		_, e = tmp.Write(b)
		ce := tmp.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			return "", e
		}
		if e = os.Rename(name, path); e != nil {
			return "", e
		}
		return path, nil
	}
	return "", errors.New("Cloudflare runtime is not bundled. Use the release build with a verified cloudflared.exe.")
}
func (a *Agent) state() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	active := 0
	if a.tunnels != nil {
		active = len(a.tunnels.heartbeat())
	}
	approved := append([]Target{}, a.approved...)
	return map[string]any{"version": version, "status": a.status, "paired": a.paired, "connecting": a.connecting, "approved": approved, "active": active, "web": a.web, "tunnelReady": a.exe != "", "staticPort": a.staticPort, "updatesConfigured": releasePublicKey != ""}
}
func (a *Agent) scan() []Target {
	a.mu.Lock()
	own := map[int]bool{}
	u, _ := url.Parse(a.origin)
	n, _ := strconv.Atoi(u.Port())
	own[n] = true
	if a.tunnels != nil {
		for p := range a.tunnels.ports() {
			own[p] = true
		}
	}
	a.mu.Unlock()
	candidates := map[int]bool{}
	for _, n := range []int{80, 443, 3000, 3001, 4000, 4200, 5000, 5001, 5173, 5174, 5500, 8000, 8001, 8080, 8081, 8082, 8888, 9000} {
		candidates[n] = true
	}
	if b, e := listeningPorts(); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[0] != "TCP" || !strings.EqualFold(f[3], "LISTENING") {
				continue
			}
			h, p, e := net.SplitHostPort(f[1])
			if e != nil || !(h == "0.0.0.0" || h == "127.0.0.1" || h == "::") {
				continue
			}
			port, e := strconv.Atoi(p)
			if e == nil {
				candidates[port] = true
			}
		}
	}
	ports := []int{}
	for n := range candidates {
		if !own[n] && validTarget(Target{"127.0.0.1", n}) {
			ports = append(ports, n)
		}
	}
	sort.Ints(ports)
	if len(ports) > 200 {
		ports = ports[:200]
	}
	results := make(chan Target, len(ports))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				t := Target{"127.0.0.1", n}
				if httpProbe(t) {
					results <- t
				}
			}
		}()
	}
	for _, n := range ports {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	close(results)
	out := []Target{}
	for t := range results {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}
func (a *Agent) connect(code string, ports []int) error {
	if !pairPattern.MatchString(code) {
		return errors.New("Invalid one-time pairing code.")
	}
	if len(ports) < 1 || len(ports) > 20 {
		return errors.New("Approve 1–20 local HTTP ports.")
	}
	a.mu.Lock()
	if a.paired || a.connecting {
		a.mu.Unlock()
		return errors.New("Disconnect the current device first.")
	}
	if a.exe == "" {
		a.mu.Unlock()
		return errors.New("Cloudflare runtime missing.")
	}
	ownURL, _ := url.Parse(a.origin)
	own, _ := strconv.Atoi(ownURL.Port())
	approved := []Target{}
	seen := map[int]bool{}
	for _, p := range ports {
		t := Target{"127.0.0.1", p}
		if p == own || !validTarget(t) {
			a.mu.Unlock()
			return errors.New("Port is not approved for sharing.")
		}
		if !seen[p] {
			approved = append(approved, t)
			seen[p] = true
		}
	}
	a.connecting = true
	a.status = "Connecting to Locvia…"
	a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	var result struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	err := call(ctx, a.api, "", "pair", map[string]string{"code": code}, &result)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.connecting = false
	if err != nil || !tokenPattern.MatchString(result.Token) {
		cancel()
		a.status = "Pairing failed. Generate a fresh code."
		return errors.New(a.status)
	}
	a.paired = true
	a.status = "Connected; waiting for approved services."
	a.approved = approved
	a.cancel = cancel
	a.deviceID = result.ID
	a.tunnels = newTunnels(ctx, a.api, result.Token, a.exe)
	go a.poll(ctx, result.Token, approved, a.tunnels)
	return nil
}
func (a *Agent) poll(ctx context.Context, token string, approved []Target, t *Tunnels) {
	defer func() {
		t.close()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = call(c, a.api, token, "disconnect", map[string]any{}, nil)
		a.mu.Lock()
		a.paired = false
		a.approved = nil
		a.tunnels = nil
		a.cancel = nil
		a.status = "Disconnected. Pair again to share."
		a.mu.Unlock()
	}()
	for ctx.Err() == nil {
		available := []Target{}
		for _, s := range approved {
			if probe(s) {
				available = append(available, s)
			}
		}
		var poll Poll
		err := call(ctx, a.api, token, "poll", map[string]any{"approved": approved, "available": available, "tunnels": t.heartbeat(), "version": version}, &poll)
		delay := time.Second
		if err == nil {
			desired := []string{}
			for _, d := range poll.Desired {
				desired = append(desired, d.ID)
			}
			t.sync(desired)
			a.mu.Lock()
			a.status = fmt.Sprintf("Online · %d/%d approved ports running", len(available), len(approved))
			a.mu.Unlock()
			if poll.Job != nil {
				r := forward(ctx, *poll.Job, approved)
				_ = call(ctx, a.api, token, "result", map[string]any{"id": poll.Job.ID, "status": r.Status, "headers": r.Headers, "body": r.Body}, nil)
			}
		} else {
			var ae APIError
			if errors.As(err, &ae) && int(ae) == 401 {
				return
			}
			t.close()
			a.mu.Lock()
			a.status = "Connection interrupted; retrying…"
			a.mu.Unlock()
			delay = 3 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
func (a *Agent) disconnect() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}
func (a *Agent) startStatic(folder string) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.paired || a.connecting {
		return 0, errors.New("Disconnect before changing services.")
	}
	if a.static != nil {
		return a.staticPort, errors.New("Static folder already running; restart agent to change folder.")
	}
	if strings.TrimSpace(folder) == "" {
		return 0, errors.New("Enter a public website folder.")
	}
	root, e := filepath.Abs(folder)
	if e != nil {
		return 0, e
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		return 0, e
	}
	info, e := os.Stat(root)
	if e != nil || !info.IsDir() {
		return 0, errors.New("Select a real directory.")
	}
	if _, e = os.Stat(filepath.Join(root, "index.html")); e != nil {
		return 0, errors.New("Folder must contain index.html.")
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return 0, e
	}
	a.staticPort = ln.Addr().(*net.TCPAddr).Port
	a.static = &http.Server{Handler: staticHandler(root), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second}
	go a.static.Serve(ln)
	return a.staticPort, nil
}
func staticHandler(root string) http.Handler {
	// Canonicalize the serving root just as we canonicalize requested files.
	// On Windows, EvalSymlinks may expand short directory names or junctions.
	absolute, err := filepath.Abs(root)
	if err != nil {
		return http.HandlerFunc(http.NotFound)
	}

	root, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return http.HandlerFunc(http.NotFound)
	}

	allowed := map[string]bool{".html": true, ".htm": true, ".css": true, ".js": true, ".mjs": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".mp4": true, ".webm": true, ".mp3": true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "" || strings.HasSuffix(path, "/") {
			path += "index.html"
		}
		for _, part := range strings.Split(path, "/") {
			if part == "" || strings.HasPrefix(part, ".") || strings.ContainsAny(part, "\\:") {
				http.NotFound(w, r)
				return
			}
		}
		if !filepath.IsLocal(filepath.FromSlash(path)) || !allowed[strings.ToLower(filepath.Ext(path))] {
			http.NotFound(w, r)
			return
		}
		f, e := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(path)))
		if e != nil {
			http.NotFound(w, r)
			return
		}
		rel, e := filepath.Rel(root, f)
		if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			http.NotFound(w, r)
			return
		}
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if strings.HasPrefix(part, ".") {
				http.NotFound(w, r)
				return
			}
		}
		if !allowed[strings.ToLower(filepath.Ext(f))] {
			http.NotFound(w, r)
			return
		}
		file, e := os.Open(f)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		info, e := file.Stat()
		if e != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, info.Name(), info.ModTime(), file)
	})
}
func (a *Agent) handler() http.Handler {
	tpl := template.Must(template.ParseFS(assets, "ui.html"))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != strings.TrimPrefix(a.origin, "http://") {
			http.Error(w, "Invalid host", 403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+a.csrf+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		if r.Method == "GET" && r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			tpl.Execute(w, map[string]string{"CSRF": a.csrf, "Version": version, "Web": a.web, "API": a.api, "Nonce": a.nonce})
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != a.origin || r.Header.Get("X-Locvia-CSRF") != a.csrf {
			http.Error(w, "Forbidden", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		out := func(v any) { json.NewEncoder(w).Encode(v) }
		fail := func(e error) { w.WriteHeader(400); out(map[string]string{"error": e.Error()}) }
		var in struct {
			Code   string `json:"code"`
			Ports  []int  `json:"ports"`
			Folder string `json:"folder"`
		}
		b, e := readLimited(r.Body, 16384)
		if e != nil || json.Unmarshal(b, &in) != nil {
			fail(errors.New("Invalid input"))
			return
		}
		switch r.URL.Path {
		case "/state":
			out(a.state())
		case "/scan":
			out(a.scan())
		case "/connect":
			if e = a.connect(in.Code, in.Ports); e != nil {
				fail(e)
			} else {
				out(a.state())
			}
		case "/static":
			port, e := a.startStatic(in.Folder)
			if e != nil {
				fail(e)
			} else {
				out(map[string]int{"port": port})
			}
		case "/disconnect":
			a.disconnect()
			out(map[string]bool{"ok": true})
		case "/update":
			if e = a.installUpdate(); e != nil {
				fail(e)
			} else {
				out(map[string]bool{"ok": true})
			}
		case "/check-update":
			u, e := checkUpdate()
			if e != nil {
				fail(e)
			} else {
				out(u)
			}
		case "/exit":
			out(map[string]bool{"ok": true})
			go func() {
				time.Sleep(300 * time.Millisecond)
				a.quitOnce.Do(func() { close(a.quit) })
			}()
		default:
			http.NotFound(w, r)
		}
	})
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--apply-update" {
		applyUpdate(os.Args[2:])
		return
	}
	api := flag.String("api", defaultAPI, "control API origin")
	web := flag.String("web", defaultWeb, "dashboard origin")
	tunnel := flag.String("cloudflared", "", "developer override for tunnel executable")
	ready := flag.String("ready-file", "", "internal update health marker")
	flag.Parse()
	if !validOrigin(*api) || !validOrigin(*web) {
		return
	}
	exe, e := bundledTunnel(*tunnel)
	status := "Ready. Select the HTTP services you own."
	if e != nil {
		status = e.Error()
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return
	}
	a := &Agent{api: *api, web: *web, exe: exe, origin: "http://" + ln.Addr().String(), csrf: randomHex(24), nonce: randomHex(24), status: status, quit: make(chan struct{})}
	srv := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 180 * time.Second, MaxHeaderBytes: 8192}
	go srv.Serve(ln)
	if *ready != "" {
		_ = os.WriteFile(*ready, []byte("ready"), 0600)
	}
	fmt.Println("Locvia agent:", a.origin)
	_ = openBrowser(a.origin + "/")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case <-sig:
	case <-a.quit:
	}
	a.disconnect()
	srv.Close()
	a.mu.Lock()
	if a.static != nil {
		a.static.Close()
	}
	a.mu.Unlock()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		paired := a.paired
		a.mu.Unlock()
		if !paired {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
}
