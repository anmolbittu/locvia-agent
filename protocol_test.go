package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardApprovedAndNoRedirect(t *testing.T) {
	var writes int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			writes++
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:9/private", 302)
			return
		}
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Write([]byte("ok"))
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	p, _ := strconv.Atoi(u.Port())
	target := Target{"127.0.0.1", p}
	j := Job{Target: target, Method: "POST", Path: "/", Headers: map[string]json.RawMessage{}, Body: []byte("x")}
	if r := forward(context.Background(), j, nil); r.Status != 403 {
		t.Fatal(r)
	}
	if r := forward(context.Background(), j, []Target{target}); r.Status != 200 || string(r.Body) != "ok" || len(r.Headers["set-cookie"]) != 2 {
		t.Fatal(r)
	}
	if writes != 1 {
		t.Fatal("unexpected write count")
	}
	j.Method = "GET"
	j.Path = "/redirect"
	if r := forward(context.Background(), j, []Target{target}); r.Status != 302 {
		t.Fatal(r.Status)
	}
	j.Path = "//evil.test/"
	if r := forward(context.Background(), j, []Target{target}); r.Status != 400 {
		t.Fatal(r.Status)
	}
}
func TestForbiddenPortsAndPrivateScope(t *testing.T) {
	for _, x := range []Target{{"127.0.0.1", 3306}, {"127.0.0.1", 22}, {"8.8.8.8", 80}, {"192.168.0.1", 80}} {
		if validTarget(x) {
			t.Fatal(x)
		}
	}
}
func TestStaticIsolation(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "index.html"), []byte("hello"), 0600)
	os.WriteFile(filepath.Join(root, ".env"), []byte("secret"), 0600)
	h := staticHandler(root)
	for _, path := range []string{"/.env", "/../secret.html", "/%2e%2e/private.js", "/file.sql"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Fatal(path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || w.Body.String() != "hello" {
		t.Fatal(w.Code)
	}
}
func TestControlUIOrigin(t *testing.T) {
	a := &Agent{origin: "http://127.0.0.1:12345", csrf: "secret", nonce: "nonce", web: "https://locvia.netlify.app", quit: make(chan struct{})}
	h := a.handler()
	r := httptest.NewRequest("POST", a.origin+"/state", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://evil.test")
	r.Header.Set("X-Locvia-CSRF", "secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("POST", a.origin+"/state", strings.NewReader("{}"))
	r.Header.Set("Origin", a.origin)
	r.Header.Set("X-Locvia-CSRF", "secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", a.origin+"/", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "const csrf=\"secret\"") {
		t.Fatal(w.Code, w.Body.String()[:200])
	}
}
func TestSignedManifest(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := releasePublicKey
	releasePublicKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { releasePublicKey = old }()
	raw := []byte(`{"version":"2.0.0","os":"` + runtime.GOOS + `","arch":"` + runtime.GOARCH + `","sha256":"` + strings.Repeat("a", 64) + `","size":1024}`)
	envelope, _ := json.Marshal(Envelope{base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))})
	if _, e := verifyManifest(envelope); e != nil {
		t.Fatal(e)
	}
	raw[0] = 'X'
	bad, _ := json.Marshal(Envelope{base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("different")))})
	if _, e := verifyManifest(bad); e == nil {
		t.Fatal("tampered signature accepted")
	}
	if !newer("2.0.0", "2.0.0-beta.1") || newer("1.0.0", "2.0.0") || newer("2.0.0", "2.0.0") {
		t.Fatal("version compare")
	}
}

func TestMockControlFlow(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("local-response")) }))
	defer local.Close()
	u, _ := url.Parse(local.URL)
	port, _ := strconv.Atoi(u.Port())
	target := Target{"127.0.0.1", port}
	result := make(chan Result, 1)
	disconnected := make(chan struct{}, 1)
	var sent atomic.Bool
	token := strings.Repeat("a", 43)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/agent-connect/pair" && r.Header.Get("Authorization") != "Agent "+token {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/agent-connect/pair":
			json.NewEncoder(w).Encode(map[string]string{"id": "agent", "token": token})
		case "/api/agent-connect/poll":
			var body struct {
				Approved []Target `json:"approved"`
				Version  string   `json:"version"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Approved) != 1 || body.Approved[0] != target || body.Version != version {
				w.WriteHeader(400)
				return
			}
			if !sent.Swap(true) {
				json.NewEncoder(w).Encode(Poll{Job: &Job{ID: "test-job", Target: target, Method: "GET", Path: "/", Body: []byte{}}})
			} else {
				json.NewEncoder(w).Encode(Poll{})
			}
		case "/api/agent-connect/result":
			var out Result
			json.NewDecoder(r.Body).Decode(&out)
			select {
			case result <- out:
			default:
			}
			w.Write([]byte(`{"accepted":true}`))
		case "/api/agent-connect/disconnect":
			select {
			case disconnected <- struct{}{}:
			default:
			}
			w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	a := &Agent{api: server.URL, origin: "http://127.0.0.1:12345", exe: "not-used-in-this-test", quit: make(chan struct{})}
	if err := a.connect(strings.Repeat("b", 32), []int{port}); err != nil {
		t.Fatal(err)
	}
	defer a.disconnect()
	select {
	case r := <-result:
		if r.Status != 200 || string(r.Body) != "local-response" {
			t.Fatal(r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
	}
	a.disconnect()
	select {
	case <-disconnected:
	case <-time.After(5 * time.Second):
		t.Fatal("no disconnect")
	}
}
