package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const limit = 2 * 1024 * 1024
const frameLimit = 3 * 1024 * 1024

type Target struct {
	Host string `json:"targetHost"`
	Port int    `json:"targetPort"`
}
type Job struct {
	ID      string                     `json:"id"`
	Target  Target                     `json:"target"`
	Method  string                     `json:"method"`
	Path    string                     `json:"path"`
	Headers map[string]json.RawMessage `json:"headers"`
	Body    []byte                     `json:"body"`
}
type Result struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Body    []byte              `json:"body"`
}
type Heartbeat struct {
	ID   string `json:"id"`
	Host string `json:"hostname"`
}
type Poll struct {
	Job     *Job `json:"job"`
	Desired []struct {
		ID string `json:"id"`
	} `json:"desired"`
}
type APIError int

func (e APIError) Error() string { return fmt.Sprintf("Control API returned %d", e) }

var forbidden = map[int]bool{}

func init() {
	for _, p := range []int{21, 22, 23, 25, 53, 110, 111, 135, 137, 138, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5672, 5900, 5984, 6379, 6443, 9200, 9300, 11211, 27017, 27018} {
		forbidden[p] = true
	}
}
func validTarget(t Target) bool {
	return t.Host == "127.0.0.1" && t.Port > 0 && t.Port <= 65535 && !forbidden[t.Port]
}
func targetURL(t Target) string { return "http://" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }
func validOrigin(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.User == nil && u.Host != "" && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && (u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"))) && u.Scheme+"://"+u.Host == s
}
func readLimited(r io.Reader, n int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(n+1)))
	if e == nil && len(b) > n {
		e = errors.New("size limit exceeded")
	}
	return b, e
}

var localClient = &http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
var apiClient = &http.Client{Timeout: 26 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") }}

func call(ctx context.Context, api, token, path string, in, out any) error {
	b, e := json.Marshal(in)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", api+"/api/agent-connect/"+path, bytes.NewReader(b))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Agent "+token)
	}
	res, e := apiClient.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return APIError(res.StatusCode)
	}
	b, e = readLimited(res.Body, frameLimit)
	if e != nil {
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

var hop = map[string]bool{"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true, "proxy-connection": true, "te": true, "trailer": true, "transfer-encoding": true, "upgrade": true, "content-length": true, "host": true, "expect": true, "alt-svc": true, "forwarded": true, "x-real-ip": true}

func clean(h http.Header) map[string][]string {
	o := map[string][]string{}
	nominated := map[string]bool{}
	for _, line := range h.Values("Connection") {
		for _, k := range strings.Split(line, ",") {
			nominated[strings.TrimSpace(strings.ToLower(k))] = true
		}
	}
	for k, v := range h {
		k = strings.ToLower(k)
		if !hop[k] && !nominated[k] && !strings.HasPrefix(k, "cf-") && !strings.HasPrefix(k, "x-forwarded-") {
			o[k] = v
		}
	}
	return o
}
func decodeHeaders(h map[string]json.RawMessage) http.Header {
	out := http.Header{}
	for k, v := range h {
		var a []string
		var s string
		if json.Unmarshal(v, &a) == nil {
			out[http.CanonicalHeaderKey(k)] = a
		} else if json.Unmarshal(v, &s) == nil {
			out.Set(k, s)
		}
	}
	return out
}
func validMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}
func validPath(p string) bool {
	return len(p) <= 8192 && strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.Contains(p, "\\")
}
func failure(status int, s string) Result {
	return Result{status, map[string][]string{"content-type": {"text/plain; charset=utf-8"}}, []byte(s)}
}
func forward(ctx context.Context, j Job, approved []Target) Result {
	allowed := false
	for _, t := range approved {
		if t == j.Target && validTarget(t) {
			allowed = true
		}
	}
	if !allowed {
		return failure(403, "Local service not approved.")
	}
	if !validMethod(j.Method) || !validPath(j.Path) {
		return failure(400, "Invalid request.")
	}
	if len(j.Body) > limit {
		return failure(413, "Request too large.")
	}
	req, e := http.NewRequestWithContext(ctx, j.Method, targetURL(j.Target)+j.Path, bytes.NewReader(j.Body))
	if e != nil {
		return failure(400, "Invalid request.")
	}
	for k, v := range clean(decodeHeaders(j.Headers)) {
		for _, s := range v {
			req.Header.Add(k, s)
		}
	}
	res, e := localClient.Do(req)
	if e != nil {
		return failure(502, "Local service unavailable.")
	}
	defer res.Body.Close()
	if strings.Contains(res.Header.Get("Content-Type"), "text/event-stream") {
		return failure(501, "SSE not supported.")
	}
	b, e := readLimited(res.Body, limit)
	if e != nil {
		return failure(502, "Local response exceeded limit or failed.")
	}
	if b == nil {
		b = []byte{}
	}
	return Result{res.StatusCode, clean(res.Header), b}
}
func probe(t Target) bool {
	if !validTarget(t) {
		return false
	}
	c, e := net.DialTimeout("tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), 500*time.Millisecond)
	if e != nil {
		return false
	}
	c.Close()
	return true
}
func httpProbe(t Target) bool {
	if !validTarget(t) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1100*time.Millisecond)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "HEAD", targetURL(t)+"/", nil)
	if e != nil {
		return false
	}
	res, e := localClient.Do(req)
	if e != nil {
		return false
	}
	res.Body.Close()
	return true
}
