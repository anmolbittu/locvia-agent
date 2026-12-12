package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Manifest struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}
type Envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type UpdateInfo struct {
	Available bool   `json:"available"`
	Version   string `json:"version"`
}

var stableVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

const maxBinary = 150 * 1024 * 1024

func newer(next, current string) bool {
	if !stableVersion.MatchString(next) {
		return false
	}
	base := strings.SplitN(current, "-", 2)
	if !stableVersion.MatchString(base[0]) {
		return false
	}
	a, b := strings.Split(next, "."), strings.Split(base[0], ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return len(base) > 1
}
func verifyManifest(raw []byte) (Manifest, error) {
	var env Envelope
	var m Manifest
	key, e := base64.StdEncoding.DecodeString(releasePublicKey)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return m, errors.New("Publisher verification key is not configured in this build.")
	}
	if json.Unmarshal(raw, &env) != nil {
		return m, errors.New("Invalid release metadata.")
	}
	payload, e := base64.StdEncoding.DecodeString(env.Payload)
	if e != nil {
		return m, e
	}
	sig, e := base64.StdEncoding.DecodeString(env.Signature)
	if e != nil || !ed25519.Verify(ed25519.PublicKey(key), payload, sig) {
		return m, errors.New("Release signature is invalid.")
	}
	if json.Unmarshal(payload, &m) != nil || !stableVersion.MatchString(m.Version) || m.OS != runtime.GOOS || m.Arch != runtime.GOARCH || !hashPattern.MatchString(m.SHA256) || m.Size < 1024 || m.Size > maxBinary {
		return m, errors.New("Release is incompatible or malformed.")
	}
	return m, nil
}

var releaseClient = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	h := req.URL.Hostname()
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || (h != "github.com" && h != "release-assets.githubusercontent.com" && h != "objects.githubusercontent.com") {
		return errors.New("Unexpected release download destination")
	}
	return nil
}}

func releaseBase() string  { return "https://github.com/" + releaseRepo + "/releases/" }
func manifestName() string { return "locvia-" + runtime.GOOS + "-" + runtime.GOARCH + ".json" }
func getManifest() (Manifest, []byte, error) {
	var m Manifest
	if releasePublicKey == "" || !repoPattern.MatchString(releaseRepo) {
		return m, nil, errors.New("Signed releases are not configured.")
	}
	req, _ := http.NewRequest("GET", releaseBase()+"latest/download/"+manifestName(), nil)
	res, e := releaseClient.Do(req)
	if e != nil {
		return m, nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return m, nil, fmt.Errorf("Release metadata unavailable (%d).", res.StatusCode)
	}
	raw, e := readLimited(res.Body, 16384)
	if e != nil {
		return m, nil, e
	}
	m, e = verifyManifest(raw)
	return m, raw, e
}
func checkUpdate() (UpdateInfo, error) {
	m, _, e := getManifest()
	if e != nil {
		return UpdateInfo{}, e
	}
	return UpdateInfo{newer(m.Version, version), m.Version}, nil
}
func copyFile(src, dst string, mode os.FileMode) error {
	in, e := os.Open(src)
	if e != nil {
		return e
	}
	defer in.Close()
	out, e := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	_, e = io.Copy(out, in)
	ce := out.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(dst)
	}
	return e
}
func verifyFile(file string, m Manifest) error {
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, m.Size+1))
	if e != nil {
		return e
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("Downloaded binary hash or size does not match signed manifest.")
	}
	return nil
}
func downloadBinary(m Manifest, path string) error {
	u := releaseBase() + "download/v" + m.Version + "/Locvia.exe"
	res, e := releaseClient.Get(u)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Release executable unavailable (%d).", res.StatusCode)
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		return e
	}
	_, e = io.Copy(f, io.LimitReader(res.Body, m.Size+1))
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return verifyFile(path, m)
}
func (a *Agent) installUpdate() error {
	if runtime.GOOS != "windows" {
		return errors.New("Automatic replacement is Windows-only in this build.")
	}
	a.mu.Lock()
	if a.paired || a.connecting {
		a.mu.Unlock()
		return errors.New("Disconnect before updating.")
	}
	a.connecting = true
	a.mu.Unlock()
	success := false
	defer func() {
		if !success {
			a.mu.Lock()
			a.connecting = false
			a.mu.Unlock()
		}
	}()
	m, raw, e := getManifest()
	if e != nil {
		return e
	}
	if !newer(m.Version, version) {
		return errors.New("No newer signed release.")
	}
	target, e := os.Executable()
	if e != nil {
		return e
	}
	target, e = filepath.Abs(target)
	if e != nil {
		return e
	}
	if !strings.EqualFold(filepath.Base(target), "Locvia.exe") {
		return errors.New("Rename the portable executable to Locvia.exe before updating.")
	}
	// Same volume enables atomic renames. No elevation or Program Files install.
	dir, e := os.MkdirTemp(filepath.Dir(target), ".locvia-update-")
	if e != nil {
		return errors.New("Move Locvia.exe to a writable folder and retry.")
	}
	defer func() {
		if !success {
			os.RemoveAll(dir)
		}
	}()
	binary := filepath.Join(dir, "new.exe")
	if e = downloadBinary(m, binary); e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); e != nil {
		return e
	}
	helper := filepath.Join(dir, "updater.exe")
	if e = copyFile(target, helper, 0700); e != nil {
		return e
	}
	c := exec.Command(helper, "--apply-update", target, dir, a.api, a.web)
	hideCommand(c)
	if e = c.Start(); e != nil {
		return e
	}
	success = true
	go func() {
		time.Sleep(500 * time.Millisecond)
		a.quitOnce.Do(func() { close(a.quit) })
	}()
	return nil
}
func applyUpdate(args []string) {
	if runtime.GOOS != "windows" || len(args) != 4 {
		return
	}
	target, dir, api, web := args[0], args[1], args[2], args[3]
	if !validOrigin(api) || !validOrigin(web) || !filepath.IsAbs(target) || !strings.EqualFold(filepath.Base(target), "Locvia.exe") || filepath.Dir(dir) != filepath.Dir(target) || !strings.HasPrefix(filepath.Base(dir), ".locvia-update-") {
		return
	}
	self, e := os.Executable()
	if e != nil || !strings.EqualFold(filepath.Clean(self), filepath.Join(dir, "updater.exe")) {
		return
	}
	raw, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil || len(raw) > 16384 {
		return
	}
	m, e := verifyManifest(raw)
	if e != nil || !newer(m.Version, version) {
		return
	}
	binary := filepath.Join(dir, "new.exe")
	if verifyFile(binary, m) != nil {
		return
	}
	backup := filepath.Join(dir, "previous.exe")
	if _, e = os.Stat(backup); !os.IsNotExist(e) {
		return
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		e = os.Rename(target, backup)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	rollback := func() {
		_ = os.Remove(target)
		if os.Rename(backup, target) == nil {
			c := exec.Command(target, "--api", api, "--web", web)
			hideCommand(c)
			_ = c.Start()
		}
	}
	if os.Rename(binary, target) != nil {
		rollback()
		return
	}
	ready := filepath.Join(dir, "ready")
	if _, e = os.Stat(ready); !os.IsNotExist(e) {
		rollback()
		return
	}
	c := exec.Command(target, "--api", api, "--web", web, "--ready-file", ready)
	hideCommand(c)
	if c.Start() != nil {
		rollback()
		return
	}
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if b, e := os.ReadFile(ready); e == nil && string(b) == "ready" {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	_ = c.Process.Kill()
	_ = c.Wait()
	rollback()
}
