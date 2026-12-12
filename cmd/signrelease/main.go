package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

type Manifest struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "keygen" {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		f, e := os.OpenFile(os.Args[2], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(e)
		_, e = f.WriteString(base64.StdEncoding.EncodeToString(priv))
		must(e)
		must(f.Close())
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return
	}
	if len(os.Args) != 5 || os.Args[1] != "sign" {
		panic("keygen <private-key-file> OR sign <version> <exe> <manifest-file>")
	}
	version, file, out := os.Args[2], os.Args[3], os.Args[4]
	if !regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`).MatchString(version) || filepath.Base(file) != "Locvia-windows-amd64.exe" {
		panic("Invalid version or binary name")
	}
	raw, e := base64.StdEncoding.DecodeString(os.Getenv("LOCVIA_RELEASE_PRIVATE_KEY"))
	must(e)
	if len(raw) != ed25519.PrivateKeySize {
		panic("Missing signing key")
	}
	key := ed25519.PrivateKey(raw)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != os.Getenv("LOCVIA_RELEASE_PUBLIC_KEY") {
		panic("Signing key does not match embedded public key")
	}
	f, e := os.Open(file)
	must(e)
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, f)
	must(e)
	payload, e := json.Marshal(Manifest{version, "windows", "amd64", hex.EncodeToString(h.Sum(nil)), n})
	must(e)
	envelope, e := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(payload), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))})
	must(e)
	must(os.WriteFile(out, envelope, 0644))
}
