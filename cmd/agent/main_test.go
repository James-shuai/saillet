package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFingerprintCommandGeneratesAndReusesKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "agent.key")

	var out1 bytes.Buffer
	if err := run(context.Background(), []string{"fingerprint", "--key", keyPath}, &out1); err != nil {
		t.Fatalf("fingerprint create failed: %v", err)
	}
	var res1 map[string]string
	if err := json.Unmarshal(out1.Bytes(), &res1); err != nil {
		t.Fatal(err)
	}
	if res1["key_file"] != keyPath || !strings.HasPrefix(res1["fingerprint"], "sha256:") || len(res1["fingerprint"]) != 71 {
		t.Fatalf("unexpected fingerprint output: %+v", res1)
	}

	var out2 bytes.Buffer
	if err := run(context.Background(), []string{"fingerprint", "--key", keyPath}, &out2); err != nil {
		t.Fatalf("fingerprint reuse failed: %v", err)
	}
	var res2 map[string]string
	if err := json.Unmarshal(out2.Bytes(), &res2); err != nil {
		t.Fatal(err)
	}
	if res2["fingerprint"] != res1["fingerprint"] {
		t.Fatalf("expected stable fingerprint %s, got %s", res1["fingerprint"], res2["fingerprint"])
	}
}

func writeTestSelfSignedCert(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-node"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCertNeedsRenewalThreshold(t *testing.T) {
	now := time.Now().UTC()
	freshPath := writeTestSelfSignedCert(t, now.Add(-1*time.Hour), now.Add(23*time.Hour))
	if due, _ := certNeedsRenewal(freshPath, now, 11*time.Hour); due {
		t.Fatal("expected fresh cert (23h left) not to need renewal")
	}
	duePath := writeTestSelfSignedCert(t, now.Add(-14*time.Hour), now.Add(10*time.Hour))
	if due, _ := certNeedsRenewal(duePath, now, 11*time.Hour); !due {
		t.Fatal("expected due cert (10h left) to trigger renewal")
	}
	expiredPath := writeTestSelfSignedCert(t, now.Add(-25*time.Hour), now.Add(-1*time.Hour))
	if due, _ := certNeedsRenewal(expiredPath, now, 11*time.Hour); due {
		t.Fatal("expected expired cert not to attempt online renewal")
	}
}
