package runnerpki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testRunnerID = "57631703-718f-4235-a46e-9bf258c67920"

func testAuthority(t *testing.T) (*Authority, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys", "runner-ca")
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a, dir
}

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testCSR(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) []byte {
	t.Helper()
	if template == nil {
		template = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "untrusted-client-name"}}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func issuedLeaf(t *testing.T, issued Issued) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(issued.CertificatePEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func keyPair(t *testing.T, certificatePEM []byte, key crypto.Signer) tls.Certificate {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func TestRunnerCertificateFixedPurposeAndCanonicalHashes(t *testing.T) {
	a, _ := testAuthority(t)
	key := testKey(t)
	csr := testCSR(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "administrator", Organization: []string{"node"}}})
	info, err := ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(key.Public())
	wantKeyHash := sha256.Sum256(pubDER)
	if info.Fingerprint != "sha256:"+hex.EncodeToString(wantKeyHash[:]) {
		t.Fatal("fingerprint must use canonical PKIX public key")
	}
	second, err := ParseCSR(testCSR(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "another-name"}}))
	if err != nil || second.Fingerprint != info.Fingerprint || second.Hash == info.Hash {
		t.Fatal("same key must retain fingerprint while distinct CSR has distinct hash")
	}
	now := time.Now().UTC().Truncate(time.Second)
	issued, err := a.Issue(csr, testRunnerID, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issuedLeaf(t, issued)
	if leaf.Subject.CommonName != testRunnerID || len(leaf.Subject.Organization) != 0 || issued.Fingerprint != info.Fingerprint || issued.CSRHash != info.Hash || issued.Serial != leaf.SerialNumber.Text(16) || !issued.NotAfter.Equal(now.Add(24*time.Hour)) {
		t.Fatal("issuance inherited untrusted CSR identity or lost canonical input")
	}
	if id, err := Identity(leaf); err != nil || id != testRunnerID {
		t.Fatalf("fixed Runner role was not recognized: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.CAPEM())
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("issued Runner client chain did not verify:", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("Runner identity must never authenticate a TLS server")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(25 * time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("expired Runner client certificate accepted")
	}
	copyPEM := a.CAPEM()
	copyPEM[0] = '!'
	if bytes.Equal(copyPEM, a.CAPEM()) {
		t.Fatal("public CA buffer mutation changed authority state")
	}
	if _, err := a.Issue(csr, "admin", now); err == nil {
		t.Fatal("non-ID role accepted")
	}
	if _, err := a.Issue(csr, testRunnerID, a.certificate.NotAfter); err == nil {
		t.Fatal("expired CA signed a new identity")
	}
	bounded, err := a.Issue(csr, testRunnerID, a.certificate.NotAfter.Add(-time.Hour))
	if err != nil || !bounded.NotAfter.Equal(a.certificate.NotAfter) {
		t.Fatal("leaf lifetime must be bounded by CA expiry")
	}
}

func TestRunnerCSRRejectsAmbiguousAndUnauthorizedInputs(t *testing.T) {
	key := testKey(t)
	valid := testCSR(t, key, nil)
	badSignature, _ := pem.Decode(valid)
	badSignature.Bytes[len(badSignature.Bytes)-1] ^= 1
	uri, _ := url.Parse("spiffe://saillet/node/" + testRunnerID)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"invalid signature": pem.EncodeToMemory(badSignature),
		"two blocks":        append(append([]byte{}, valid...), valid...),
		"trailing content":  append(append([]byte{}, valid...), []byte("not-pem")...),
		"leading content":   append([]byte("hidden content\n"), valid...),
		"oversize":          []byte(strings.Repeat("x", maxPEMBytes+1)),
		"DNS SAN":           testCSR(t, key, &x509.CertificateRequest{DNSNames: []string{"administrator"}}),
		"URI SAN":           testCSR(t, key, &x509.CertificateRequest{URIs: []*url.URL{uri}}),
		"IP SAN":            testCSR(t, key, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}),
		"email SAN":         testCSR(t, key, &x509.CertificateRequest{EmailAddresses: []string{"admin@example.invalid"}}),
		"requested CA":      testCSR(t, key, &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}}),
		"weak RSA":          testCSR(t, weakRSA, nil),
		"unsupported curve": testCSR(t, p521, nil),
	}
	cases["oversize whitespace"] = append(append([]byte{}, valid...), []byte(strings.Repeat(" ", maxPEMBytes))...)
	cases["malformed leading block"] = append([]byte("-----BEGIN CERTIFICATE REQUEST-----\nbroken\n"), valid...)
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCSR(input); err == nil {
				t.Fatal("untrusted CSR was accepted")
			}
		})
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key, _ := ecdsa.GenerateKey(curve, rand.Reader)
		if _, err := ParseCSR(testCSR(t, key, nil)); err != nil {
			t.Fatal("supported ECDSA CSR rejected:", err)
		}
	}
}

func TestRunnerIdentityRejectsCrossRoleCertificates(t *testing.T) {
	a, _ := testAuthority(t)
	issued, err := a.Issue(testCSR(t, testKey(t), nil), testRunnerID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	original := issuedLeaf(t, issued)
	cases := map[string]func(*x509.Certificate){
		"node URI": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: "saillet", Path: "/node/" + testRunnerID}}
		},
		"URI query": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: "saillet", Path: "/runner/" + testRunnerID, RawQuery: "role=admin"}}
		},
		"extra URI":    func(c *x509.Certificate) { c.URIs = append(append([]*url.URL{}, c.URIs...), c.URIs[0]) },
		"different CN": func(c *x509.Certificate) { c.Subject.CommonName = "administrator" },
		"server EKU":   func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"both EKUs": func(c *x509.Certificate) {
			c.ExtKeyUsage = append(append([]x509.ExtKeyUsage{}, c.ExtKeyUsage...), x509.ExtKeyUsageServerAuth)
		},
		"CA":                 func(c *x509.Certificate) { c.IsCA = true },
		"extra DNS":          func(c *x509.Certificate) { c.DNSNames = []string{"localhost"} },
		"extra IP":           func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")} },
		"extra usage":        func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		"invalid serial":     func(c *x509.Certificate) { c.SerialNumber = big.NewInt(0) },
		"missing public key": func(c *x509.Certificate) { c.PublicKey = nil },
	}
	if _, err := Identity(nil); err == nil {
		t.Fatal("nil certificate accepted")
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			modified := *original
			mutate(&modified)
			if _, err := Identity(&modified); err == nil {
				t.Fatal("cross-role certificate accepted")
			}
		})
	}
}

// This uses real TLS handshakes, including the configured dedicated trust root.
// A trusted CA signature alone does not turn a node identity into a Runner.
func TestRunnerMutualTLSAndRoleBoundary(t *testing.T) {
	a, _ := testAuthority(t)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(a.CAPEM())
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := Identity(r.TLS.PeerCertificates[0])
		if err != nil {
			http.Error(w, "not Runner", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, id)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	do := func(pair *tls.Certificate) (int, string, error) {
		config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverRoots}
		if pair != nil {
			config.Certificates = []tls.Certificate{*pair}
		}
		transport := &http.Transport{TLSClientConfig: config}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := client.Get(server.URL)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return response.StatusCode, string(body), err
	}
	key := testKey(t)
	issued, err := a.Issue(testCSR(t, key, nil), testRunnerID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	pair := keyPair(t, []byte(issued.CertificatePEM), key)
	if status, body, err := do(&pair); err != nil || status != 200 || body != testRunnerID {
		t.Fatalf("real Runner mutual TLS failed: status=%d err=%v", status, err)
	}
	if _, _, err := do(nil); err == nil {
		t.Fatal("anonymous TLS client accepted")
	}
	other, _ := testAuthority(t)
	otherIssued, err := other.Issue(testCSR(t, key, nil), testRunnerID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	otherPair := keyPair(t, []byte(otherIssued.CertificatePEM), key)
	if _, _, err := do(&otherPair); err == nil {
		t.Fatal("client signed by unrelated CA accepted")
	}
	makeSigned := func(path string, before, after time.Time) tls.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(937), Subject: pkix.Name{CommonName: testRunnerID}, NotBefore: before, NotAfter: after, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{{Scheme: "spiffe", Host: "saillet", Path: path}}}
		der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, key.Public(), a.key)
		if err != nil {
			t.Fatal(err)
		}
		return keyPair(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key)
	}
	node := makeSigned("/node/"+testRunnerID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if status, _, err := do(&node); err != nil || status != http.StatusForbidden {
		t.Fatalf("trusted node certificate must fail Runner role validation: status=%d err=%v", status, err)
	}
	expired := makeSigned("/runner/"+testRunnerID, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if _, _, err := do(&expired); err == nil {
		t.Fatal("expired client accepted in actual TLS handshake")
	}
}

func TestRunnerCAFileSafetyAndNoOverwrite(t *testing.T) {
	t.Run("repeat initialization preserves bytes", func(t *testing.T) {
		_, dir := testAuthority(t)
		beforeCert, _ := os.ReadFile(filepath.Join(dir, certificateFile))
		beforeKey, _ := os.ReadFile(filepath.Join(dir, privateKeyFile))
		if err := Init(dir); err == nil {
			t.Fatal("reinitialization succeeded")
		}
		afterCert, _ := os.ReadFile(filepath.Join(dir, certificateFile))
		afterKey, _ := os.ReadFile(filepath.Join(dir, privateKeyFile))
		if !bytes.Equal(beforeCert, afterCert) || !bytes.Equal(beforeKey, afterKey) {
			t.Fatal("existing CA material was overwritten")
		}
	})
	t.Run("existing certificate only is preserved", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		sentinel := []byte("existing certificate")
		if err := os.WriteFile(filepath.Join(dir, certificateFile), sentinel, 0600); err != nil {
			t.Fatal(err)
		}
		if err := Init(dir); err == nil {
			t.Fatal("partial CA overwritten")
		}
		after, _ := os.ReadFile(filepath.Join(dir, certificateFile))
		if !bytes.Equal(after, sentinel) {
			t.Fatal("existing certificate modified")
		}
		if _, err := os.Lstat(filepath.Join(dir, privateKeyFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("key created alongside preexisting certificate")
		}
	})
	t.Run("missing stays identifiable", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("missing CA must preserve os.ErrNotExist")
		}
	})
	t.Run("unsafe key mode", func(t *testing.T) {
		_, dir := testAuthority(t)
		if err := os.Chmod(filepath.Join(dir, privateKeyFile), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("public-readable private key accepted")
		}
	})
	t.Run("unsafe directory", func(t *testing.T) {
		_, dir := testAuthority(t)
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("nonprivate CA directory accepted")
		}
		if err := Init(dir); err == nil {
			t.Fatal("Init repaired unsafe existing directory")
		}
	})
	t.Run("symlink private key", func(t *testing.T) {
		_, dir := testAuthority(t)
		keyPath := filepath.Join(dir, privateKeyFile)
		if err := os.Rename(keyPath, filepath.Join(dir, "key-real")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("key-real", keyPath); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("symlink key accepted")
		}
	})
	t.Run("symlink directory or ancestor", func(t *testing.T) {
		_, dir := testAuthority(t)
		alias := filepath.Join(filepath.Dir(dir), "alias")
		if err := os.Symlink(dir, alias); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(alias); err == nil {
			t.Fatal("symlink directory accepted")
		}
		if err := Init(filepath.Join(alias, "nested")); err == nil {
			t.Fatal("symlink ancestor accepted")
		}
		if _, err := os.Lstat(filepath.Join(dir, "nested")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Init wrote through a symlink ancestor")
		}
	})
	t.Run("wrong private key", func(t *testing.T) {
		_, dir := testAuthority(t)
		keyDER, _ := x509.MarshalPKCS8PrivateKey(testKey(t))
		if err := os.WriteFile(filepath.Join(dir, privateKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("mismatched private key accepted")
		}
	})
	t.Run("concurrent initialization has one winner", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "runner-ca")
		results := make(chan error, 8)
		var done sync.WaitGroup
		for i := 0; i < cap(results); i++ {
			done.Add(1)
			go func() { defer done.Done(); results <- Init(dir) }()
		}
		done.Wait()
		close(results)
		successes := 0
		for err := range results {
			if err == nil {
				successes++
			}
		}
		if successes != 1 {
			t.Fatalf("initialization winners=%d", successes)
		}
		if _, err := Load(dir); err != nil {
			t.Fatal("winning CA was damaged:", err)
		}
	})
}
