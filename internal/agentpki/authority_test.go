package agentpki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"saillet/internal/runnerpki"
)

const testNodeID = "7d3e8f10-4b88-4c11-9e92-1234567890ab"

func testAuthority(t *testing.T) (*Authority, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys", "agent-ca")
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
		template = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "untrusted-agent"}}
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
	if block == nil {
		t.Fatal("missing cert block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestAgentCAInitLoadAndFailClosed(t *testing.T) {
	a, dir := testAuthority(t)
	if len(a.CAPEM()) == 0 {
		t.Fatal("empty CA PEM")
	}
	if err := Init(dir); err == nil {
		t.Fatal("re-init overwrote existing CA")
	}
	if err := os.Chmod(filepath.Join(dir, privateKeyFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("loaded world-readable CA private key")
	}
	if err := os.Chmod(filepath.Join(dir, privateKeyFile), 0600); err != nil {
		t.Fatal(err)
	}
	symlinkDir := filepath.Join(t.TempDir(), "link-ca")
	if err := os.Symlink(dir, symlinkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(symlinkDir); err == nil {
		t.Fatal("loaded CA through symlink")
	}
}

func TestAgentIssueNodeCertAndIdentityIsolation(t *testing.T) {
	a, _ := testAuthority(t)
	key := testKey(t)
	csr := testCSR(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "system_admin", Organization: []string{"evil"}}})
	info, err := ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(key.Public())
	sum := sha256.Sum256(pubDER)
	if info.Fingerprint != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("unexpected key fingerprint")
	}

	now := time.Now().UTC().Truncate(time.Second)
	issued, err := a.IssueNodeCert(csr, testNodeID, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issuedLeaf(t, issued)
	if leaf.Subject.CommonName != testNodeID || len(leaf.Subject.Organization) != 0 {
		t.Fatal("certificate inherited untrusted CSR subject")
	}
	if !issued.NotAfter.Equal(now.Add(24 * time.Hour)) {
		t.Fatal("expected 24h cert validity")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "urn:saillet:node:"+testNodeID {
		t.Fatalf("unexpected URI SAN: %+v", leaf.URIs)
	}
	gotID, err := Identity(leaf)
	if err != nil || gotID != testNodeID {
		t.Fatalf("Identity failed: %v %s", err, gotID)
	}

	// Reject CSR requesting SANs.
	sanCSR := testCSR(t, key, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bad"},
		URIs:    []*url.URL{{Scheme: "urn", Opaque: "saillet:node:" + testNodeID}},
	})
	if _, err := ParseCSR(sanCSR); err == nil {
		t.Fatal("accepted CSR with SAN extension")
	}

	// Cross-CA isolation: Runner cert MUST NOT authenticate as Agent, and Agent cert MUST NOT authenticate as Runner.
	runnerDir := filepath.Join(t.TempDir(), "runner-ca")
	if err := runnerpki.Init(runnerDir); err != nil {
		t.Fatal(err)
	}
	runnerCA, err := runnerpki.Load(runnerDir)
	if err != nil {
		t.Fatal(err)
	}
	runnerKey := testKey(t)
	runnerIssued, err := runnerCA.Issue(testCSR(t, runnerKey, nil), testNodeID, now)
	if err != nil {
		t.Fatal(err)
	}
	rBlock, _ := pem.Decode([]byte(runnerIssued.CertificatePEM))
	rLeaf, err := x509.ParseCertificate(rBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Identity(rLeaf); err == nil {
		t.Fatal("runner cert accepted by agentpki.Identity")
	}
	if _, err := runnerpki.Identity(leaf); err == nil {
		t.Fatal("agent cert accepted by runnerpki.Identity")
	}
	if _, err := Load(runnerDir); err == nil {
		t.Fatal("agentpki.Load accepted Runner CA")
	}
}
