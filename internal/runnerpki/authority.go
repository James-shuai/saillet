// Package runnerpki owns a dedicated certificate authority for Runner identities.
// It never signs server, node, administrator, or arbitrary CSR subject names.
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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	certificateFile = "ca.pem"
	privateKeyFile  = "ca-key.pem"
	maxPEMBytes     = 16 * 1024
)

var runnerIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Authority is immutable after loading and safe for concurrent issuance.
// Its signing key is deliberately never exposed through the package API.
type Authority struct {
	certificate *x509.Certificate
	key         crypto.Signer
	caPEM       []byte
}

type CSRInfo struct {
	Request     *x509.CertificateRequest
	Fingerprint string
	Hash        string
}

type Issued struct {
	CertificatePEM string
	Serial         string
	Fingerprint    string
	CSRHash        string
	NotBefore      time.Time
	NotAfter       time.Time
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

// Reject symlinks in every existing path component. Only the authority directory
// itself must be private; ordinary ancestor directories may be shared/readable.
func noSymlinkComponents(path string) error {
	path = filepath.Clean(path)
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(path, current), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Runner CA path must not contain symbolic links")
		}
	}
	return nil
}

func privateDirectory(dir string) (*os.Root, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil || dir == "" {
		return nil, errors.New("invalid Runner CA directory")
	}
	if err := noSymlinkComponents(absolute); err != nil {
		return nil, fmt.Errorf("Runner CA directory is unavailable or unsafe: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return nil, fmt.Errorf("Runner CA directory is unavailable: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !owned(info) {
		return nil, errors.New("Runner CA directory must be a current-user-owned 0700 directory")
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return nil, fmt.Errorf("cannot open Runner CA directory: %w", err)
	}
	opened, err := root.Lstat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, errors.New("Runner CA directory changed during access")
	}
	return root, nil
}

func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 159)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil || n.Sign() != 0 {
			return n, err
		}
	}
}

// Init explicitly creates a new dedicated Runner CA. Existing material is never
// overwritten or chmodded, and a partially failed initialization only removes
// files this call itself created. Missing parent directories are created privately.
func Init(dir string) error {
	absolute, err := filepath.Abs(dir)
	if err != nil || dir == "" {
		return errors.New("invalid Runner CA directory")
	}
	// Inspect every existing component before creating descendants; never create
	// key material through a symlink supplied as the target or its parent.
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(absolute, current), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			if err := os.Mkdir(current, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("cannot create Runner CA directory: %w", err)
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil {
			return fmt.Errorf("Runner CA path is unavailable: %w", statErr)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Runner CA path must contain only real directories")
		}
	}
	root, err := privateDirectory(absolute)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{certificateFile, privateKeyFile} {
		if _, err := root.Lstat(name); err == nil || !errors.Is(err, os.ErrNotExist) {
			return errors.New("Runner CA initialization refused: key or certificate already exists or is inaccessible")
		}
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("cannot generate Runner CA key")
	}
	serial, err := serialNumber()
	if err != nil {
		return errors.New("cannot generate Runner CA serial")
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Saillet Runner CA", Organization: []string{"Saillet"}},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return errors.New("cannot create Runner CA certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return errors.New("cannot encode Runner CA key")
	}
	created := map[string]os.FileInfo{}
	success := false
	defer func() {
		if success {
			return
		}
		for name, original := range created {
			if current, err := root.Lstat(name); err == nil && os.SameFile(original, current) {
				_ = root.Remove(name)
			}
		}
	}()
	for _, output := range []struct {
		name string
		data []byte
	}{
		{privateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
		{certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
	} {
		file, err := root.OpenFile(output.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return errors.New("cannot exclusively create Runner CA files")
		}
		info, statErr := file.Stat()
		if statErr == nil {
			created[output.name] = info
		}
		_, writeErr := file.Write(output.data)
		syncErr := file.Sync()
		closeErr := file.Close()
		if statErr != nil || writeErr != nil || syncErr != nil || closeErr != nil {
			return errors.New("cannot persist Runner CA files")
		}
	}
	directory, err := root.Open(".")
	if err != nil {
		return errors.New("cannot sync Runner CA directory")
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return errors.New("cannot sync Runner CA directory")
	}
	success = true
	return nil
}

func readPEMFile(root *os.Root, name string, private bool) ([]byte, error) {
	original, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("Runner CA file is unavailable: %w", err)
	}
	if !original.Mode().IsRegular() || original.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("Runner CA files must not be symbolic links or special files")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("Runner CA file is unavailable: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(original, info) || !info.Mode().IsRegular() || !owned(info) || info.Size() <= 0 || info.Size() > maxPEMBytes || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("Runner CA file must be a bounded current-user-owned regular file")
	}
	mode := info.Mode().Perm()
	if private && mode != 0600 || !private && mode != 0600 && mode != 0644 {
		return nil, errors.New("Runner CA key must be 0600 and certificate must be 0600 or 0644")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPEMBytes+1))
	if err != nil || len(data) > maxPEMBytes {
		return nil, errors.New("Runner CA file cannot be read")
	}
	return data, nil
}

func onePEM(data []byte, kind string) (*pem.Block, error) {
	if len(data) == 0 || len(data) > maxPEMBytes {
		return nil, errors.New("expected one bounded PEM block")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || len(data) > maxPEMBytes || bytes.Count(data, []byte("-----BEGIN ")) != 1 || !bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----")) {
		return nil, errors.New("expected one bounded PEM block")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one bounded PEM block")
	}
	return block, nil
}

// Load fails closed on unsafe files, expired/non-dedicated CA certificates, or
// mismatched keys. It never creates, repairs, replaces, or prints key material.
func Load(dir string) (*Authority, error) {
	root, err := privateDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	certificatePEM, err := readPEMFile(root, certificateFile, false)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readPEMFile(root, privateKeyFile, true)
	if err != nil {
		return nil, err
	}
	certificateBlock, err := onePEM(certificatePEM, "CERTIFICATE")
	if err != nil {
		return nil, errors.New("invalid Runner CA certificate")
	}
	keyBlock, err := onePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return nil, errors.New("invalid Runner CA private key")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return nil, errors.New("invalid Runner CA certificate")
	}
	keyValue, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("invalid Runner CA private key")
	}
	key, ok := keyValue.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("Runner CA must use a dedicated Ed25519 key")
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || !publicKey.Equal(key.Public()) {
		return nil, errors.New("Runner CA key does not match its certificate")
	}
	now := time.Now().UTC()
	if !certificate.IsCA || !certificate.BasicConstraintsValid || !certificate.MaxPathLenZero || certificate.MaxPathLen != 0 || certificate.Subject.CommonName != "Saillet Runner CA" || certificate.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(certificate.ExtKeyUsage) != 1 || certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(certificate.UnknownExtKeyUsage) != 0 || len(certificate.DNSNames)+len(certificate.IPAddresses)+len(certificate.EmailAddresses)+len(certificate.URIs) != 0 || len(certificate.UnhandledCriticalExtensions) != 0 || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) || certificate.CheckSignatureFrom(certificate) != nil || !bytes.Equal(certificate.RawIssuer, certificate.RawSubject) {
		return nil, errors.New("Runner CA certificate is expired, invalid, or not dedicated to Runner clients")
	}
	return &Authority{certificate: certificate, key: key, caPEM: append([]byte(nil), certificatePEM...)}, nil
}

func (a *Authority) CAPEM() []byte {
	if a == nil {
		return nil
	}
	return append([]byte(nil), a.caPEM...)
}

func validatePublicKey(key any) error {
	switch key := key.(type) {
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return nil
		}
	case *ecdsa.PublicKey:
		if key != nil && key.X != nil && key.Y != nil && (key.Curve == elliptic.P256() || key.Curve == elliptic.P384()) && key.Curve.IsOnCurve(key.X, key.Y) {
			return nil
		}
	case *rsa.PublicKey:
		if key != nil && key.N != nil && key.N.Sign() > 0 && key.N.BitLen() >= 3072 && key.N.BitLen() <= 8192 && key.E >= 65537 && key.E&1 == 1 {
			return nil
		}
	}
	return errors.New("Runner CSR requires Ed25519, P-256/P-384, or RSA 3072–8192 public key")
}

// ParseCSR validates proof of possession and returns canonical key and CSR hashes.
// Requested extensions are rejected rather than inheriting arbitrary roles/SANs.
func ParseCSR(csrPEM []byte) (CSRInfo, error) {
	block, err := onePEM(csrPEM, "CERTIFICATE REQUEST")
	if err != nil {
		return CSRInfo{}, errors.New("invalid Runner CSR PEM")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil {
		return CSRInfo{}, errors.New("invalid Runner CSR or proof of key possession")
	}
	if len(request.Extensions) != 0 || len(request.ExtraExtensions) != 0 || len(request.DNSNames)+len(request.IPAddresses)+len(request.EmailAddresses)+len(request.URIs) != 0 {
		return CSRInfo{}, errors.New("Runner CSR must not request SANs or other extensions")
	}
	if err := validatePublicKey(request.PublicKey); err != nil {
		return CSRInfo{}, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(request.PublicKey)
	if err != nil {
		return CSRInfo{}, errors.New("invalid Runner public key")
	}
	keyHash := sha256.Sum256(publicDER)
	csrHash := sha256.Sum256(request.Raw)
	return CSRInfo{Request: request, Fingerprint: "sha256:" + hex.EncodeToString(keyHash[:]), Hash: hex.EncodeToString(csrHash[:])}, nil
}

func validRunnerID(id string) bool {
	return runnerIDPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

// Issue fixes the certificate purpose and identity independently of CSR subject.
// Caller supplies trusted database time, never a browser/Runner-provided clock.
func (a *Authority) Issue(csrPEM []byte, runnerID string, now time.Time) (Issued, error) {
	if a == nil || a.certificate == nil || a.key == nil {
		return Issued{}, errors.New("Runner CA is not configured")
	}
	if !validRunnerID(runnerID) {
		return Issued{}, errors.New("invalid Runner identity ID")
	}
	info, err := ParseCSR(csrPEM)
	if err != nil {
		return Issued{}, err
	}
	now = now.UTC().Truncate(time.Second)
	if now.Before(a.certificate.NotBefore) || !now.Before(a.certificate.NotAfter) {
		return Issued{}, errors.New("Runner CA is not valid at issuance time")
	}
	expires := now.Add(24 * time.Hour)
	if expires.After(a.certificate.NotAfter) {
		expires = a.certificate.NotAfter
	}
	notBefore := now.Add(-time.Minute)
	if notBefore.Before(a.certificate.NotBefore) {
		notBefore = a.certificate.NotBefore
	}
	serial, err := serialNumber()
	if err != nil {
		return Issued{}, errors.New("cannot generate Runner certificate serial")
	}
	identity := &url.URL{Scheme: "spiffe", Host: "saillet", Path: "/runner/" + runnerID}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: runnerID},
		NotBefore: notBefore, NotAfter: expires,
		BasicConstraintsValid: true, IsCA: false,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{identity},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, info.Request.PublicKey, a.key)
	if err != nil {
		return Issued{}, errors.New("cannot sign Runner certificate")
	}
	return Issued{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Serial:         serial.Text(16), Fingerprint: info.Fingerprint, CSRHash: info.Hash,
		NotBefore: notBefore, NotAfter: expires,
	}, nil
}

// Identity checks the exact Runner role encoding. It does NOT establish trust,
// time validity, current enrollment, certificate confirmation, or revocation;
// callers must verify those independently before authorizing any operation.
func Identity(certificate *x509.Certificate) (string, error) {
	if certificate == nil || certificate.SerialNumber == nil || certificate.SerialNumber.Sign() <= 0 || !validRunnerID(certificate.Subject.CommonName) || certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage != x509.KeyUsageDigitalSignature || len(certificate.ExtKeyUsage) != 1 || certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(certificate.UnknownExtKeyUsage) != 0 || len(certificate.UnhandledCriticalExtensions) != 0 || len(certificate.DNSNames)+len(certificate.EmailAddresses)+len(certificate.IPAddresses) != 0 || len(certificate.URIs) != 1 {
		return "", errors.New("certificate is not a Runner identity")
	}
	uri := certificate.URIs[0]
	if uri == nil || uri.Scheme != "spiffe" || uri.Host != "saillet" || uri.User != nil || uri.Opaque != "" || uri.RawQuery != "" || uri.Fragment != "" || uri.RawPath != "" || uri.Path != "/runner/"+certificate.Subject.CommonName || uri.String() != "spiffe://saillet/runner/"+certificate.Subject.CommonName {
		return "", errors.New("certificate is not a Runner identity")
	}
	if err := validatePublicKey(certificate.PublicKey); err != nil {
		return "", errors.New("certificate has an unsupported Runner public key")
	}
	return certificate.Subject.CommonName, nil
}
