// Disposable TLS fixtures for compiled-binary integration tests. Not a Runner.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func write(directory, name, kind string, data []byte) {
	if err := os.WriteFile(filepath.Join(directory, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
		panic(err)
	}
}
func main() {
	if len(os.Args) != 2 {
		panic("usage: runner_fixture temporary-directory")
	}
	directory := os.Args[1]
	if err := os.MkdirAll(directory, 0700); err != nil {
		panic(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Saillet isolated TLS fixture CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour), BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		panic(err)
	}
	write(directory, "server-ca.pem", "CERTIFICATE", caDER)
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	serverPublic, serverPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, serverPublic, private)
	if err != nil {
		panic(err)
	}
	write(directory, "server.pem", "CERTIFICATE", der)
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverPrivate)
	if err != nil {
		panic(err)
	}
	write(directory, "server-key.pem", "PRIVATE KEY", keyDER)
	fingerprints := map[string]string{}
	for _, name := range []string{"client", "other"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		write(directory, name+"-key.pem", "PRIVATE KEY", keyDER)
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "untrusted CSR name"}}, key)
		if err != nil {
			panic(err)
		}
		write(directory, name+".csr", "CERTIFICATE REQUEST", csr)
		encoded, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			panic(err)
		}
		hash := sha256.Sum256(encoded)
		fingerprints[name] = "sha256:" + hex.EncodeToString(hash[:])
	}
	raw, err := json.Marshal(fingerprints)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(raw))
}
