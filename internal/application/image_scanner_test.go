package application

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"saillet/internal/domain"
)

func buildSyntheticTarLayer(t *testing.T, files map[string]string, compressed bool) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	var gz *gzip.Writer
	var tw *tar.Writer
	if compressed {
		gz = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gz)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:    name,
			Mode:    0644,
			Size:    int64(len(content)),
			ModTime: time.Unix(1700000000, 0),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b := buf.Bytes()
	sum := sha256.Sum256(b)
	return b, "sha256:" + hex.EncodeToString(sum[:])
}

func startFakeZotServer(t *testing.T, fullPath, tag string) (*httptest.Server, string) {
	t.Helper()
	layer1, l1Digest := buildSyntheticTarLayer(t, map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.13.5\nPRETTY_NAME=\"Alpine Linux v3.13\"\n",
		"lib/apk/db/installed": strings.Join([]string{
			"P:musl", "V:1.2.2-r1", "",
			"P:libssl1.1", "V:1.1.1k-r0", "",
			"P:apk-tools", "V:2.12.5-r0", "",
			"P:busybox", "V:1.32.1-r5", "",
		}, "\n") + "\n",
		"usr/lib/jvm/java-1.8-openjdk/release": "JAVA_VERSION=\"1.8.0_275\"\n",
		"app/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
		"app/package.json":  "{\"name\":\"web-ui\",\"version\":\"1.0.0\"}",
		"app/app.dist-info/METADATA": "Name: urllib3\nVersion: 1.26.4\n",
	}, true)

	cfgBytes, _ := json.Marshal(map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"created":      "2026-11-27T05:50:00Z",
		"config": map[string]any{
			"Env": []string{
				"JAVA_VERSION=1.8.0_275",
				"DB_PASSWORD=super-secret-db-pass",
			},
			"Entrypoint":   []string{"java", "-jar", "/app/app.jar"},
			"WorkingDir":   "/app",
			"ExposedPorts": map[string]any{"8080/tcp": map[string]any{}},
		},
	})
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	manifestBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    cfgDigest,
			"size":      len(cfgBytes),
		},
		"layers": []map[string]any{{
			"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
			"digest":    l1Digest,
			"size":      len(layer1),
		}},
	})
	manSum := sha256.Sum256(manifestBytes)
	manDigest := "sha256:" + hex.EncodeToString(manSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/v2/" + fullPath
		switch r.URL.Path {
		case prefix + "/manifests/" + tag, prefix + "/manifests/" + manDigest:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", manDigest)
			if r.Method == http.MethodHead || r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write(manifestBytes)
		case prefix + "/blobs/" + cfgDigest:
			_, _ = w.Write(cfgBytes)
		case prefix + "/blobs/" + l1Digest:
			_, _ = w.Write(layer1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, manDigest
}

func TestInspectExportScanAndBilingualPDF(t *testing.T) {
	fullPath := "java-demo/java-web"
	tag := "v1.0.0"
	srv, digest := startFakeZotServer(t, fullPath, tag)
	client := srv.Client()
	ctx := context.Background()

	// 1. Inspect image & verify secret redaction in Env.
	inspect, err := InspectUpstreamImage(ctx, client, srv.URL, fullPath, digest, tag)
	if err != nil {
		t.Fatalf("InspectUpstreamImage failed: %v", err)
	}
	if inspect.Digest != digest || len(inspect.Layers) != 1 || inspect.Architecture != "amd64" {
		t.Fatalf("unexpected inspect output: %+v", inspect)
	}
	envJoined := strings.Join(inspect.Env, "\n")
	if strings.Contains(envJoined, "super-secret-db-pass") || !strings.Contains(envJoined, "DB_PASSWORD=***REDACTED***") {
		t.Fatalf("expected DB_PASSWORD redacted in env, got %+v", inspect.Env)
	}

	// 2. Export docker-load compatible tar archive & inspect tar entries.
	var tarBuf bytes.Buffer
	if err := ExportUpstreamImageTar(ctx, client, srv.URL, fullPath, tag, digest, &tarBuf); err != nil {
		t.Fatalf("ExportUpstreamImageTar failed: %v", err)
	}
	tr := tar.NewReader(&tarBuf)
	seen := map[string]bool{}
	var manifestRaw []byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("reading exported tar failed: %v", err)
		}
		seen[hdr.Name] = true
		if hdr.Name == "manifest.json" {
			manifestRaw, _ = io.ReadAll(tr)
		}
	}
	if !seen["manifest.json"] || !strings.Contains(string(manifestRaw), fullPath+":"+tag) {
		t.Fatalf("exported tar missing valid docker manifest.json: seen=%v raw=%s", seen, string(manifestRaw))
	}

	// 3. Offline CVE scan detects Alpine, OpenJDK, and Log4j vulnerabilities linking to cve.org.
	summary, status, crit, high, med, low, err := ScanUpstreamImage(ctx, client, srv.URL, fullPath, tag, digest, "offline_builtin")
	if err != nil {
		t.Fatalf("ScanUpstreamImage failed: %v", err)
	}
	if status != "failed" || crit == 0 || high == 0 || summary.PackageCount < 6 {
		t.Fatalf("expected critical+high CVEs and >=6 packages, got status=%s c=%d h=%d m=%d l=%d pkgs=%d",
			status, crit, high, med, low, summary.PackageCount)
	}
	foundLog4Shell := false
	for _, v := range summary.Vulnerabilities {
		if v.CVEID == "CVE-2021-44228" && v.CVEURL == "https://www.cve.org/CVERecord?id=CVE-2021-44228" {
			foundLog4Shell = true
		}
	}
	if !foundLog4Shell {
		t.Fatalf("expected CVE-2021-44228 with cve.org link in %+v", summary.Vulnerabilities)
	}

	// 4. Generate valid bilingual PDFs in both zh-CN and en-US.
	sumBytes, _ := json.Marshal(summary)
	rep := domain.ScanReport{
		ID:              "scan-test-1234",
		ProjectID:       "proj-1",
		RepositoryID:    "repo-1",
		Digest:          digest,
		Architecture:    "amd64",
		ScannerVersion:  ScannerEngineName,
		VulnDBUpdatedAt: time.Now().UTC(),
		Status:          status,
		CriticalCount:   crit,
		HighCount:       high,
		MediumCount:     med,
		LowCount:        low,
		SummaryJSON:     string(sumBytes),
		ScannedAt:       time.Now().UTC(),
	}
	zhPDF := GenerateScanReportPDF(rep, summary, fullPath, "zh-CN")
	enPDF := GenerateScanReportPDF(rep, summary, fullPath, "en-US")
	for label, pdf := range map[string][]byte{"zh-CN": zhPDF, "en-US": enPDF} {
		s := string(pdf)
		if !strings.HasPrefix(s, "%PDF-1.4") || !strings.Contains(s, "%%EOF") || !strings.Contains(s, "https://www.cve.org/CVERecord?id=CVE-2021-44228") {
			t.Fatalf("invalid %s PDF output (len=%d)", label, len(pdf))
		}
	}
	if !strings.Contains(string(zhPDF), "/UniGB-UTF16-H") {
		t.Fatalf("expected Chinese CIDFont UniGB-UTF16-H in zh-CN PDF")
	}
}
