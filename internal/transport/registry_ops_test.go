package transport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"saillet/internal/domain"
)

func pushTestLayerBlob(t *testing.T, mockZot *mockZotRegistry, repoFullPath string, files map[string]string) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	data := buf.Bytes()
	sum := sha256.Sum256(data)
	dg := "sha256:" + hex.EncodeToString(sum[:])
	mockZot.mu.Lock()
	mockZot.blobs[dg] = data
	mockZot.mu.Unlock()
	return dg, data
}

func TestRegistryOpsEditDeleteInspectExportScanPDFAndWorkspaceCRUD(t *testing.T) {
	mockZot := newMockZotRegistry(t)
	h := setupRegistryHarness(t, mockZot.server.URL, mockZot.server.Client())

	// Enable pipeline + release routes on the same test engine for end-to-end CRUD checks.
	if ginEngine, ok := h.handler.(*gin.Engine); ok {
		auth := ginEngine.Group("/api/v1")
		auth.Use(h.api.origin, h.api.session)
		auth.GET("/projects/:id/repositories", h.api.repositories)
		auth.POST("/projects/:id/repositories", h.api.createRepository)
		h.api.registerPipelineRoutes(auth)
		h.api.registerPipelineExecutionRoutes(auth)
		h.api.registerReleaseRoutes(auth)
	}

	// 1. Create project + OCI repo + Git repo.
	st, out := h.apiCall("POST", "/api/v1/projects", map[string]any{
		"name": "JavaOps", "slug": "javaops", "description": "ops demo",
	}, "test-proj-001")
	if st != 201 {
		t.Fatalf("create project: %d %v", st, out)
	}
	projID := out["data"].(map[string]any)["id"].(string)

	st, out = h.apiCall("POST", "/api/v1/projects/"+projID+"/registry/repositories", map[string]any{
		"name": "java-svc", "visibility": "private", "description": "initial desc",
	}, "test-reg-create-1")
	if st != 201 {
		t.Fatalf("create registry repo: %d %v", st, out)
	}
	repoID := out["data"].(map[string]any)["id"].(string)
	if out["data"].(map[string]any)["description"] != "initial desc" {
		t.Fatalf("expected repo description stored: %v", out)
	}

	// Edit repository visibility & description.
	st, out = h.apiCall("PATCH", "/api/v1/registry/repositories/"+repoID, map[string]any{
		"visibility": "public", "description": "updated java service repo",
	}, "test-reg-patch-1")
	if st != 200 || out["data"].(map[string]any)["visibility"] != "public" || out["data"].(map[string]any)["description"] != "updated java service repo" {
		t.Fatalf("patch repo failed: %d %v", st, out)
	}

	// Populate upstream mock Zot + Saillet ledger for javaops/java-svc:v1.0.0.
	layerDigest, layerBytes := pushTestLayerBlob(t, mockZot, "javaops/java-svc", map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.13.5\n",
		"lib/apk/db/installed": "P:libssl1.1\nV:1.1.1k-r0\n\nP:apk-tools\nV:2.12.5-r0\n\n",
		"app/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
	})
	cfgBytes, _ := json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux",
		"config": map[string]any{"Env": []string{"JAVA_VERSION=1.8.0_275", "API_SECRET=hide-me"}, "WorkingDir": "/app"},
	})
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])
	mockZot.mu.Lock()
	mockZot.blobs[cfgDigest] = cfgBytes
	mockZot.mu.Unlock()

	manBytes, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfgBytes)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layerDigest, "size": len(layerBytes)}},
	})
	manSum := sha256.Sum256(manBytes)
	manDigest := "sha256:" + hex.EncodeToString(manSum[:])
	mockZot.mu.Lock()
	mockZot.manifests["javaops/java-svc:v1.0.0"] = mockManifest{body: manBytes, contentType: "application/vnd.oci.image.manifest.v1+json", digest: manDigest}
	mockZot.manifests["javaops/java-svc:"+manDigest] = mockManifest{body: manBytes, contentType: "application/vnd.oci.image.manifest.v1+json", digest: manDigest}
	mockZot.mu.Unlock()

	now := time.Now().UTC()
	for _, obj := range []domain.OCIObject{
		{Digest: manDigest, MediaType: "application/vnd.oci.image.manifest.v1+json", SizeBytes: int64(len(manBytes)), Kind: "manifest", CreatedAt: now},
		{Digest: cfgDigest, MediaType: "application/vnd.oci.image.config.v1+json", SizeBytes: int64(len(cfgBytes)), Kind: "config", CreatedAt: now},
		{Digest: layerDigest, MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", SizeBytes: int64(len(layerBytes)), Kind: "layer", CreatedAt: now},
	} {
		_ = h.db.Create(&obj).Error
	}
	_ = h.db.Create(&domain.OCIEdge{ParentDigest: manDigest, ChildDigest: layerDigest, Ordinal: 0}).Error
	_ = h.db.Create(&domain.OCITag{ID: uuid.NewString(), RepositoryID: repoID, Tag: "v1.0.0", Digest: manDigest, UpdatedBy: h.admin.ID, UpdatedAt: now}).Error
	_ = h.db.Create(&domain.ProjectObjectRef{ProjectID: projID, Digest: manDigest, SizeBytes: int64(len(manBytes)), RefCount: 1}).Error
	_ = h.db.Create(&domain.ProjectObjectRef{ProjectID: projID, Digest: layerDigest, SizeBytes: int64(len(layerBytes)), RefCount: 1}).Error

	// 2. Inspect image metadata & verify secret redaction.
	st, out = h.apiCall("GET", "/api/v1/registry/repositories/"+repoID+"/images/v1.0.0/inspect", nil, "")
	if st != 200 {
		t.Fatalf("inspect image failed: %d %v", st, out)
	}
	inspect := out["data"].(map[string]any)["inspect"].(map[string]any)
	if inspect["digest"] != manDigest || len(inspect["layers"].([]any)) != 1 {
		t.Fatalf("unexpected inspect payload: %v", inspect)
	}
	envJSON, _ := json.Marshal(inspect["env"])
	if strings.Contains(string(envJSON), "hide-me") {
		t.Fatalf("secret leaked in inspect env: %s", string(envJSON))
	}

	// 3. Export docker load .tar download.
	req := httptest.NewRequest("GET", "/api/v1/registry/repositories/"+repoID+"/images/v1.0.0/export", nil)
	for _, c := range h.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "java-svc-v1.0.0.tar") {
		t.Fatalf("export image tar failed: %d hdr=%v", w.Code, w.Header())
	}
	tr := tar.NewReader(bytes.NewReader(w.Body.Bytes()))
	foundDockerManifest := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar corrupt: %v", err)
		}
		if hdr.Name == "manifest.json" {
			foundDockerManifest = true
		}
	}
	if !foundDockerManifest {
		t.Fatalf("exported tar missing manifest.json")
	}

	// 4. Standalone image security scan & bilingual PDF reports.
	st, out = h.apiCall("POST", "/api/v1/projects/"+projID+"/registry/scans/run", map[string]any{
		"repository_id": repoID, "tag": "v1.0.0", "source_mode": "offline_builtin",
	}, "scan-run-1")
	if st != 201 {
		t.Fatalf("standalone scan run failed: %d %v", st, out)
	}
	scanData := out["data"].(map[string]any)
	scanID := scanData["id"].(string)
	if scanData["status"] != "failed" || int(scanData["critical_count"].(float64)) == 0 {
		t.Fatalf("expected failed scan with critical findings, got %v", scanData)
	}

	for _, lang := range []string{"zh-CN", "en-US"} {
		pdfReq := httptest.NewRequest("GET", "/api/v1/registry/scans/"+scanID+"/report.pdf?lang="+lang, nil)
		for _, c := range h.cookies {
			pdfReq.AddCookie(c)
		}
		pw := httptest.NewRecorder()
		h.handler.ServeHTTP(pw, pdfReq)
		if pw.Code != 200 || pw.Header().Get("Content-Type") != "application/pdf" || !strings.HasPrefix(pw.Body.String(), "%PDF-1.4") {
			t.Fatalf("PDF export failed for %s: code=%d ct=%s", lang, pw.Code, pw.Header().Get("Content-Type"))
		}
	}

	// 5. Pin protection blocks repository delete, then releasing pin allows deletion.
	st, pinOut := h.apiCall("POST", "/api/v1/projects/"+projID+"/registry/pins", map[string]any{
		"repository_id": repoID, "digest": manDigest, "pin_tag": "prod-lock", "reason": "keep", "source_kind": "manual",
	}, "pin-lock-1")
	if st != 201 {
		t.Fatalf("create pin failed: %d %v", st, pinOut)
	}
	pinID := pinOut["data"].(map[string]any)["id"].(string)

	st, _ = h.apiCall("DELETE", "/api/v1/registry/repositories/"+repoID, nil, "repo-del-blocked")
	if st != 409 {
		t.Fatalf("expected 409 PIN_PROTECTED deleting pinned repo, got %d", st)
	}
	st, _ = h.apiCall("DELETE", "/api/v1/registry/pins/"+pinID, nil, "pin-rel-1")
	if st != 200 {
		t.Fatalf("release pin failed: %d", st)
	}

	// 6. Test Application create with default repo/tag + PATCH + DELETE, and Pipeline inline Dockerfile + DELETE.
	st, appOut := h.apiCall("POST", "/api/v1/projects/"+projID+"/applications", map[string]any{
		"name": "Java Web", "slug": "java-web", "default_registry_repository_id": repoID, "default_image_tag": "v1.0.0",
	}, "test-app-cr-1")
	if st != 201 || appOut["data"].(map[string]any)["default_image_tag"] != "v1.0.0" {
		t.Fatalf("create app with default image failed: %d %v", st, appOut)
	}
	appID := appOut["data"].(map[string]any)["id"].(string)

	st, appPat := h.apiCall("PATCH", "/api/v1/applications/"+appID, map[string]any{
		"name": "Java Web Pro", "default_image_tag": "v1.0.1",
	}, "test-app-up-1")
	if st != 200 || appPat["data"].(map[string]any)["name"] != "Java Web Pro" {
		t.Fatalf("patch app failed: %d %v", st, appPat)
	}
	st, _ = h.apiCall("DELETE", "/api/v1/applications/"+appID, nil, "test-app-del-1")
	if st != 200 {
		t.Fatalf("delete app failed: %d", st)
	}

	// Inline Dockerfile pipeline v2 + delete pipeline.
	gitRepoID := uuid.NewString()
	if err := h.db.Create(&domain.GitRepository{
		ID: gitRepoID, ProjectID: projID, Name: "java-web", Provider: "internal",
		Visibility: "private", Status: "ready", DefaultBranch: "main", CreatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed git repo failed: %v", err)
	}
	var gitRepo domain.GitRepository
	if err := h.db.Where("id = ?", gitRepoID).First(&gitRepo).Error; err != nil {
		t.Fatalf("load git repo failed: %v", err)
	}

	st, pipeOut := h.apiCall("POST", "/api/v1/projects/"+projID+"/pipelines/v2", map[string]any{
		"name": "inline-java-ci", "repository_id": gitRepo.ID,
		"definition": map[string]any{
			"schema_version": 2,
			"steps": []map[string]any{
				{"id": "checkout", "type": "checkout", "depends_on": []string{}},
				{"id": "build", "type": "build", "depends_on": []string{"checkout"}, "dockerfile_content": "FROM eclipse-temurin:21-jre-alpine\nCOPY target/*.jar /app.jar\n"},
				{"id": "push", "type": "push", "depends_on": []string{"build"}},
			},
		},
	}, "pipe-inline-1")
	if st != 201 {
		t.Fatalf("create inline dockerfile pipeline failed: %d %v", st, pipeOut)
	}
	pipeID := pipeOut["data"].(map[string]any)["pipeline"].(map[string]any)["id"].(string)
	st, _ = h.apiCall("DELETE", "/api/v1/pipelines/"+pipeID, nil, "pipe-del-1")
	if st != 200 {
		t.Fatalf("delete pipeline failed: %d", st)
	}

	// Delete repository after unpinning.
	st, _ = h.apiCall("DELETE", "/api/v1/registry/repositories/"+repoID, nil, "repo-del-ok")
	if st != 200 {
		t.Fatalf("delete unpinned repo failed: %d", st)
	}
}
