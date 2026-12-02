package application

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrUpstreamUnavailable = errors.New("oci registry upstream unavailable")

const (
	ScannerEngineName      = "saillet-cve-scanner/1.0"
	CVEOrgRecordBaseURL    = "https://www.cve.org/CVERecord?id="
	OSVQueryBatchURL       = "https://api.osv.dev/v1/querybatch"
	OSVVulnDetailBaseURL   = "https://api.osv.dev/v1/vulns/"
	maxManifestReadBytes   = 4 << 20
	maxLayerMetaEntryBytes = 2 << 20
)

var (
	secretEnvNamePattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|private|api_?key|credential|auth_?key|signing)`)
	jarMavenCoordPattern = regexp.MustCompile(`([A-Za-z0-9_.-]+)-(\d+(?:\.\d+)+(?:[.-][A-Za-z0-9]+)?)\.jar$`)
	cveIDPattern         = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
)

// ImageLayerInfo describes one immutable filesystem layer inside an OCI image.
type ImageLayerInfo struct {
	Digest    string `json:"digest"`
	MediaType string `json:"media_type"`
	SizeBytes int64  `json:"size_bytes"`
}

// ImageInspectResult holds resolved OCI manifest, config, env (secret-redacted), and layers.
type ImageInspectResult struct {
	RepositoryFullPath string            `json:"repository_full_path"`
	Tag                string            `json:"tag,omitempty"`
	Digest             string            `json:"digest"`
	MediaType          string            `json:"media_type"`
	Architecture       string            `json:"architecture"`
	OS                 string            `json:"os"`
	Variant            string            `json:"variant,omitempty"`
	Created            string            `json:"created,omitempty"`
	Author             string            `json:"author,omitempty"`
	Entrypoint         []string          `json:"entrypoint,omitempty"`
	Cmd                []string          `json:"cmd,omitempty"`
	WorkingDir         string            `json:"working_dir,omitempty"`
	ExposedPorts       []string          `json:"exposed_ports,omitempty"`
	Env                []string          `json:"env,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
	TotalSizeBytes     int64             `json:"total_size_bytes"`
	Layers             []ImageLayerInfo  `json:"layers"`
}

// ImagePackage records a software package extracted from an image filesystem layer.
type ImagePackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	PURL      string `json:"purl,omitempty"`
	Location  string `json:"location,omitempty"`
}

// ImageVulnerability records a matched CVE/OSV finding with bilingual title & remediation.
type ImageVulnerability struct {
	CVEID            string  `json:"cve_id"`
	OSVID            string  `json:"osv_id,omitempty"`
	CVEURL           string  `json:"cve_url"`
	Severity         string  `json:"severity"`
	CVSSScore        float64 `json:"cvss_score,omitempty"`
	PackageName      string  `json:"package_name"`
	Ecosystem        string  `json:"ecosystem"`
	InstalledVersion string  `json:"installed_version"`
	FixedVersion     string  `json:"fixed_version,omitempty"`
	TitleZH          string  `json:"title_zh"`
	TitleEN          string  `json:"title_en"`
	RemediationZH    string  `json:"remediation_zh"`
	RemediationEN    string  `json:"remediation_en"`
}

// ImageScanSummary stores structured findings JSON inside domain.ScanReport.SummaryJSON.
type ImageScanSummary struct {
	Engine           string               `json:"engine"`
	IntelSource      string               `json:"intel_source"`
	OnlineOSVQueried bool                 `json:"online_osv_queried"`
	OSDistro         string               `json:"os_distro,omitempty"`
	ImageRef         string               `json:"image_ref"`
	Tag              string               `json:"tag,omitempty"`
	Digest           string               `json:"digest"`
	Architecture     string               `json:"architecture"`
	LayerCount       int                  `json:"layer_count"`
	PackageCount     int                  `json:"package_count"`
	PackagesSample   []ImagePackage       `json:"packages_sample,omitempty"`
	Vulnerabilities  []ImageVulnerability `json:"vulnerabilities"`
	ScannedAt        time.Time            `json:"scanned_at"`
}

type ociManifestDescriptor struct {
	MediaType string            `json:"mediaType"`
	Digest    string            `json:"digest"`
	Size      int64             `json:"size"`
	Platform  map[string]string `json:"platform,omitempty"`
}

type ociImageManifestPayload struct {
	SchemaVersion int                     `json:"schemaVersion"`
	MediaType     string                  `json:"mediaType"`
	Config        ociManifestDescriptor   `json:"config"`
	Layers        []ociManifestDescriptor `json:"layers"`
	Manifests     []ociManifestDescriptor `json:"manifests"`
}

type ociImageConfigPayload struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant"`
	Author       string `json:"author"`
	Created      string `json:"created"`
	Config       struct {
		Env          []string            `json:"Env"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		WorkingDir   string              `json:"WorkingDir"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"config"`
}

type resolvedUpstreamImage struct {
	Digest       string
	Manifest     ociImageManifestPayload
	ConfigDigest string
	ConfigBytes  []byte
	Config       ociImageConfigPayload
}

func manifestAcceptHeader() string {
	return strings.Join([]string{
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/json",
	}, ", ")
}

func fetchUpstreamManifestAndConfig(ctx context.Context, client *http.Client, upstreamURL, fullPath, ref string) (*resolvedUpstreamImage, error) {
	if strings.TrimSpace(upstreamURL) == "" {
		return nil, regErr(ErrUpstreamUnavailable, "REGISTRY_UNAVAILABLE", "OCI registry upstream is not configured")
	}
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(upstreamURL), "/")

	fetchManifest := func(targetRef string) (string, string, ociImageManifestPayload, error) {
		endpoint := fmt.Sprintf("%s/v2/%s/manifests/%s", base, fullPath, url.PathEscape(targetRef))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", "", ociImageManifestPayload{}, err
		}
		req.Header.Set("Accept", manifestAcceptHeader())
		resp, err := client.Do(req)
		if err != nil {
			return "", "", ociImageManifestPayload{}, regErr(ErrUpstreamUnavailable, "UPSTREAM_UNAVAILABLE", fmt.Sprintf("failed reaching OCI upstream: %v", err))
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestReadBytes+1))
		if err != nil {
			return "", "", ociImageManifestPayload{}, err
		}
		if resp.StatusCode == http.StatusNotFound {
			return "", "", ociImageManifestPayload{}, regErr(ErrTagNotFound, "MANIFEST_UNKNOWN", "image manifest not found in registry")
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", "", ociImageManifestPayload{}, regErr(ErrUpstreamUnavailable, "UPSTREAM_ERROR", fmt.Sprintf("registry upstream returned HTTP %d", resp.StatusCode))
		}
		if int64(len(body)) > maxManifestReadBytes {
			return "", "", ociImageManifestPayload{}, regErr(ErrInvalidManifest, "MANIFEST_TOO_LARGE", "manifest exceeds 4 MiB limit")
		}
		var m ociImageManifestPayload
		if err := json.Unmarshal(body, &m); err != nil {
			return "", "", ociImageManifestPayload{}, regErr(ErrInvalidManifest, "MANIFEST_INVALID", "invalid manifest payload")
		}
		digest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
		if !IsValidOCIDigest(digest) {
			if IsValidOCIDigest(targetRef) {
				digest = targetRef
			} else {
				digest = "sha256:" + Hash(string(body))
			}
		}
		mediaType := m.MediaType
		if mediaType == "" {
			mediaType = resp.Header.Get("Content-Type")
		}
		m.MediaType = mediaType
		return digest, mediaType, m, nil
	}

	digest, _, manifest, err := fetchManifest(ref)
	if err != nil {
		return nil, err
	}
	// Resolve multi-arch index / manifest list to a concrete runnable image manifest.
	if len(manifest.Manifests) > 0 && manifest.Config.Digest == "" {
		chosen := manifest.Manifests[0]
		for _, item := range manifest.Manifests {
			arch := item.Platform["architecture"]
			osName := item.Platform["os"]
			if arch == "amd64" && (osName == "linux" || osName == "") {
				chosen = item
				break
			}
			if arch != "" && arch != "unknown" && chosen.Platform["architecture"] == "unknown" {
				chosen = item
			}
		}
		if IsValidOCIDigest(chosen.Digest) {
			d2, _, m2, e2 := fetchManifest(chosen.Digest)
			if e2 == nil {
				digest = d2
				manifest = m2
			}
		}
	}

	var cfgBytes []byte
	var cfgPayload ociImageConfigPayload
	if IsValidOCIDigest(manifest.Config.Digest) {
		cfgEndpoint := fmt.Sprintf("%s/v2/%s/blobs/%s", base, fullPath, manifest.Config.Digest)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfgEndpoint, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, regErr(ErrUpstreamUnavailable, "UPSTREAM_UNAVAILABLE", fmt.Sprintf("failed reading image config blob: %v", err))
		}
		cfgBytes, err = io.ReadAll(io.LimitReader(resp.Body, maxManifestReadBytes))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_ = json.Unmarshal(cfgBytes, &cfgPayload)
		}
	}

	return &resolvedUpstreamImage{
		Digest:       digest,
		Manifest:     manifest,
		ConfigDigest: manifest.Config.Digest,
		ConfigBytes:  cfgBytes,
		Config:       cfgPayload,
	}, nil
}

func redactEnvSlice(envs []string) []string {
	out := make([]string, 0, len(envs))
	for _, entry := range envs {
		key, val, hasEq := strings.Cut(entry, "=")
		if hasEq && secretEnvNamePattern.MatchString(key) {
			out = append(out, key+"=***REDACTED***")
			continue
		}
		if hasEq && (strings.HasPrefix(val, "slt_") || strings.Contains(strings.ToLower(val), "bearer ")) {
			out = append(out, key+"=***REDACTED***")
			continue
		}
		out = append(out, entry)
	}
	return out
}

// InspectUpstreamImage resolves image manifest, runtime config, redacted env vars, and layer breakdown from Zot.
func InspectUpstreamImage(ctx context.Context, client *http.Client, upstreamURL, fullPath, ref, tagLabel string) (*ImageInspectResult, error) {
	resolved, err := fetchUpstreamManifestAndConfig(ctx, client, upstreamURL, fullPath, ref)
	if err != nil {
		return nil, err
	}
	layers := make([]ImageLayerInfo, 0, len(resolved.Manifest.Layers))
	var totalBytes int64
	for _, l := range resolved.Manifest.Layers {
		layers = append(layers, ImageLayerInfo{
			Digest:    l.Digest,
			MediaType: l.MediaType,
			SizeBytes: l.Size,
		})
		totalBytes += l.Size
	}
	totalBytes += resolved.Manifest.Config.Size

	ports := make([]string, 0, len(resolved.Config.Config.ExposedPorts))
	for p := range resolved.Config.Config.ExposedPorts {
		ports = append(ports, p)
	}
	sort.Strings(ports)

	arch := resolved.Config.Architecture
	if arch == "" {
		arch = "amd64"
	}
	osName := resolved.Config.OS
	if osName == "" {
		osName = "linux"
	}

	return &ImageInspectResult{
		RepositoryFullPath: fullPath,
		Tag:                tagLabel,
		Digest:             resolved.Digest,
		MediaType:          resolved.Manifest.MediaType,
		Architecture:       arch,
		OS:                 osName,
		Variant:            resolved.Config.Variant,
		Created:            resolved.Config.Created,
		Author:             resolved.Config.Author,
		Entrypoint:         resolved.Config.Config.Entrypoint,
		Cmd:                resolved.Config.Config.Cmd,
		WorkingDir:         resolved.Config.Config.WorkingDir,
		ExposedPorts:       ports,
		Env:                redactEnvSlice(resolved.Config.Config.Env),
		Labels:             resolved.Config.Config.Labels,
		TotalSizeBytes:     totalBytes,
		Layers:             layers,
	}, nil
}

// ExportUpstreamImageTar streams a docker-load-compatible .tar archive for fullPath@ref into w.
func ExportUpstreamImageTar(ctx context.Context, client *http.Client, upstreamURL, fullPath, tagLabel, ref string, w io.Writer) error {
	resolved, err := fetchUpstreamManifestAndConfig(ctx, client, upstreamURL, fullPath, ref)
	if err != nil {
		return err
	}
	if len(resolved.ConfigBytes) == 0 {
		return regErr(ErrInvalidManifest, "CONFIG_MISSING", "image config blob is missing")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	base := strings.TrimRight(strings.TrimSpace(upstreamURL), "/")
	now := time.Now().UTC()

	tw := tar.NewWriter(w)
	defer tw.Close()

	cfgHex := strings.TrimPrefix(resolved.ConfigDigest, "sha256:")
	if cfgHex == "" {
		cfgHex = Hash(string(resolved.ConfigBytes))
	}
	cfgRelPath := "blobs/" + cfgHex + ".json"
	if err := tw.WriteHeader(&tar.Header{
		Name:    cfgRelPath,
		Mode:    0644,
		Size:    int64(len(resolved.ConfigBytes)),
		ModTime: now,
	}); err != nil {
		return err
	}
	if _, err := tw.Write(resolved.ConfigBytes); err != nil {
		return err
	}

	layerPaths := make([]string, 0, len(resolved.Manifest.Layers))
	for _, layer := range resolved.Manifest.Layers {
		if !IsValidOCIDigest(layer.Digest) {
			continue
		}
		tmpF, err := os.CreateTemp("", "saillet-oci-layer-*")
		if err != nil {
			return err
		}
		tmpPath := tmpF.Name()
		endpoint := fmt.Sprintf("%s/v2/%s/blobs/%s", base, fullPath, layer.Digest)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return regErr(ErrUpstreamUnavailable, "UPSTREAM_UNAVAILABLE", fmt.Sprintf("failed streaming layer %s: %v", layer.Digest, err))
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return regErr(ErrUpstreamUnavailable, "UPSTREAM_ERROR", fmt.Sprintf("layer blob returned HTTP %d", resp.StatusCode))
		}
		copied, copyErr := io.Copy(tmpF, resp.Body)
		_ = resp.Body.Close()
		if copyErr != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return copyErr
		}
		if _, err := tmpF.Seek(0, io.SeekStart); err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return err
		}

		layerHex := strings.TrimPrefix(layer.Digest, "sha256:")
		layerRel := fmt.Sprintf("blobs/%s/layer.tar", layerHex)
		if err := tw.WriteHeader(&tar.Header{
			Name:    layerRel,
			Mode:    0644,
			Size:    copied,
			ModTime: now,
		}); err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		_, err = io.Copy(tw, tmpF)
		_ = tmpF.Close()
		_ = os.Remove(tmpPath)
		if err != nil {
			return err
		}
		layerPaths = append(layerPaths, layerRel)
	}

	repoTag := fullPath + ":latest"
	if tagLabel != "" {
		repoTag = fullPath + ":" + tagLabel
	}
	dockerManifest, err := json.Marshal([]map[string]any{{
		"Config":   cfgRelPath,
		"RepoTags": []string{repoTag},
		"Layers":   layerPaths,
	}})
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    "manifest.json",
		Mode:    0644,
		Size:    int64(len(dockerManifest)),
		ModTime: now,
	}); err != nil {
		return err
	}
	_, err = tw.Write(dockerManifest)
	return err
}

// DeleteUpstreamManifest best-effort removes an image manifest tag/digest from Zot.
func DeleteUpstreamManifest(ctx context.Context, client *http.Client, upstreamURL, fullPath, ref string) error {
	if strings.TrimSpace(upstreamURL) == "" || strings.TrimSpace(ref) == "" {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(upstreamURL), "/")
	targetDigest := ref
	if !IsValidOCIDigest(ref) {
		endpoint := fmt.Sprintf("%s/v2/%s/manifests/%s", base, fullPath, url.PathEscape(ref))
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", manifestAcceptHeader())
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil
		}
		if d := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest")); IsValidOCIDigest(d) {
			targetDigest = d
		}
	}
	delURL := fmt.Sprintf("%s/v2/%s/manifests/%s", base, fullPath, url.PathEscape(targetDigest))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// ScanUpstreamImage extracts packages from all image layers in Zot, optionally queries
// OSV.dev (mapped to https://www.cve.org/CVERecord?id=...), merges curated offline CVEs,
// and returns an ImageScanSummary alongside severity counts and pass/fail status.
func ScanUpstreamImage(ctx context.Context, client *http.Client, upstreamURL, fullPath, tagLabel, digest, sourceMode string) (*ImageScanSummary, string, int, int, int, int, error) {
	ref := digest
	if ref == "" {
		ref = tagLabel
	}
	resolved, err := fetchUpstreamManifestAndConfig(ctx, client, upstreamURL, fullPath, ref)
	if err != nil {
		return nil, "error", 0, 0, 0, 0, err
	}
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(upstreamURL), "/")

	pkgMap := map[string]ImagePackage{}
	osDistro := ""
	addPkg := func(p ImagePackage) {
		p.Name = strings.TrimSpace(p.Name)
		p.Version = strings.TrimSpace(p.Version)
		if p.Name == "" || p.Version == "" {
			return
		}
		key := p.Ecosystem + "|" + strings.ToLower(p.Name) + "|" + p.Version
		if _, exists := pkgMap[key]; !exists {
			pkgMap[key] = p
		}
	}

	// Detect runtime versions declared via container ENV (e.g. JAVA_VERSION, NODE_VERSION).
	for _, envEntry := range resolved.Config.Config.Env {
		k, v, ok := strings.Cut(envEntry, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "JAVA_VERSION":
			addPkg(ImagePackage{Name: "openjdk", Version: v, Ecosystem: "Java", Location: "ENV JAVA_VERSION"})
		case "NODE_VERSION":
			addPkg(ImagePackage{Name: "node", Version: v, Ecosystem: "NodeJS", Location: "ENV NODE_VERSION"})
		case "PYTHON_VERSION":
			addPkg(ImagePackage{Name: "python", Version: v, Ecosystem: "Python", Location: "ENV PYTHON_VERSION"})
		case "GOLANG_VERSION":
			addPkg(ImagePackage{Name: "go", Version: v, Ecosystem: "Go", Location: "ENV GOLANG_VERSION"})
		}
	}

	for _, layer := range resolved.Manifest.Layers {
		if !IsValidOCIDigest(layer.Digest) {
			continue
		}
		endpoint := fmt.Sprintf("%s/v2/%s/blobs/%s", base, fullPath, layer.Digest)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			foundOS := extractPackagesFromLayerStream(resp.Body, addPkg)
			if foundOS != "" {
				osDistro = foundOS
			}
		}
		_ = resp.Body.Close()
	}

	pkgs := make([]ImagePackage, 0, len(pkgMap))
	for _, p := range pkgMap {
		pkgs = append(pkgs, p)
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})

	osvEco := mapDistroToOSVEcosystem(osDistro)
	vulnByKey := map[string]ImageVulnerability{}
	addVuln := func(v ImageVulnerability) {
		if v.CVEID == "" && v.OSVID != "" {
			v.CVEID = v.OSVID
		}
		if v.CVEURL == "" {
			if cve := cveIDPattern.FindString(v.CVEID); cve != "" {
				v.CVEURL = CVEOrgRecordBaseURL + cve
			} else if v.OSVID != "" {
				v.CVEURL = "https://osv.dev/vulnerability/" + v.OSVID
			}
		}
		key := strings.ToUpper(v.CVEID) + "|" + strings.ToLower(v.PackageName)
		if prev, exists := vulnByKey[key]; exists {
			if severityRank(v.Severity) > severityRank(prev.Severity) || (prev.OSVID == "" && v.OSVID != "") {
				vulnByKey[key] = v
			}
			return
		}
		vulnByKey[key] = v
	}

	onlineQueried := false
	if sourceMode != "offline_builtin" && len(pkgs) > 0 {
		osvCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		osvVulns, queried := queryOSVForPackages(osvCtx, client, pkgs, osvEco)
		cancel()
		onlineQueried = queried
		for _, v := range osvVulns {
			addVuln(v)
		}
	}

	for _, v := range evaluateBuiltinAdvisories(pkgs, osDistro) {
		addVuln(v)
	}

	vulns := make([]ImageVulnerability, 0, len(vulnByKey))
	var crit, high, med, low int
	for _, v := range vulnByKey {
		switch v.Severity {
		case "CRITICAL":
			crit++
		case "HIGH":
			high++
		case "MEDIUM":
			med++
		default:
			v.Severity = "LOW"
			low++
		}
		vulns = append(vulns, v)
	}
	sort.Slice(vulns, func(i, j int) bool {
		ri, rj := severityRank(vulns[i].Severity), severityRank(vulns[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if vulns[i].PackageName != vulns[j].PackageName {
			return vulns[i].PackageName < vulns[j].PackageName
		}
		return vulns[i].CVEID < vulns[j].CVEID
	})

	sampleLimit := min(24, len(pkgs))
	intelSource := "builtin-cve-offline"
	if onlineQueried {
		intelSource = "osv.dev+cve.org+builtin"
	}
	status := "passed"
	if crit > 0 || high > 0 {
		status = "failed"
	}
	arch := resolved.Config.Architecture
	if arch == "" {
		arch = "amd64"
	}

	summary := &ImageScanSummary{
		Engine:           ScannerEngineName,
		IntelSource:      intelSource,
		OnlineOSVQueried: onlineQueried,
		OSDistro:         osDistro,
		ImageRef:         fullPath,
		Tag:              tagLabel,
		Digest:           resolved.Digest,
		Architecture:     arch,
		LayerCount:       len(resolved.Manifest.Layers),
		PackageCount:     len(pkgs),
		PackagesSample:   pkgs[:sampleLimit],
		Vulnerabilities:  vulns,
		ScannedAt:        time.Now().UTC(),
	}
	return summary, status, crit, high, med, low, nil
}

func extractPackagesFromLayerStream(r io.Reader, addPkg func(ImagePackage)) string {
	br := bufio.NewReaderSize(r, 32*1024)
	magic, _ := br.Peek(2)
	var tarStream io.Reader = br
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return ""
		}
		defer gz.Close()
		tarStream = gz
	}

	tr := tar.NewReader(tarStream)
	osDistro := ""
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		base := path.Base(clean)

		switch {
		case clean == "etc/os-release" || clean == "usr/lib/os-release":
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				if d := parseOSRelease(data); d != "" {
					osDistro = d
				}
			}
		case clean == "lib/apk/db/installed":
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parseAPKDB(data, addPkg)
			}
		case clean == "var/lib/dpkg/status" || strings.HasPrefix(clean, "var/lib/dpkg/status.d/"):
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parseDPKGStatus(data, addPkg)
			}
		case strings.HasPrefix(clean, "usr/lib/jvm/") && base == "release":
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parseJavaReleaseFile(clean, data, addPkg)
			}
		case strings.HasSuffix(clean, "/pom.properties") && strings.Contains(clean, "META-INF/maven/"):
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parseMavenPomProperties(clean, data, addPkg)
			}
		case base == "package.json" && !strings.Contains(clean, "/test/"):
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parseNodePackageJSON(clean, data, addPkg)
			}
		case base == "METADATA" && strings.Contains(clean, ".dist-info/"):
			if data, ok := readBoundedEntry(tr, hdr.Size); ok {
				parsePythonDistMetadata(clean, data, addPkg)
			}
		case strings.HasSuffix(strings.ToLower(base), ".jar"):
			if m := jarMavenCoordPattern.FindStringSubmatch(base); m != nil {
				addPkg(ImagePackage{Name: m[1], Version: m[2], Ecosystem: "Maven", Location: clean})
			}
		}
	}
	return osDistro
}

func readBoundedEntry(r io.Reader, size int64) (string, bool) {
	if size <= 0 || size > maxLayerMetaEntryBytes {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(r, maxLayerMetaEntryBytes))
	if err != nil || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func parseOSRelease(raw string) string {
	var id, versionID, pretty string
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			versionID = v
		case "PRETTY_NAME":
			pretty = v
		}
	}
	if id != "" && versionID != "" {
		return id + " " + versionID
	}
	return pretty
}

func parseAPKDB(raw string, addPkg func(ImagePackage)) {
	var pkgName, pkgVer string
	flush := func() {
		if pkgName != "" && pkgVer != "" {
			addPkg(ImagePackage{
				Name:      pkgName,
				Version:   pkgVer,
				Ecosystem: "Alpine",
				PURL:      "pkg:apk/alpine/" + pkgName + "@" + pkgVer,
				Location:  "lib/apk/db/installed",
			})
		}
		pkgName, pkgVer = "", ""
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			pkgName = strings.TrimPrefix(line, "P:")
		} else if strings.HasPrefix(line, "V:") {
			pkgVer = strings.TrimPrefix(line, "V:")
		}
	}
	flush()
}

func parseDPKGStatus(raw string, addPkg func(ImagePackage)) {
	var pkgName, pkgVer string
	flush := func() {
		if pkgName != "" && pkgVer != "" {
			addPkg(ImagePackage{
				Name:      pkgName,
				Version:   pkgVer,
				Ecosystem: "Debian",
				PURL:      "pkg:deb/debian/" + pkgName + "@" + pkgVer,
				Location:  "var/lib/dpkg/status",
			})
		}
		pkgName, pkgVer = "", ""
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package:") {
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		} else if strings.HasPrefix(line, "Version:") {
			pkgVer = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	flush()
}

func parseJavaReleaseFile(loc, raw string, addPkg func(ImagePackage)) {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k == "JAVA_VERSION" {
			ver := strings.Trim(v, `"'`)
			addPkg(ImagePackage{Name: "openjdk", Version: ver, Ecosystem: "Java", Location: loc})
		}
	}
}

func parseMavenPomProperties(loc, raw string, addPkg func(ImagePackage)) {
	var groupID, artifactID, ver string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "groupId":
			groupID = v
		case "artifactId":
			artifactID = v
		case "version":
			ver = v
		}
	}
	if artifactID != "" && ver != "" {
		name := artifactID
		if groupID != "" {
			name = groupID + ":" + artifactID
		}
		addPkg(ImagePackage{
			Name:      name,
			Version:   ver,
			Ecosystem: "Maven",
			PURL:      "pkg:maven/" + groupID + "/" + artifactID + "@" + ver,
			Location:  loc,
		})
	}
}

func parseNodePackageJSON(loc, raw string, addPkg func(ImagePackage)) {
	var parsed struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal([]byte(raw), &parsed) == nil && parsed.Name != "" && parsed.Version != "" {
		addPkg(ImagePackage{
			Name:      parsed.Name,
			Version:   parsed.Version,
			Ecosystem: "npm",
			PURL:      "pkg:npm/" + parsed.Name + "@" + parsed.Version,
			Location:  loc,
		})
	}
}

func parsePythonDistMetadata(loc, raw string, addPkg func(ImagePackage)) {
	var name, ver string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	if name != "" && ver != "" {
		addPkg(ImagePackage{
			Name:      name,
			Version:   ver,
			Ecosystem: "PyPI",
			PURL:      "pkg:pypi/" + strings.ToLower(name) + "@" + ver,
			Location:  loc,
		})
	}
}

func mapDistroToOSVEcosystem(osDistro string) string {
	lower := strings.ToLower(osDistro)
	switch {
	case strings.Contains(lower, "alpine"):
		parts := strings.Fields(lower)
		if len(parts) >= 2 {
			segs := strings.Split(parts[1], ".")
			if len(segs) >= 2 {
				return "Alpine:v" + segs[0] + "." + segs[1]
			}
		}
		return "Alpine"
	case strings.Contains(lower, "debian"):
		return "Debian"
	case strings.Contains(lower, "ubuntu"):
		return "Ubuntu"
	default:
		return "Alpine"
	}
}

func queryOSVForPackages(ctx context.Context, client *http.Client, pkgs []ImagePackage, alpineEco string) ([]ImageVulnerability, bool) {
	type osvQuery struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	queries := make([]osvQuery, 0, min(64, len(pkgs)))
	queryPkgs := make([]ImagePackage, 0, min(64, len(pkgs)))
	for _, p := range pkgs {
		if len(queries) >= 64 {
			break
		}
		eco := p.Ecosystem
		switch eco {
		case "Alpine":
			eco = alpineEco
		case "Maven", "npm", "PyPI", "Go", "Debian":
		default:
			continue
		}
		var q osvQuery
		q.Package.Name = p.Name
		q.Package.Ecosystem = eco
		q.Version = p.Version
		queries = append(queries, q)
		queryPkgs = append(queryPkgs, p)
	}
	if len(queries) == 0 {
		return nil, false
	}

	reqBytes, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, OSVQueryBatchURL, bytes.NewReader(reqBytes))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var batchResp struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || json.Unmarshal(rawResp, &batchResp) != nil {
		return nil, false
	}

	out := make([]ImageVulnerability, 0)
	detailFetches := 0
	for i, res := range batchResp.Results {
		if i >= len(queryPkgs) {
			break
		}
		pkg := queryPkgs[i]
		for _, vRef := range res.Vulns {
			if detailFetches >= 20 {
				break
			}
			detailFetches++
			v := fetchOSVVulnDetail(ctx, client, vRef.ID, pkg)
			out = append(out, v)
		}
	}
	return out, true
}

func fetchOSVVulnDetail(ctx context.Context, client *http.Client, osvID string, pkg ImagePackage) ImageVulnerability {
	out := ImageVulnerability{
		CVEID:            osvID,
		OSVID:            osvID,
		CVEURL:           "https://osv.dev/vulnerability/" + osvID,
		Severity:         "MEDIUM",
		PackageName:      pkg.Name,
		Ecosystem:        pkg.Ecosystem,
		InstalledVersion: pkg.Version,
		TitleEN:          osvID + " affecting " + pkg.Name,
		TitleZH:          fmt.Sprintf("%s（影响组件 %s）", osvID, pkg.Name),
		RemediationEN:    fmt.Sprintf("Upgrade %s to the fixed release.", pkg.Name),
		RemediationZH:    fmt.Sprintf("请升级组件 %s 至已修复版本。", pkg.Name),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OSVVulnDetailBaseURL+url.PathEscape(osvID), nil)
	if err != nil {
		return out
	}
	resp, err := client.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return out
	}
	var doc struct {
		ID               string   `json:"id"`
		Summary          string   `json:"summary"`
		Aliases          []string `json:"aliases"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
		Affected []struct {
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	for _, a := range doc.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			out.CVEID = a
			out.CVEURL = CVEOrgRecordBaseURL + a
			break
		}
	}
	if c := cveIDPattern.FindString(out.CVEID); c != "" {
		out.CVEURL = CVEOrgRecordBaseURL + c
	}
	if doc.DatabaseSpecific.Severity != "" {
		s := strings.ToUpper(doc.DatabaseSpecific.Severity)
		if s == "MODERATE" {
			s = "MEDIUM"
		}
		if s == "CRITICAL" || s == "HIGH" || s == "MEDIUM" || s == "LOW" {
			out.Severity = s
		}
	}
	if doc.Summary != "" {
		out.TitleEN = doc.Summary
		out.TitleZH = fmt.Sprintf("[%s] %s", out.CVEID, doc.Summary)
	}
	for _, af := range doc.Affected {
		for _, rg := range af.Ranges {
			for _, ev := range rg.Events {
				if ev.Fixed != "" {
					out.FixedVersion = ev.Fixed
					out.RemediationEN = fmt.Sprintf("Upgrade %s from %s to %s or newer.", pkg.Name, pkg.Version, ev.Fixed)
					out.RemediationZH = fmt.Sprintf("建议将 %s 从 %s 升级至 %s 及以上版本。", pkg.Name, pkg.Version, ev.Fixed)
					return out
				}
			}
		}
	}
	return out
}

type builtinCVEAdvisory struct {
	CVEID         string
	Severity      string
	CVSSScore     float64
	PackageNames  []string
	Ecosystem     string
	FixedBelow    string
	TitleZH       string
	TitleEN       string
	RemediationZH string
	RemediationEN string
}

var builtinAdvisoryCatalog = []builtinCVEAdvisory{
	{
		CVEID: "CVE-2022-0778", Severity: "HIGH", CVSSScore: 7.5, Ecosystem: "Alpine",
		PackageNames: []string{"openssl", "libcrypto1.1", "libssl1.1", "libcrypto3", "libssl3"}, FixedBelow: "1.1.1n-r0",
		TitleZH:       "OpenSSL BN_mod_sqrt 无限循环拒绝服务漏洞",
		TitleEN:       "OpenSSL Infinite Loop in BN_mod_sqrt Certificate Parsing (DoS)",
		RemediationZH: "升级 Alpine OpenSSL / libcrypto / libssl 至 1.1.1n-r0 或更高安全版本。",
		RemediationEN: "Upgrade Alpine OpenSSL / libcrypto / libssl to 1.1.1n-r0 or newer.",
	},
	{
		CVEID: "CVE-2021-3711", Severity: "CRITICAL", CVSSScore: 9.8, Ecosystem: "Alpine",
		PackageNames: []string{"openssl", "libcrypto1.1", "libssl1.1"}, FixedBelow: "1.1.1l-r0",
		TitleZH:       "OpenSSL SM2 解密缓冲区堆溢出漏洞",
		TitleEN:       "OpenSSL SM2 Decryption Buffer Overflow",
		RemediationZH: "立即升级 libcrypto1.1 / libssl1.1 至 1.1.1l-r0 或更高版本。",
		RemediationEN: "Upgrade libcrypto1.1 / libssl1.1 to 1.1.1l-r0 or later immediately.",
	},
	{
		CVEID: "CVE-2021-36159", Severity: "CRITICAL", CVSSScore: 9.1, Ecosystem: "Alpine",
		PackageNames: []string{"apk-tools", "libfetch"}, FixedBelow: "2.12.7-r0",
		TitleZH:       "Alpine apk-tools TAR 头部解析越界读/远程代码执行漏洞",
		TitleEN:       "Alpine apk-tools Out-of-Bounds Read in HTTP/TAR Parsing",
		RemediationZH: "升级 apk-tools 至 2.12.7-r0 或更换为较新的 Alpine 基础镜像。",
		RemediationEN: "Upgrade apk-tools to 2.12.7-r0+ or rebuild on a newer Alpine base image.",
	},
	{
		CVEID: "CVE-2022-28391", Severity: "HIGH", CVSSScore: 8.8, Ecosystem: "Alpine",
		PackageNames: []string{"busybox"}, FixedBelow: "1.35.0-r0",
		TitleZH:       "BusyBox netstat/awk 命令参数注入风险漏洞",
		TitleEN:       "BusyBox Arbitrary Argument Injection & Memory Corruption",
		RemediationZH: "升级 BusyBox 至 1.35.0-r0 或更新 Alpine 发行版。",
		RemediationEN: "Upgrade BusyBox to 1.35.0-r0 or rebase onto Alpine 3.16+.",
	},
	{
		CVEID: "CVE-2022-37434", Severity: "CRITICAL", CVSSScore: 9.8, Ecosystem: "Alpine",
		PackageNames: []string{"zlib"}, FixedBelow: "1.2.12-r3",
		TitleZH:       "zlib inflate() gzip Extra 字段堆缓冲区溢出漏洞",
		TitleEN:       "zlib Heap-Based Buffer Over-Read/Overflow in inflate()",
		RemediationZH: "升级 zlib 至 1.2.12-r3 或 1.2.13 及以上版本。",
		RemediationEN: "Upgrade zlib to 1.2.12-r3 or 1.2.13+.",
	},
	{
		CVEID: "CVE-2022-21449", Severity: "HIGH", CVSSScore: 7.5, Ecosystem: "Java",
		PackageNames: []string{"openjdk", "openjdk8", "openjdk8-jre", "openjdk8-jre-base", "openjdk11"}, FixedBelow: "8.332.09",
		TitleZH:       "OpenJDK ECDSA 签名验证绕过漏洞（Psychic Signatures）",
		TitleEN:       "OpenJDK ECDSA Signature Verification Bypass",
		RemediationZH: "建议升级 OpenJDK 至 8u332 / 11.0.15 / 17.0.3 / 21 LTS 以上版本。",
		RemediationEN: "Upgrade OpenJDK to 8u332 / 11.0.15 / 17.0.3 / 21 LTS or newer.",
	},
	{
		CVEID: "CVE-2021-35564", Severity: "MEDIUM", CVSSScore: 5.3, Ecosystem: "Java",
		PackageNames: []string{"openjdk", "openjdk8", "openjdk8-jre", "openjdk8-jre-base"}, FixedBelow: "8.312.07",
		TitleZH:       "OpenJDK KeyStore 解析拒绝服务安全漏洞",
		TitleEN:       "OpenJDK KeyStore DoS Vulnerability in Security Component",
		RemediationZH: "升级 OpenJDK 8 至 8u312+ 或迁移至 Temurin 21 LTS。",
		RemediationEN: "Upgrade OpenJDK 8 to 8u312+ or migrate runtime to Temurin 21 LTS.",
	},
	{
		CVEID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0, Ecosystem: "Maven",
		PackageNames: []string{"log4j-core", "org.apache.logging.log4j:log4j-core"}, FixedBelow: "2.17.1",
		TitleZH:       "Apache Log4j2 JNDI 远程代码执行漏洞（Log4Shell）",
		TitleEN:       "Apache Log4j2 JNDI Lookup Remote Code Execution (Log4Shell)",
		RemediationZH: "立即升级 log4j-core 至 2.17.1 及以上安全版本。",
		RemediationEN: "Upgrade log4j-core to 2.17.1 or newer immediately.",
	},
	{
		CVEID: "CVE-2022-22965", Severity: "CRITICAL", CVSSScore: 9.8, Ecosystem: "Maven",
		PackageNames: []string{"spring-beans", "org.springframework:spring-beans"}, FixedBelow: "5.3.18",
		TitleZH:       "Spring Framework 数据绑定远程代码执行漏洞（Spring4Shell）",
		TitleEN:       "Spring Framework ClassLoader Manipulation RCE (Spring4Shell)",
		RemediationZH: "升级 spring-beans 至 5.3.18+ 或 Spring Boot 2.6.6+。",
		RemediationEN: "Upgrade spring-beans to 5.3.18+ or Spring Boot 2.6.6+.",
	},
	{
		CVEID: "CVE-2022-25845", Severity: "CRITICAL", CVSSScore: 9.8, Ecosystem: "Maven",
		PackageNames: []string{"fastjson", "com.alibaba:fastjson"}, FixedBelow: "1.2.83",
		TitleZH:       "Fastjson AutoType 反序列化远程代码执行漏洞",
		TitleEN:       "Alibaba Fastjson AutoType Deserialization RCE",
		RemediationZH: "升级 Fastjson 至 1.2.83 或 Fastjson2，并关闭危险 AutoType。",
		RemediationEN: "Upgrade Fastjson to 1.2.83 or Fastjson2.",
	},
	{
		CVEID: "CVE-2023-38545", Severity: "CRITICAL", CVSSScore: 9.8, Ecosystem: "Alpine",
		PackageNames: []string{"curl", "libcurl"}, FixedBelow: "8.4.0-r0",
		TitleZH:       "curl SOCKS5 代理握手堆缓冲区溢出漏洞",
		TitleEN:       "curl SOCKS5 Heap-Based Buffer Overflow",
		RemediationZH: "升级 curl / libcurl 至 8.4.0-r0 或更高安全版本。",
		RemediationEN: "Upgrade curl / libcurl to 8.4.0-r0 or newer.",
	},
}

func evaluateBuiltinAdvisories(pkgs []ImagePackage, osDistro string) []ImageVulnerability {
	var out []ImageVulnerability
	for _, p := range pkgs {
		normVer := normalizeComparableVersion(p.Version)
		for _, adv := range builtinAdvisoryCatalog {
			if !matchesAdvisoryPackage(p, adv) {
				continue
			}
			if compareNormalizedVersions(normVer, normalizeComparableVersion(adv.FixedBelow)) < 0 {
				out = append(out, ImageVulnerability{
					CVEID:            adv.CVEID,
					CVEURL:           CVEOrgRecordBaseURL + adv.CVEID,
					Severity:         adv.Severity,
					CVSSScore:        adv.CVSSScore,
					PackageName:      p.Name,
					Ecosystem:        p.Ecosystem,
					InstalledVersion: p.Version,
					FixedVersion:     adv.FixedBelow,
					TitleZH:          adv.TitleZH,
					TitleEN:          adv.TitleEN,
					RemediationZH:    adv.RemediationZH,
					RemediationEN:    adv.RemediationEN,
				})
			}
		}
	}
	_ = osDistro
	return out
}

func matchesAdvisoryPackage(p ImagePackage, adv builtinCVEAdvisory) bool {
	if p.Ecosystem != adv.Ecosystem {
		// Allow Alpine openjdk* APK packages to also check Java advisories.
		if !(adv.Ecosystem == "Java" && p.Ecosystem == "Alpine" && strings.HasPrefix(strings.ToLower(p.Name), "openjdk")) {
			return false
		}
	}
	lowerName := strings.ToLower(p.Name)
	for _, candidate := range adv.PackageNames {
		if strings.ToLower(candidate) == lowerName {
			return true
		}
	}
	return false
}

func normalizeComparableVersion(raw string) []int {
	// Convert forms like "1.8.0_275", "8.275.01-r0", "1.1.1k-r0", "2.12.7-r0" into numeric tokens.
	clean := strings.ReplaceAll(raw, "_", ".")
	clean = strings.Split(clean, "+")[0]
	var nums []int
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > 0 {
			n, _ := strconv.Atoi(cur.String())
			nums = append(nums, n)
			cur.Reset()
		}
	}
	for i := 0; i < len(clean); i++ {
		ch := clean[i]
		if ch >= '0' && ch <= '9' {
			cur.WriteByte(ch)
		} else {
			flush()
			if ch >= 'a' && ch <= 'z' && (i == 0 || (clean[i-1] >= '0' && clean[i-1] <= '9')) && ch != 'r' && ch != 'u' {
				nums = append(nums, int(ch-'a'+1))
			}
		}
	}
	flush()
	return nums
}

func compareNormalizedVersions(a, b []int) int {
	maxLen := max(len(a), len(b))
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(a) {
			va = a[i]
		}
		if i < len(b) {
			vb = b[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
