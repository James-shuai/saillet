package sourcesnapshot

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func treeRecords(names []string) []byte {
	var raw bytes.Buffer
	for _, name := range names {
		raw.WriteString("100644 blob " + strings.Repeat("a", 40) + " 0\t" + name + "\x00")
	}
	return raw.Bytes()
}

func TestParseTreeArchivePathDepthAndSharedDirectories(t *testing.T) {
	maxDepth := "service/" + strings.Repeat("d/", MaxPathDepth-2) + "Dockerfile"
	if _, err := parseTree(treeRecords([]string{maxDepth})); err != nil {
		t.Fatalf("valid maximum path depth rejected: %v", err)
	}
	_, err := parseTree(treeRecords([]string{"service/" + strings.Repeat("d/", MaxPathDepth-1) + "Dockerfile"}))
	code(t, err, "SOURCE_TOO_LARGE")

	// A shared directory must be counted once even when many files use it.
	shared := "service/" + strings.Repeat("component/", 120)
	names := make([]string, 200)
	for i := range names {
		names[i] = shared + fmt.Sprintf("file%04d", i)
	}
	if _, err = parseTree(treeRecords(names)); err != nil {
		t.Fatalf("shared directory prefixes counted more than once: %v", err)
	}
}

func excessiveMetadataNames() []string {
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("service/p%04d/", i) + strings.Repeat("component/", 120) + "file"
	}
	return names
}

func TestParseTreeRejectsExcessiveDirectoryMetadata(t *testing.T) {
	// Every path is below the depth and byte limits and the total directory
	// count is below the count limit, but distinct prefix lengths exceed 8 MiB.
	_, err := parseTree(treeRecords(excessiveMetadataNames()))
	code(t, err, "SOURCE_TOO_LARGE")
}

func TestArchivePathBudgetDirectoryCountBoundary(t *testing.T) {
	var budget ArchivePathBudget
	const dirsPerFile = 13
	for i := 0; i < MaxDirectoryCount/dirsPerFile; i++ {
		name := "p" + strconv.Itoa(i) + "/" + strings.Repeat("d/", dirsPerFile-1) + "file"
		if err := budget.Add(name); err != nil {
			t.Fatalf("directory count below limit rejected: %v", err)
		}
	}
	remaining := MaxDirectoryCount % dirsPerFile
	last := "tail/" + strings.Repeat("d/", remaining-1)
	if err := budget.Add(last + "file"); err != nil {
		t.Fatalf("exactly maximum directory count rejected: %v", err)
	}
	err := budget.Add(last + "d/file")
	code(t, err, "SOURCE_TOO_LARGE")
	// Failed budgets must not be reused to accidentally accept later inputs.
	code(t, budget.Add("valid"), "SOURCE_TOO_LARGE")
}

func TestOpenKeepsLegacyArchivesReadable(t *testing.T) {
	cases := []struct {
		name     string
		paths    []string
		readable bool
	}{
		{"depth", []string{"service/" + strings.Repeat("d/", MaxPathDepth-1) + "Dockerfile"}, true},
		{"directory metadata", excessiveMetadataNames(), true},
		{"git metadata remains forbidden", []string{"service/.GiT/config"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var archive bytes.Buffer
			tw := tar.NewWriter(&archive)
			for _, name := range tc.paths {
				if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Typeflag: tar.TypeReg, ModTime: epoch, Format: tar.FormatPAX}); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			data := archive.Bytes()
			digest := sha256.Sum256(data)
			metadata := Metadata{Format: Format, SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(data)), FileCount: len(tc.paths)}
			spec := Spec{DataDir: t.TempDir(), ProjectID: uuid.NewString(), RepositoryID: uuid.NewString(), CommitSHA: strings.Repeat("a", 40)}
			name := filepath.Join(spec.DataDir, archiveName(spec))
			if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, data, 0600); err != nil {
				t.Fatal(err)
			}
			f, err := Open(context.Background(), spec, metadata)
			if f != nil {
				f.Close()
			}
			if tc.readable {
				if err != nil || f == nil {
					t.Fatalf("existing valid archive became unreadable: %v", err)
				}
				return
			}
			code(t, err, "SOURCE_CORRUPT")
		})
	}
}
