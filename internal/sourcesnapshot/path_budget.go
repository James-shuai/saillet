package sourcesnapshot

import "strings"

// Archive path indexing is bounded independently of archive size. The same
// limits apply when generating an archive and when a Runner inspects it.
const MaxPathDepth = 128
const MaxDirectoryCount = 100000
const MaxDirectoryMetadataBytes = 8 << 20

// ArchivePathBudget tracks the distinct parent directories of validated file
// paths. Its zero value is ready to use for one archive. Once Add fails, the
// budget stays failed. It is not safe for concurrent use.
type ArchivePathBudget struct {
	directories   map[string]struct{}
	metadataBytes int
	err           error
}

// Add validates a file path and accounts each of its distinct parent paths.
// Directory size is the byte length of its complete repository-relative path.
func (b *ArchivePathBudget) Add(name string) error {
	if b == nil {
		return failure("SOURCE_INVALID_INPUT")
	}
	if b.err != nil {
		return b.err
	}
	if e := validatePath(name); e != nil {
		b.err = e
		return e
	}
	if strings.Count(name, "/")+1 > MaxPathDepth {
		b.err = failure("SOURCE_TOO_LARGE")
		return b.err
	}
	for i := strings.LastIndexByte(name, '/'); i >= 0; i = strings.LastIndexByte(name[:i], '/') {
		parent := name[:i]
		if _, exists := b.directories[parent]; exists {
			continue
		}
		if len(b.directories) >= MaxDirectoryCount || len(parent) > MaxDirectoryMetadataBytes-b.metadataBytes {
			b.err = failure("SOURCE_TOO_LARGE")
			return b.err
		}
		if b.directories == nil {
			b.directories = make(map[string]struct{})
		}
		b.directories[parent] = struct{}{}
		b.metadataBytes += len(parent)
	}
	return nil
}
