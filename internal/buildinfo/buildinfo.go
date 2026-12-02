package buildinfo

import "fmt"

// These variables are populated at link time via -ldflags "-X ...".
var (
	Version   = "0.1.1"
	Commit    = "none"
	BuildDate = "unknown"
)

// Summary returns the formatted CLI version line for a Saillet binary.
func Summary(binary string) string {
	return fmt.Sprintf("%s %s (commit=%s, built=%s)", binary, Version, Commit, BuildDate)
}
