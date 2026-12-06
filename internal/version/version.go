// Package version reports the build version of KubuniProxy.
//
// Version and Commit are set at build time with -ldflags, for example:
//
//	go build -ldflags "-X github.com/OtCloudCompany/kubuniproxy/internal/version.Version=v0.1.0"
package version

import (
	"fmt"
	"runtime"
)

var (
	// Version is the release version, or "dev" for local builds.
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "unknown"
)

// String returns a one-line description of the build.
func String() string {
	return fmt.Sprintf("kubuniproxy %s (commit %s, %s, %s/%s)",
		Version, Commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
