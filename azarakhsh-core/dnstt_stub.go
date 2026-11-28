//go:build !dnstt

package main

import (
	"fmt"
	"os"
)

// runDnsttIfRequested is the no-dnstt build: tests/dev builds without the
// vendored dnstt-client report a clear error instead of misparsing flags.
func runDnsttIfRequested() bool {
	if len(os.Args) >= 2 && os.Args[1] == "dnstt" {
		fmt.Fprintln(os.Stderr, "this build has no embedded dnstt (build with -tags dnstt after scripts/vendor-dnstt.sh)")
		os.Exit(2)
	}
	return false
}
