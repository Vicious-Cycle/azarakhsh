//go:build dnstt

package main

import (
	"os"

	dnsttclient "azarakhsh-core/dnstt/client"
)

// runDnsttIfRequested runs the vendored dnstt-client when invoked as
// `libazarakhsh.so dnstt <dnstt-client flags and args>`.
func runDnsttIfRequested() bool {
	if len(os.Args) < 2 || os.Args[1] != "dnstt" {
		return false
	}
	os.Args = append([]string{os.Args[0] + " dnstt"}, os.Args[2:]...)
	dnsttclient.Main()
	return true
}
