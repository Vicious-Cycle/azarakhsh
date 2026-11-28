// ==============================================================================
// Azarakhsh DNS Tunnel Engine
// ==============================================================================

package version

import "strings"

// BuildVersion is set at link-time using -ldflags "-X azarakhsh-core/dnstunnel/version.BuildVersion=..."
var BuildVersion = "dev"

// GetVersion returns the current build version.
func GetVersion() string {
	v := strings.TrimSpace(BuildVersion)
	if v == "" {
		return "dev"
	}
	return v
}
