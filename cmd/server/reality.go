package main

import "strings"

// RealityNames are hostnames whose TLS traffic is relayed to the real site when
// the visitor is not an authenticated client. Borrowing a name this way is what
// makes active probing cheap to defend: a prober connects, asks for
// www.apple.com, and receives Apple's own certificate and pages, because the
// bytes really did come from Apple. Only names the server itself can reach are
// listed; anything regional or blocked would turn into a dead relay and look
// worse than no fallback at all.
var RealityNames = []string{
	"www.microsoft.com",
	"www.apple.com",
	"www.cloudflare.com",
	"www.adobe.com",
	"www.oracle.com",
	"www.ibm.com",
	"www.intel.com",
	"www.nvidia.com",
	"www.amd.com",
	"www.cisco.com",
	"www.dell.com",
	"www.hp.com",
	"www.lenovo.com",
	"www.samsung.com",
	"www.sony.com",
	"www.salesforce.com",
	"www.sap.com",
	"www.autodesk.com",
	"www.dropbox.com",
	"www.office.com",
	"www.bing.com",
	"www.msn.com",
	"www.xbox.com",
	"www.skype.com",
	"www.github.com",
	"www.docker.com",
	"www.atlassian.com",
	"www.slack.com",
	"www.zoom.us",
	"www.spotify.com",
}

// realityList merges the built-in names with anything given on the command line.
func realityList(extra string) []string {
	out := make([]string, 0, len(RealityNames)+8)
	seen := map[string]bool{}
	for _, n := range RealityNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, n := range strings.Split(extra, ",") {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func isRealityName(list []string, sni string) bool {
	sni = strings.ToLower(strings.TrimSpace(sni))
	if sni == "" {
		return false
	}
	for _, n := range list {
		if n == sni {
			return true
		}
	}
	return false
}
