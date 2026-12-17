package routeros

// RouterID is the router's ID (launch-safety spec O1): "serial:" and its
// serial number when it has one, otherwise "hostkey:" and the fingerprint of
// its SSH host key. A CHR has no serial. A host key changes only on a reset,
// and a reset needs a take-over, which binds the ID again.
//
// A router with neither has no ID, and RouterID returns "": two such routers
// would otherwise share the ID "hostkey:" and look like one.
func RouterID(serial, sshFingerprint string) string {
	switch {
	case serial != "":
		return "serial:" + serial
	case sshFingerprint != "":
		return "hostkey:" + sshFingerprint
	}
	return ""
}
