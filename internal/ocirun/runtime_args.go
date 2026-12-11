package ocirun

func hostUserArgs(oci, uidgid string) []string {
	if oci == "podman" {
		return []string{"--userns=keep-id", "--user", uidgid}
	}
	return []string{"--user", uidgid}
}
