package ocirun

import (
	"fmt"
	"net"
	"strings"
	"time"
)

func proxyURLForAddress(address string) (string, error) {
	if net.ParseIP(address) == nil {
		return "", fmt.Errorf("egress worker network address %q is not an IP address", address)
	}
	return "http://" + net.JoinHostPort(address, "8081"), nil
}

func hostUserArgs(oci, uidgid string) []string {
	if oci == "podman" {
		return []string{"--userns=keep-id", "--user", uidgid}
	}
	return []string{"--user", uidgid}
}

func browserTmpfsArgs(oci string) []string {
	x11 := "/tmp/.X11-unix:rw,nosuid,size=1m,mode=1777"
	if oci == "docker" {
		x11 += ",uid=0,gid=0"
	}
	return []string{"--tmpfs", "/tmp:rw,nosuid,size=128m", "--tmpfs", x11}
}

func missingContainerError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such container") || strings.Contains(message, "no container with name or id")
}

func removeNetwork(oci, network string) error {
	return removeNetworkWith(command, oci, network, 10, time.Sleep)
}

func removeNetworkWith(run func(string, ...string) error, oci, network string, attempts int, pause func(time.Duration)) error {
	if attempts < 1 {
		attempts = 1
	}
	var last error
	for attempt := 0; attempt < attempts; attempt++ {
		last = run(oci, "network", "rm", network)
		if last == nil {
			return nil
		}
		message := strings.ToLower(last.Error())
		detachPending := strings.Contains(message, "has associated containers") || strings.Contains(message, "network is being used")
		if oci != "podman" || !detachPending || attempt+1 == attempts {
			return last
		}
		pause(100 * time.Millisecond)
	}
	return last
}
