package ocirun

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

func proxyURLForAddress(address string) (string, error) {
	hostport, err := networkHostPort(address, "8081")
	if err != nil {
		return "", fmt.Errorf("egress worker network address: %w", err)
	}
	return "http://" + hostport, nil
}

func networkHostPort(address, port string) (string, error) {
	if net.ParseIP(address) == nil {
		return "", fmt.Errorf("network address %q is not an IP address", address)
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return "", fmt.Errorf("network port %q is invalid", port)
	}
	return net.JoinHostPort(address, port), nil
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
