package adapterconformance

import "testing"

func TestAddressIsRestrictedToLoopbackOrUnix(t *testing.T) {
	for _, valid := range []string{"127.0.0.1:50051", "localhost:50051", "[::1]:50051", "unix:///tmp/adapter.sock"} {
		if err := validateAddress(valid); err != nil {
			t.Fatalf("valid address %q rejected: %v", valid, err)
		}
	}
	if err := validateAddress("adapter.example:443"); err == nil {
		t.Fatal("external adapter address accepted by local conformance command")
	}
}
