package secretprovider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/webdecoy/botrange/internal/model"
)

const maxSecretBytes = 8 << 10

func Resolve(ctx context.Context, names []string, sources map[string]model.SecretSourceConfig) (map[string][]byte, error) {
	return resolveWith(ctx, names, sources, os.LookupEnv, lookupMacOSKeychain)
}

func resolveWith(
	ctx context.Context,
	names []string,
	sources map[string]model.SecretSourceConfig,
	lookupEnv func(string) (string, bool),
	lookupKeychain func(context.Context, model.SecretSourceConfig) ([]byte, error),
) (map[string][]byte, error) {
	values := make(map[string][]byte, len(names))
	ordered := slices.Clone(names)
	sort.Strings(ordered)
	for _, name := range ordered {
		source, configured := sources[name]
		if !configured {
			source.Provider = "environment"
		}
		var value []byte
		var err error
		switch source.Provider {
		case "environment":
			raw, ok := lookupEnv(name)
			if !ok || raw == "" {
				err = errors.New("environment value is absent")
			} else {
				value = []byte(raw)
			}
		case "macos-keychain":
			value, err = lookupKeychain(ctx, source)
		default:
			err = fmt.Errorf("unsupported provider %q", source.Provider)
		}
		if err == nil {
			err = validateValue(value)
		}
		if err != nil {
			Zero(values)
			return nil, fmt.Errorf("resolve secret %s with provider %s: %w", name, source.Provider, err)
		}
		values[name] = value
	}
	return values, nil
}

func validateValue(value []byte) error {
	if len(value) == 0 || len(value) > maxSecretBytes {
		return fmt.Errorf("value must be 1..%d bytes", maxSecretBytes)
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return errors.New("value contains a NUL byte")
	}
	return nil
}

func lookupMacOSKeychain(ctx context.Context, source model.SecretSourceConfig) ([]byte, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.New("macos-keychain is unavailable on this operating system")
	}
	if source.Service == "" || source.Account == "" {
		return nil, errors.New("keychain service and account are required")
	}
	output := &boundedOutput{limit: maxSecretBytes + 2}
	stderr := &boundedOutput{limit: 1024}
	args := []string{"find-generic-password", "-w", "-s", source.Service, "-a", source.Account}
	if source.Keychain != "" {
		args = append(args, source.Keychain)
	}
	command := exec.CommandContext(ctx, "/usr/bin/security", args...)
	command.Stdout = output
	command.Stderr = stderr
	defer ZeroBytes(stderr.data)
	if err := command.Run(); err != nil {
		ZeroBytes(output.data)
		return nil, errors.New("macOS Keychain lookup failed")
	}
	if output.overflow {
		ZeroBytes(output.data)
		return nil, errors.New("macOS Keychain value exceeds the compiled limit")
	}
	value := bytes.TrimSuffix(output.data, []byte{'\n'})
	value = bytes.TrimSuffix(value, []byte{'\r'})
	result := slices.Clone(value)
	ZeroBytes(output.data)
	return result, nil
}

type boundedOutput struct {
	data     []byte
	limit    int
	overflow bool
}

func (w *boundedOutput) Write(value []byte) (int, error) {
	remaining := w.limit - len(w.data)
	if remaining > 0 {
		w.data = append(w.data, value[:min(remaining, len(value))]...)
	}
	if len(value) > remaining {
		w.overflow = true
	}
	return len(value), nil
}

func Zero(values map[string][]byte) {
	for name, value := range values {
		ZeroBytes(value)
		delete(values, name)
	}
}

func ZeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func ProviderKinds(names []string, sources map[string]model.SecretSourceConfig) []string {
	kinds := map[string]bool{}
	for _, name := range names {
		provider := sources[name].Provider
		if provider == "" {
			provider = "environment"
		}
		kinds[provider] = true
	}
	out := make([]string, 0, len(kinds))
	for kind := range kinds {
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}

func RedactedDescription(names []string, sources map[string]model.SecretSourceConfig) string {
	return strings.Join(ProviderKinds(names, sources), ",")
}
