package ocirun

import (
	"crypto/rand"
	"encoding/base64"
	"strconv"

	"github.com/webdecoy/botrange/internal/model"
)

func newModelSessionSecret() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(encoded, raw)
	for index := range raw {
		raw[index] = 0
	}
	return encoded, nil
}

func restrictedModelControllerArgs(oci, container, network, image, uidgid, tokenFile string, cell model.Cell, settingsJSON string) []string {
	args := []string{
		"run", "--rm",
		"--name", container,
		"--network", network,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=128",
		"--memory=512m",
		"--cpus=1",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
	}
	args = append(args, hostUserArgs(oci, uidgid)...)
	return append(args,
		"-e", "HOME=/tmp",
		"-e", "BOTRANGE_MODEL_SESSION_TOKEN_FILE=/run/secrets/model-session-token",
		"-v", tokenFile+":/run/secrets/model-session-token:ro",
		"-e", "BOTRANGE_MCP_ENDPOINT=http://model-worker:8090/mcp",
		"-e", "BOTRANGE_MODEL_CELL_ID="+cell.ID,
		"-e", "BOTRANGE_MODEL_TRIAL="+strconv.Itoa(cell.Trial),
		"-e", "BOTRANGE_MODEL_SEED="+strconv.FormatUint(cell.Seed, 10),
		"-e", "BOTRANGE_MODEL_SETTINGS_JSON="+settingsJSON,
		image,
	)
}
