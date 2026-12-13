// Package evidencebundle creates and verifies deterministic, inert archives of
// saved BotRange assessment output. A digest establishes integrity, not identity.
package evidencebundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/signing"
)

const (
	Schema              = "botrange-evidence-bundle.v1"
	InventoryName       = "botrange-inventory.json"
	SignatureName       = "botrange-inventory.jws"
	MaxArchiveBytes     = 64 << 20
	MaxUncompressed     = 64 << 20
	MaxFileBytes        = 16 << 20
	MaxFiles            = 128
	maxCompressionRatio = 100
)

var ErrInvalid = errors.New("invalid BotRange evidence bundle")
var evidenceNamePattern = regexp.MustCompile(`^evidence/[a-z][a-z0-9_-]{0,127}\.json$`)

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Authentication struct {
	State    string `json:"state"`
	Identity string `json:"identity,omitempty"`
}

type Inventory struct {
	Schema         string         `json:"schema"`
	Files          []File         `json:"files"`
	Authentication Authentication `json:"authentication"`
}

type Result struct {
	Inventory       Inventory
	InventorySHA256 string
	Status          string
	Assessment      []byte
}

func validName(name string) bool {
	return name != "" && fs.ValidPath(name) && !strings.Contains(name, "\\") && !strings.HasPrefix(name, "/") && path.Clean(name) == name
}

func allowedPayload(name string) bool {
	if name == "assessment.json" || name == "index.html" {
		return true
	}
	return evidenceNamePattern.MatchString(name)
}

func collect(root string) ([]File, map[string][]byte, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, nil, fmt.Errorf("%w: source must be a directory", ErrInvalid)
	}
	files := []File{}
	content := map[string][]byte{}
	err = filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name, err := filepath.Rel(root, filePath)
		if err != nil || name == "." {
			return err
		}
		name = filepath.ToSlash(name)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.Mode().IsRegular() && !info.IsDir()) {
			return fmt.Errorf("%w: links and special files are not allowed", ErrInvalid)
		}
		if info.IsDir() {
			if name != "evidence" {
				return fmt.Errorf("%w: unexpected directory %q", ErrInvalid, name)
			}
			return nil
		}
		if !validName(name) || !allowedPayload(name) || info.Size() > MaxFileBytes {
			return fmt.Errorf("%w: unexpected or oversized file %q", ErrInvalid, name)
		}
		if len(files) >= MaxFiles {
			return fmt.Errorf("%w: too many files", ErrInvalid)
		}
		f, err := os.Open(filePath)
		if err != nil {
			return err
		}
		actual, statErr := f.Stat()
		if statErr != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() {
			f.Close()
			return fmt.Errorf("%w: source entry changed while reading", ErrInvalid)
		}
		data, readErr := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || int64(len(data)) != actual.Size() {
			return fmt.Errorf("%w: incomplete source entry", ErrInvalid)
		}
		digest := sha256.Sum256(data)
		files = append(files, File{Path: name, SHA256: hex.EncodeToString(digest[:]), Size: int64(len(data))})
		content[name] = data
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if len(files) < 2 || content["assessment.json"] == nil || content["index.html"] == nil {
		return nil, nil, fmt.Errorf("%w: assessment.json and index.html are required", ErrInvalid)
	}
	return files, content, nil
}

func Create(source, destination string) (Inventory, error) {
	return create(source, destination, "")
}

// CreateSigned creates an authenticated bundle only when the caller explicitly
// supplies a local Ed25519 private key. Identity is derived from that key.
func CreateSigned(source, destination, privateKeyPath string) (Inventory, error) {
	if privateKeyPath == "" {
		return Inventory{}, errors.New("a private key path is required for signed bundles")
	}
	return create(source, destination, privateKeyPath)
}

func create(source, destination, privateKeyPath string) (Inventory, error) {
	files, content, err := collect(source)
	if err != nil {
		return Inventory{}, err
	}
	inv := Inventory{Schema: Schema, Files: files, Authentication: Authentication{State: "unsigned"}}
	if privateKeyPath != "" {
		_, identity, err := signing.SignBytesWithFile([]byte(Schema), privateKeyPath)
		if err != nil {
			return Inventory{}, err
		}
		inv.Authentication = Authentication{State: "signed", Identity: identity}
	}
	encoded, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return Inventory{}, err
	}
	encoded = append(encoded, '\n')
	var signature string
	if privateKeyPath != "" {
		var identity string
		signature, identity, err = signing.SignBytesWithFile(encoded, privateKeyPath)
		if err != nil {
			return Inventory{}, err
		}
		if identity != inv.Authentication.Identity {
			return Inventory{}, errors.New("signing identity changed")
		}
	}
	if _, err := os.Lstat(destination); err == nil {
		return Inventory{}, fmt.Errorf("refusing to overwrite %s", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Inventory{}, err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o750); err != nil {
		return Inventory{}, err
	}
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return Inventory{}, err
	}
	zw := zip.NewWriter(f)
	write := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0o640)
		h.Modified = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err = write(InventoryName, encoded); err == nil {
		if signature != "" {
			err = write(SignatureName, []byte(signature+"\n"))
		}
	}
	if err == nil {
		for _, item := range files {
			if err = write(item.Path, content[item.Path]); err != nil {
				break
			}
		}
	}
	err = errors.Join(err, zw.Close(), f.Close())
	if err != nil {
		_ = os.Remove(destination)
		return Inventory{}, err
	}
	return inv, nil
}

func Read(filePath string) (Result, error) { return ReadTrusted(filePath, "") }

// ReadTrusted verifies a signed inventory only against the explicitly supplied
// public key. Signed content without that separate trust input is untrusted.
func ReadTrusted(filePath, trustedPublicKey string) (Result, error) {
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxArchiveBytes {
		return Result{}, fmt.Errorf("%w: archive must be a bounded regular file", ErrInvalid)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return Result{}, fmt.Errorf("%w: cannot read archive", ErrInvalid)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() || actual.Size() != info.Size() {
		return Result{}, fmt.Errorf("%w: archive changed while opening", ErrInvalid)
	}
	return readArchive(f, actual.Size(), trustedPublicKey)
}

// ReadBytes is the in-memory equivalent of ReadTrusted for local browser imports.
func ReadBytes(data []byte, trustedPublicKey string) (Result, error) {
	if len(data) > MaxArchiveBytes {
		return Result{}, ErrInvalid
	}
	return readArchive(bytes.NewReader(data), int64(len(data)), trustedPublicKey)
}

func readArchive(src io.ReaderAt, size int64, trustedPublicKey string) (Result, error) {
	zr, err := zip.NewReader(src, size)
	// GitHub downloads a ZIP containing the single uploaded Action file.
	// Unwrap precisely that layout once, then use the normal bundle reader.
	if err == nil && len(zr.File) == 1 {
		member := zr.File[0]
		if member.Name != "assessment.brbundle" || !member.Mode().IsRegular() ||
			member.UncompressedSize64 > MaxArchiveBytes || member.UncompressedSize64 > member.CompressedSize64*maxCompressionRatio+4096 {
			return Result{}, ErrInvalid
		}
		r, e := member.Open()
		if e != nil {
			return Result{}, ErrInvalid
		}
		data, e := io.ReadAll(io.LimitReader(r, int64(member.UncompressedSize64)+1))
		closeErr := r.Close()
		if e != nil || closeErr != nil || uint64(len(data)) != member.UncompressedSize64 {
			return Result{}, ErrInvalid
		}
		zr, err = zip.NewReader(bytes.NewReader(data), int64(len(data)))
	}
	if err != nil {
		return Result{}, fmt.Errorf("%w: cannot read archive", ErrInvalid)
	}
	if len(zr.File) < 3 || len(zr.File) > MaxFiles+2 {
		return Result{}, fmt.Errorf("%w: unexpected entry count", ErrInvalid)
	}
	entries := map[string][]byte{}
	var total uint64
	for _, entry := range zr.File {
		name := entry.Name
		if !validName(name) || !entry.Mode().IsRegular() {
			return Result{}, fmt.Errorf("%w: unsafe entry %q", ErrInvalid, name)
		}
		if _, exists := entries[name]; exists {
			return Result{}, fmt.Errorf("%w: duplicate entry %q", ErrInvalid, name)
		}
		if name != InventoryName && name != SignatureName && !allowedPayload(name) {
			return Result{}, fmt.Errorf("%w: unexpected entry %q", ErrInvalid, name)
		}
		if entry.UncompressedSize64 > MaxFileBytes || entry.UncompressedSize64 > uint64(entry.CompressedSize64)*maxCompressionRatio+4096 {
			return Result{}, fmt.Errorf("%w: decompression bound exceeded", ErrInvalid)
		}
		total += entry.UncompressedSize64
		if total > MaxUncompressed {
			return Result{}, fmt.Errorf("%w: uncompressed size exceeded", ErrInvalid)
		}
		r, err := entry.Open()
		if err != nil {
			return Result{}, ErrInvalid
		}
		data, readErr := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
		closeErr := r.Close()
		if readErr != nil || closeErr != nil || uint64(len(data)) != entry.UncompressedSize64 {
			return Result{}, fmt.Errorf("%w: incomplete entry", ErrInvalid)
		}
		entries[name] = data
	}
	invBytes, ok := entries[InventoryName]
	if !ok {
		return Result{}, fmt.Errorf("%w: missing inventory", ErrInvalid)
	}
	var inv Inventory
	decoder := json.NewDecoder(bytes.NewReader(invBytes))
	decoder.DisallowUnknownFields()
	validIdentity := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	if decoder.Decode(&inv) != nil || decoder.Decode(new(any)) != io.EOF || inv.Schema != Schema ||
		(inv.Authentication.State != "unsigned" && inv.Authentication.State != "signed") ||
		(inv.Authentication.State == "unsigned" && inv.Authentication.Identity != "") ||
		(inv.Authentication.State == "signed" && !validIdentity.MatchString(inv.Authentication.Identity)) {
		return Result{}, fmt.Errorf("%w: invalid inventory", ErrInvalid)
	}
	seen := map[string]bool{}
	for _, item := range inv.Files {
		data, exists := entries[item.Path]
		if !exists || seen[item.Path] || !validName(item.Path) || !allowedPayload(item.Path) || item.Size != int64(len(data)) {
			return Result{}, fmt.Errorf("%w: missing, duplicate, or conflicting inventory entry", ErrInvalid)
		}
		digest := sha256.Sum256(data)
		if item.SHA256 != hex.EncodeToString(digest[:]) {
			return Result{}, fmt.Errorf("%w: changed entry %q", ErrInvalid, item.Path)
		}
		seen[item.Path] = true
	}
	extra := 1
	status := "unsigned"
	if inv.Authentication.State == "signed" {
		extra++
		sig, exists := entries[SignatureName]
		if !exists {
			return Result{}, fmt.Errorf("%w: incomplete signed inventory", ErrInvalid)
		}
		status = "untrusted"
		if trustedPublicKey != "" {
			identity, err := signing.VerifyBytesWithFile(invBytes, string(sig), trustedPublicKey)
			if err != nil || identity != inv.Authentication.Identity {
				return Result{}, fmt.Errorf("%w: untrusted signing identity", ErrInvalid)
			}
			status = "verified"
		}
	} else if _, exists := entries[SignatureName]; exists {
		return Result{}, fmt.Errorf("%w: conflicting unsigned signature", ErrInvalid)
	}
	if len(seen)+extra != len(entries) || entries["assessment.json"] == nil || entries["index.html"] == nil {
		return Result{}, fmt.Errorf("%w: unexpected or missing entries", ErrInvalid)
	}
	digest := sha256.Sum256(invBytes)
	return Result{Inventory: inv, InventorySHA256: hex.EncodeToString(digest[:]), Status: status, Assessment: entries["assessment.json"]}, nil
}
