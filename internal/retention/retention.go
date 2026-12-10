package retention

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var runName = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}Z)-[a-f0-9]{12}$`)

type Removed struct {
	Path      string
	CreatedAt time.Time
}

func Purge(root string, cutoff time.Time) ([]Removed, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if absolute == string(filepath.Separator) || filepath.Dir(absolute) == absolute {
		return nil, errors.New("refusing retention cleanup at filesystem root")
	}
	entries, err := os.ReadDir(absolute)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var removed []Removed
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		match := runName.FindStringSubmatch(entry.Name())
		if match == nil {
			continue
		}
		createdAt, err := time.Parse("20060102T150405Z", match[1])
		if err != nil || !createdAt.Before(cutoff.UTC()) {
			continue
		}
		target := filepath.Join(absolute, entry.Name())
		if filepath.Dir(target) != absolute {
			return removed, fmt.Errorf("retention target escaped output directory: %s", target)
		}
		if err := os.RemoveAll(target); err != nil {
			return removed, err
		}
		removed = append(removed, Removed{Path: target, CreatedAt: createdAt})
	}
	return removed, nil
}
