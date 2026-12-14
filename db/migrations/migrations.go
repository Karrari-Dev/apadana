package migrations

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"sort"
)

//go:embed *.sql
var Files embed.FS

type Entry struct {
	Name   string
	SHA256 string
}

func Manifest() ([]Entry, error) {
	names, err := fs.Glob(Files, "*.sql")
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(names))
	for _, name := range names {
		body, err := Files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(body))})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	for i := 1; i < len(entries); i++ {
		if entries[i-1].Name == entries[i].Name {
			return nil, fmt.Errorf("duplicate migration identity")
		}
	}
	return entries, nil
}
