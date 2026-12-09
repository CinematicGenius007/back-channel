package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedPackCases(t *testing.T) {
	data, err := os.ReadFile("testdata/packs/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name     string
		Accepted bool
		Files    map[string]string
		Sizes    map[string]int
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, content []byte) {
				t.Helper()
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			for name, content := range test.Files {
				write(name, []byte(content))
			}
			for name, size := range test.Sizes {
				write(name, make([]byte, size))
			}
			if _, err := loadPack(dir); (err == nil) != test.Accepted {
				t.Fatalf("accepted = %v, want %v (error: %v)", err == nil, test.Accepted, err)
			}
		})
	}
}
