package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// docs/engineering.md: the README contains no em dashes.
func TestReadmeHasNoEmDash(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.ContainsRune(line, '—') {
			t.Errorf("README.md:%d contains an em dash: %s", i+1, line)
		}
	}
}
