package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLayer2BesideShippedLayout(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, filepath.Join(root, "tool", "layer2"))
	if got := layer2Beside(filepath.Join(root, "tool")); got != filepath.Join(root, "tool", "layer2") {
		t.Errorf("got %q", got)
	}
}

// A binary copied on its own must not pick up a layer2 folder in its parent.
func TestLayer2BesideIgnoresParentOutsideRepo(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, filepath.Join(root, "tools"), filepath.Join(root, "layer2"))
	if got := layer2Beside(filepath.Join(root, "tools")); got != "" {
		t.Errorf("picked up %q", got)
	}
	// Named "releases" but not beside the source tree: still not accepted.
	mkdirs(t, filepath.Join(root, "releases"))
	if got := layer2Beside(filepath.Join(root, "releases")); got != "" {
		t.Errorf("picked up %q", got)
	}
}

func TestLayer2BesideRepoLayout(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, filepath.Join(root, "releases"), filepath.Join(root, "layer2"), filepath.Join(root, "layer1"))
	if err := os.WriteFile(filepath.Join(root, "layer1", "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := layer2Beside(filepath.Join(root, "releases")); got != filepath.Join(root, "releases", "..", "layer2") {
		t.Errorf("got %q", got)
	}
}

func TestHomeRelative(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	got := homeRelative(filepath.Join(home, "Downloads", "r.json"))
	want := "~/Downloads/r.json"
	if runtime.GOOS == "windows" {
		want = `%USERPROFILE%\Downloads\r.json`
	}
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	other := filepath.Join(filepath.Dir(home), "elsewhere", "r.json")
	if got := homeRelative(other); got != other {
		t.Errorf("a path outside the home folder must stay as is: %q", got)
	}
}
