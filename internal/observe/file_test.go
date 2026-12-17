package observe_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cvoorhees/secoperator/internal/observe"
)

func TestScanAndChanges(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("same"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "old.txt"), []byte("moved"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "edit.txt"), []byte("before"), 0o755); err != nil {
		t.Fatal(err)
	}

	before, err := observe.Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "new.txt"), []byte("fresh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "edit.txt"), []byte("after"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "drop.exe"), []byte("MZ\x00\x00payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "old.txt"), filepath.Join(root, "new-name.txt")); err != nil {
		t.Fatal(err)
	}
	// Two identical new files and one removed twin are not a rename.
	if err := os.WriteFile(filepath.Join(root, "twin-a"), []byte("twin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gone"), []byte("twin"), 0o755); err != nil {
		t.Fatal(err)
	}
	mid, err := observe.Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "gone")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "twin-b"), []byte("twin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "twin-c"), []byte("twin"), 0o755); err != nil {
		t.Fatal(err)
	}
	after, err := observe.Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}

	first, err := before.Changes(mid)
	if err != nil {
		t.Fatal(err)
	}
	want := []observe.File{
		{Change: observe.Created, Path: "drop.exe"},
		{Change: observe.Overwritten, Path: "edit.txt"},
		{Change: observe.Created, Path: "gone"},
		{Change: observe.Renamed, Path: "new-name.txt", From: "old.txt"},
		{Change: observe.Created, Path: filepath.Join("sub", "new.txt")},
		{Change: observe.Created, Path: "twin-a"},
	}
	if !sameFiles(first, want) {
		t.Fatalf("changes = %+v, want %+v", first, want)
	}
	for _, file := range first {
		if file.Path == "link" || file.From == "link" || file.Path == "notes.txt" {
			t.Fatalf("non-executable was reported: %+v", file)
		}
	}

	second, err := mid.Changes(after)
	if err != nil {
		t.Fatal(err)
	}
	want = []observe.File{
		{Change: observe.Created, Path: "twin-b"},
		{Change: observe.Created, Path: "twin-c"},
	}
	if !sameFiles(second, want) {
		t.Fatalf("ambiguous rename = %+v", second)
	}

	unchanged, err := after.Changes(after)
	if err != nil {
		t.Fatal(err)
	}
	if len(unchanged) != 0 {
		t.Fatalf("unchanged = %+v", unchanged)
	}
}

func TestScanRejectsMissingRootAndCanceledContext(t *testing.T) {
	_, err := observe.Scan(context.Background(), filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatal("Scan accepted a missing root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = observe.Scan(ctx, t.TempDir())
	if err != context.Canceled {
		t.Fatalf("Scan() error = %v", err)
	}
}

func TestChangesRejectsMismatchedSnapshots(t *testing.T) {
	ctx := context.Background()
	a, err := observe.Scan(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, err := observe.Scan(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Changes(b); err == nil {
		t.Fatal("Changes accepted snapshots from different roots")
	}
	var zero observe.Snapshot
	if _, err := a.Changes(zero); err == nil {
		t.Fatal("Changes accepted a zero snapshot")
	}
}

func TestExecutable(t *testing.T) {
	macho64 := []byte{0xcf, 0xfa, 0xed, 0xfe}
	tests := []struct {
		name string
		mode os.FileMode
		hdr  []byte
		want bool
	}{
		{name: "text", mode: 0o644, hdr: []byte("hello"), want: false},
		{name: "execute bit", mode: 0o755, hdr: []byte("hello"), want: true},
		{name: "pe", mode: 0o644, hdr: []byte("MZ\x00\x00"), want: true},
		{name: "elf", mode: 0o644, hdr: []byte{0x7f, 'E', 'L', 'F'}, want: true},
		{name: "shebang", mode: 0o644, hdr: []byte("#!/bin/sh\n"), want: true},
		{name: "mach-o", mode: 0o644, hdr: macho64, want: true},
		{name: "source", mode: 0o644, hdr: []byte("package main\n"), want: false},
		{name: "directory", mode: os.ModeDir | 0o755, hdr: []byte("MZ"), want: false},
		{name: "empty", mode: 0o644, hdr: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := observe.Executable(tt.mode, tt.hdr); got != tt.want {
				t.Fatalf("Executable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func sameFiles(got, want []observe.File) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
