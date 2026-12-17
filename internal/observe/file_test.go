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
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "old.txt"), []byte("moved"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "edit.txt"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}

	before, err := observe.Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "new.txt"), []byte("fresh"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "edit.txt"), []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "old.txt"), filepath.Join(root, "new-name.txt")); err != nil {
		t.Fatal(err)
	}
	// Two identical new files and one removed twin are not a rename.
	if err := os.WriteFile(filepath.Join(root, "twin-a"), []byte("twin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gone"), []byte("twin"), 0o600); err != nil {
		t.Fatal(err)
	}
	mid, err := observe.Scan(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "gone")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "twin-b"), []byte("twin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "twin-c"), []byte("twin"), 0o600); err != nil {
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
		if file.Path == "link" || file.From == "link" {
			t.Fatalf("symlink was reported: %+v", file)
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
