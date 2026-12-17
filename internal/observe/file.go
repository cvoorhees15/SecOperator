// Package observe collects events inside one session root.
package observe

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Change is how a regular file changed inside the watched root.
type Change string

const (
	// Created means the file was not present in the previous snapshot.
	Created Change = "created"
	// Overwritten means the same path now has different contents.
	Overwritten Change = "overwritten"
	// Renamed means one file path replaced another and the contents match.
	Renamed Change = "renamed"
)

// File is one regular-file change confined to the watch root.
// Path and From are relative to that root.
type File struct {
	Change Change
	Path   string
	From   string
}

// Snapshot is the set of regular files under one root at one moment.
type Snapshot struct {
	root  string
	files map[string]identity
}

type identity struct {
	sum  [sha256.Size]byte
	size int64
}

// Scan records regular files under root.
// Symlinks are not followed. A path that escapes root after cleaning fails the scan.
func Scan(ctx context.Context, root string) (Snapshot, error) {
	if ctx.Err() != nil {
		return Snapshot{}, ctx.Err()
	}
	resolved, err := resolveRoot(root)
	if err != nil {
		return Snapshot{}, fmt.Errorf("scan session root: %w", err)
	}
	files := make(map[string]identity)
	err = filepath.WalkDir(resolved, func(path string, d os.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		if path == resolved {
			return nil
		}
		rel, err := relative(resolved, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// WalkDir does not follow symlinks. Skip them so a link cannot pull a
		// file from outside the session root into the snapshot.
		if info.Mode()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		id, err := hashFile(ctx, path)
		if err != nil {
			return err
		}
		files[rel] = id
		return nil
	})
	if err != nil {
		return Snapshot{}, fmt.Errorf("scan session root: %w", err)
	}
	return Snapshot{root: resolved, files: files}, nil
}

// Changes reports regular files created, overwritten, or renamed since s.
// A disappeared path is a rename only when exactly one new path has the same contents.
func (s Snapshot) Changes(next Snapshot) ([]File, error) {
	if s.root == "" || next.root == "" {
		return nil, errors.New("snapshot is missing")
	}
	if s.root != next.root {
		return nil, errors.New("snapshots are from different roots")
	}
	var created []string
	var overwritten []File
	disappeared := make(map[identity][]string)
	for path, id := range s.files {
		nextID, ok := next.files[path]
		if !ok {
			disappeared[id] = append(disappeared[id], path)
			continue
		}
		if id != nextID {
			overwritten = append(overwritten, File{Change: Overwritten, Path: path})
		}
	}
	appeared := make(map[identity][]string)
	for path, id := range next.files {
		if _, ok := s.files[path]; ok {
			continue
		}
		appeared[id] = append(appeared[id], path)
	}
	renamed := make(map[string]string) // new path -> old path
	for id, oldPaths := range disappeared {
		newPaths := appeared[id]
		if len(oldPaths) != 1 || len(newPaths) != 1 {
			continue
		}
		renamed[newPaths[0]] = oldPaths[0]
		delete(appeared, id)
	}
	for _, paths := range appeared {
		created = append(created, paths...)
	}
	var out []File
	out = append(out, overwritten...)
	for _, path := range created {
		out = append(out, File{Change: Created, Path: path})
	}
	for path, from := range renamed {
		out = append(out, File{Change: Renamed, Path: path, From: from})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			return out[i].From < out[j].From
		}
		return out[i].Path < out[j].Path
	})
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func resolveRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("session root is not a directory")
	}
	return resolved, nil
}

func relative(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", fmt.Errorf("path %s: %w", path, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %s is outside the session root", path)
	}
	return rel, nil
}

func hashFile(ctx context.Context, path string) (identity, error) {
	if err := ctx.Err(); err != nil {
		return identity{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return identity{}, err
	}
	defer f.Close()
	sum := sha256.New()
	// A large file must not keep the scan running after the session stops.
	n, err := io.Copy(sum, cancelReader{ctx: ctx, r: f})
	if err != nil {
		return identity{}, err
	}
	var id identity
	copy(id.sum[:], sum.Sum(nil))
	id.size = n
	return id, nil
}

// cancelReader stops a file read when ctx is done.
type cancelReader struct {
	ctx context.Context
	r   io.Reader
}

func (c cancelReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
