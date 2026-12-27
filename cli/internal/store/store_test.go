package store

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWriteFileReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	if err := WriteFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if os.SameFile(before, after) {
		t.Error("written in place, not renamed over")
	}
	if got, _ := os.ReadFile(path); string(got) != "new" || after.Mode().Perm() != 0o600 {
		t.Errorf("content %q mode %o", got, after.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil || s.Version != Version {
		t.Fatalf("empty directory: %+v, %v", s, err)
	}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(dir); err != nil || !reflect.DeepEqual(got, s) {
		t.Errorf("Load = %+v, %v", got, err)
	}
}
