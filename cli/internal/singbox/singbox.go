// Package singbox gets the sing-box binary that Ports run (ADR-0001).
package singbox

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Source says where the binary comes from: the one at Path if set, otherwise
// Release, kept in the state directory.
type Source struct {
	Path    string
	Release Release
}

// Ensure returns a sing-box that is safe to run, downloading it if needed. The
// caller must be the only user of stateDir.
func (s Source) Ensure(ctx context.Context, stateDir string) (string, error) {
	if s.Path != "" {
		// Absolute, so that a bare name is never looked up in PATH.
		bin, err := filepath.Abs(s.Path)
		if err != nil {
			return "", err
		}
		return bin, checkVersion(ctx, bin)
	}
	dir := filepath.Join(stateDir, "sing-box")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// A killed serve leaves its partial files behind.
	leftovers, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if err != nil {
		return "", err
	}
	for _, f := range leftovers {
		if err := os.Remove(f); err != nil {
			return "", err
		}
	}
	bin := filepath.Join(dir, "sing-box-"+Version)
	// The stored binary is hashed at every start, not trusted for being there.
	switch sum, err := hashFile(bin); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	case sum == s.Release.BinarySHA256:
		return bin, checkVersion(ctx, bin)
	default:
		log.Printf("%s does not match its pinned checksum; removing it", bin)
		if err := os.Remove(bin); err != nil {
			return "", err
		}
	}
	log.Printf("downloading sing-box %s from %s", Version, s.Release.URL)
	if err := s.Release.fetch(ctx, bin); err != nil {
		return "", fmt.Errorf("get sing-box %s: %w (to use a copy you already have: pfarm serve --sing-box <path>)", Version, err)
	}
	return bin, checkVersion(ctx, bin)
}

// fetch downloads the archive and puts its binary at dst. Nothing appears at dst
// unless both checksums match.
func (r Release) fetch(ctx context.Context, dst string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", r.URL, res.Status)
	}

	archive, err := os.CreateTemp(filepath.Dir(dst), "archive.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	// The limit is far above the real size; it only stops an endless answer.
	sum, err := copyHashed(archive, io.LimitReader(res.Body, 256<<20))
	if err != nil {
		return err
	}
	if sum != r.ArchiveSHA256 {
		return fmt.Errorf("checksum mismatch for %s: got %s, want %s", r.URL, sum, r.ArchiveSHA256)
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}

	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	entries := tar.NewReader(gz)
	for {
		header, err := entries.Next()
		if err == io.EOF {
			return errors.New("the archive holds no sing-box file")
		}
		if err != nil {
			return err
		}
		// Only this file is taken, under our own name: the Linux archives also
		// carry libcronet.so, which sing-box needs only for naive outbounds.
		if header.Typeflag == tar.TypeReg && path.Base(header.Name) == "sing-box" {
			break
		}
	}
	bin, err := os.CreateTemp(filepath.Dir(dst), "binary.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(bin.Name()) // fails harmlessly after the rename
	defer bin.Close()
	sum, err = copyHashed(bin, entries)
	if err != nil {
		return err
	}
	if sum != r.BinarySHA256 {
		return fmt.Errorf("checksum mismatch for the sing-box in %s: got %s, want %s", r.URL, sum, r.BinarySHA256)
	}
	if err := errors.Join(bin.Chmod(0o700), bin.Sync(), bin.Close()); err != nil {
		return err
	}
	return os.Rename(bin.Name(), dst)
}

func copyHashed(dst io.Writer, src io.Reader) (string, error) {
	h := sha256.New()
	_, err := io.Copy(io.MultiWriter(dst, h), src)
	return hex.EncodeToString(h.Sum(nil)), err
}

func hashFile(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return copyHashed(io.Discard, f)
}

// checkVersion runs `<bin> version`.
func checkVersion(ctx context.Context, bin string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "version")
	cmd.WaitDelay = time.Second // a child of bin may keep the pipe open
	out, err := cmd.Output()
	if err == nil {
		err = checkOutput(string(out))
	}
	if err != nil {
		return fmt.Errorf("cannot use sing-box at %s: %w", bin, err)
	}
	return nil
}

var (
	versionLine = regexp.MustCompile(`sing-box version (\S+)`)
	tagsLine    = regexp.MustCompile(`Tags:[ \t]*(.*)`)
)

func checkOutput(out string) error {
	version := "unknown"
	if m := versionLine.FindStringSubmatch(out); m != nil {
		version = m[1]
	}
	if version != Version {
		return fmt.Errorf("it is version %s, pfarm needs %s", version, Version)
	}
	var tags []string
	if m := tagsLine.FindStringSubmatch(out); m != nil {
		tags = strings.Split(strings.TrimSpace(m[1]), ",")
	}
	var missing []string
	for _, tag := range []string{"with_gvisor", "with_wireguard", "with_openvpn"} {
		if !slices.Contains(tags, tag) {
			missing = append(missing, tag)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("it was built without %s", strings.Join(missing, ", "))
	}
	return nil
}
