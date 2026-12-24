//go:build !windows

package main

// The Linux app's update: checking the release archive and swapping the
// program's files. Nothing here is Linux only, so the tests run on macOS too.

import (
	"archive/tar"
	"compress/gzip"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
)

const maxLinuxArchive = 512 << 20 // unpacked

// linuxUpdateFiles are the files of a release archive; the program itself is
// replaced last. LICENSE may be absent from the program's folder.
var linuxUpdateFiles = []string{"passage-iroh", "LICENSE", "passage"}

// extractLinuxUpdate checks a release archive and writes its files into the
// empty folder stage: only the known regular files, in the folder named for
// this version and processor, with programs built for it.
func extractLinuxUpdate(archive, version, arch, stage string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("invalid update archive: %w", err)
	}
	top := fmt.Sprintf("passage-%s-linux-%s", version, arch)
	seen := map[string]bool{}
	total := int64(0)
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid update archive: %w", err)
		}
		if h.Typeflag == tar.TypeDir && path.Clean(h.Name) == top {
			continue
		}
		dir, name := path.Split(h.Name)
		if h.Typeflag != tar.TypeReg || dir != top+"/" || !slices.Contains(linuxUpdateFiles, name) || seen[name] {
			return fmt.Errorf("unexpected entry in update archive: %q", h.Name)
		}
		if h.Size < 0 || h.Size > maxLinuxArchive-total {
			return errors.New("update archive too large")
		}
		total += h.Size
		seen[name] = true
		mode := os.FileMode(0o755)
		if name == "LICENSE" {
			mode = 0o644
		}
		out, err := os.OpenFile(filepath.Join(stage, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = io.CopyN(out, r, h.Size)
		if err == nil {
			err = out.Chmod(mode) // the umask does not decide
		}
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	for _, name := range []string{"passage", "passage-iroh"} {
		if !seen[name] {
			return fmt.Errorf("%s is missing from the update archive", name)
		}
		if err := checkELF(filepath.Join(stage, name), arch); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func checkELF(file, arch string) error {
	f, err := elf.Open(file)
	if err != nil {
		return fmt.Errorf("not a Linux program: %w", err)
	}
	defer f.Close()
	want, ok := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if !ok || f.Machine != want || f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return fmt.Errorf("not a %s program", arch)
	}
	return nil
}

// replaceFiles moves the staged files over those in dir, each in one rename,
// so the program is never missing. The old files stay beside as .old until
// commit; restore puts them back.
func replaceFiles(dir, stage string) (restore, commit func() error, err error) {
	type replaced struct {
		path, backup string // backup is "" for a file that was not there
	}
	var done []replaced
	restore = func() error {
		var failed error
		for i := len(done) - 1; i >= 0; i-- {
			r := done[i]
			var err error
			if r.backup == "" {
				err = os.Remove(r.path)
			} else {
				err = os.Rename(r.backup, r.path)
			}
			failed = errors.Join(failed, err)
		}
		done = nil
		return failed
	}
	commit = func() error {
		var failed error
		for _, r := range done {
			if r.backup != "" {
				failed = errors.Join(failed, os.Remove(r.backup))
			}
		}
		done = nil
		return failed
	}
	for _, name := range linuxUpdateFiles {
		src, dst := filepath.Join(stage, name), filepath.Join(dir, name)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		r := replaced{path: dst}
		switch _, err := os.Lstat(dst); {
		case err == nil:
			r.backup = dst + ".old"
			if err := keepCopy(dst, r.backup); err != nil {
				return nil, nil, errors.Join(err, restore())
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, nil, errors.Join(err, restore())
		case name == "LICENSE":
			continue // the folder may be shared with other programs
		}
		if err := os.Rename(src, dst); err != nil {
			if r.backup != "" {
				os.Remove(r.backup)
			}
			return nil, nil, errors.Join(err, restore())
		}
		done = append(done, r)
	}
	return restore, commit, nil
}

// keepCopy makes backup the file at path, which stays where it is.
func keepCopy(path, backup string) error {
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if os.Link(path, backup) == nil {
		return nil
	}
	// A filesystem without hard links.
	return copyFile(path, backup)
}

// copyFile writes a copy of from at to, keeping its permissions.
func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fi.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
