//go:build windows

package tunnel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A folder that is another process's working directory must survive a sweep.
func TestSweepIrohDirsKeepsWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	d := mkIrohDir(t, root, "iroh-a", time.Hour)
	wd, _ := os.Getwd()
	if err := os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 0 || !exists(filepath.Join(d, "iroh-secret.txt")) {
		t.Fatalf("removed %d from a folder in use", n)
	}
}
