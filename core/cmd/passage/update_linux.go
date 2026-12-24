package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// An update replaces the files while Passage runs. Then Passage stops, starts
// the new version on trial as a child, and when that runs, stops it and
// becomes it (exec), so the process that sign-in or a terminal started goes
// on. A new version that does not run is replaced by the old one again.
const (
	trialEnv   = "PASSAGE_UPDATE_TRIAL"  // set for the child on trial
	restartEnv = "PASSAGE_RESTART"       // "port token" of the window to take over
	failedEnv  = "PASSAGE_UPDATE_FAILED" // the old version is back
	healthFD   = 3                       // where the child on trial reports

	trialHealthDelay   = 5 * time.Second
	trialHealthTimeout = time.Minute
)

// startState is what an update tells the process it starts.
type startState struct {
	trial, failed bool
	port          int // of the window before the restart, or 0
	token         string
}

// takeStartState reads and clears the environment, so no child gets it.
func takeStartState() startState {
	s := startState{trial: os.Getenv(trialEnv) != "", failed: os.Getenv(failedEnv) != ""}
	if f := strings.Fields(os.Getenv(restartEnv)); len(f) == 2 {
		port, err := strconv.Atoi(f[0])
		raw, herr := hex.DecodeString(f[1])
		if err == nil && port > 0 && port < 1<<16 && herr == nil && len(raw) == 16 {
			s.port, s.token = port, f[1]
		}
	}
	os.Unsetenv(trialEnv)
	os.Unsetenv(failedEnv)
	os.Unsetenv(restartEnv)
	return s
}

// reportHealthy tells the process that started this trial that it runs.
func reportHealthy(ctx context.Context) {
	select {
	case <-time.After(trialHealthDelay):
	case <-ctx.Done():
		return
	}
	f := os.NewFile(healthFD, "health")
	fmt.Fprintln(f, "ok")
	f.Close()
}

// linuxUpdate is an installed update waiting for this process to shut down.
type linuxUpdate struct {
	exe             string
	restore, commit func() error
}

func linuxTarget() string {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		return "linux-" + runtime.GOARCH
	}
	return ""
}

func (linuxPlatform) updateTarget() string { return linuxTarget() }

// applyUpdate replaces the program's files and stops Passage; the restart
// follows (finishUpdate).
func (p linuxPlatform) applyUpdate(archive, version string) error {
	r := p.run
	r.mu.Lock() // quitting waits until the files are whole
	defer r.mu.Unlock()
	if r.stopped {
		return errors.New("Passage is stopping")
	}
	exe, err := programExe()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	if filepath.Base(exe) != "passage" {
		return p.manualUpdate(archive, version, dir)
	}
	stage, err := os.MkdirTemp(dir, ".passage-update-")
	if err != nil {
		return p.manualUpdate(archive, version, dir)
	}
	defer os.RemoveAll(stage)
	if err := extractLinuxUpdate(archive, version, runtime.GOARCH, stage); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, filepath.Join(stage, "passage-iroh"), "--version").Run(); err != nil {
		return fmt.Errorf("the new passage-iroh does not run: %w", err)
	}
	restore, commit, err := replaceFiles(dir, stage)
	if err != nil {
		return err
	}
	r.pending = &linuxUpdate{exe: exe, restore: restore, commit: commit}
	r.stop()
	return nil
}

// manualUpdate leaves the new archive in the download folder for a program
// whose files Passage cannot replace.
func (p linuxPlatform) manualUpdate(archive, version, dir string) error {
	_, t := p.run.app.localization()
	saved := filepath.Join(p.run.app.downloads(), fmt.Sprintf("passage-%s-%s.tar.gz", version, linuxTarget()))
	if err := copyFile(archive, saved); err != nil {
		p.run.app.event("update archive not saved: %v", err)
		saved = archive
	}
	if graphical() {
		_ = p.open(filepath.Dir(saved))
	}
	return manualInstall{t.F("update_manual_writable_linux", dir, saved)}
}

// finishUpdate runs after shutdown, when nothing of this process is left that
// the new version needs. args are this start's flags. It returns only when it
// cannot start anything.
func finishUpdate(u *linuxUpdate, args []string, port int, token string) error {
	// A signal ends this process now; the trial is in its group and gets it too.
	signal.Reset(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	env := append(os.Environ(), fmt.Sprintf("%s=%d %s", restartEnv, port, token))
	healthy, quit, err := tryUpdate(u.exe, args)
	switch {
	case quit: // the user stopped Passage during the trial
		return errors.Join(u.restore(), errors.New("stopped during the update"))
	case healthy:
		if err := u.commit(); err != nil {
			fmt.Fprintln(os.Stderr, "passage: old files not removed:", err)
		}
	default:
		fmt.Fprintln(os.Stderr, "passage: the new version did not start:", err)
		env = append(env, failedEnv+"=1")
		if err := u.restore(); err != nil {
			return fmt.Errorf("the previous version was not restored: %w", err)
		}
	}
	return syscall.Exec(u.exe, append([]string{u.exe}, args...), env)
}

// tryUpdate runs the new version until it reports that it works, then stops
// it. quit: it left on request before that.
func tryUpdate(exe string, args []string) (healthy, quit bool, err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return false, false, err
	}
	defer r.Close()
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), trialEnv+"=1")
	cmd.ExtraFiles = []*os.File{w} // descriptor healthFD
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err = cmd.Start()
	w.Close()
	if err != nil {
		return false, false, err
	}
	ok := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(r).ReadString('\n')
		ok <- line == "ok\n"
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case healthy = <-ok:
	case <-time.After(trialHealthTimeout):
	}
	if !healthy {
		// It closed the pipe or said nothing: an exit on request is status 0.
		select {
		case err = <-exited:
			return false, err == nil, err
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			<-exited
			return false, false, errors.New("no answer")
		}
	}
	cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(quitWaitLimit + 5*time.Second):
		cmd.Process.Kill()
		<-exited
	}
	return true, false, nil
}
