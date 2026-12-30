package execrunner

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ActiveProc struct {
	PID       int     `json:"pid"`
	PGID      int     `json:"pgid"`
	Command   string  `json:"command"`
	StartedAt float64 `json:"started_at"`
	Status    string  `json:"status"`
	cancel    context.CancelFunc
}

type RunResult struct {
	Success       bool    `json:"success"`
	ReturnCode    int     `json:"return_code"`
	Stdout        string  `json:"stdout"`
	Stderr        string  `json:"stderr"`
	TimedOut      bool    `json:"timed_out"`
	ExecutionTime float64 `json:"execution_time"`
	Timestamp     string  `json:"timestamp"`
}

type Runner struct {
	mu          sync.RWMutex
	active      map[int]*ActiveProc
	totalCmds   atomic.Int64
	successCmds atomic.Int64
	totalMs     atomic.Int64
	startedAt   time.Time
	DefaultCwd  string
}

func New(defaultCwd string) *Runner {
	return &Runner{
		active:     make(map[int]*ActiveProc),
		startedAt:  time.Now(),
		DefaultCwd: defaultCwd,
	}
}

// SplitShellArgs splits a flag string respecting single/double quotes and backslash escapes.
func SplitShellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	tokenStarted := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			tokenStarted = true
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			tokenStarted = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			tokenStarted = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			tokenStarted = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
			if tokenStarted {
				out = append(out, cur.String())
				cur.Reset()
				tokenStarted = false
			}
			continue
		}
		cur.WriteByte(ch)
		tokenStarted = true
	}
	if tokenStarted {
		out = append(out, cur.String())
	}
	return out
}

func (r *Runner) Execute(command string, timeoutSec int) RunResult {
	return r.runCmd("bash", []string{"-c", command}, command, timeoutSec)
}

// ExecuteArgs executes a binary directly without spawning a shell (immune to shell injection / $ expansion).
func (r *Runner) ExecuteArgs(bin string, argv []string, timeoutSec int) RunResult {
	display := bin
	if len(argv) > 0 {
		display = bin + " " + strings.Join(argv, " ")
	}
	return r.runCmd(bin, argv, display, timeoutSec)
}

func (r *Runner) runCmd(bin string, argv []string, displayCmd string, timeoutSec int) RunResult {
	if timeoutSec <= 0 {
		timeoutSec = 180
	}
	if timeoutSec > 600 {
		timeoutSec = 600
	}
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, argv...)
	if r.DefaultCwd != "" {
		cmd.Dir = r.DefaultCwd
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return RunResult{
			Success:       false,
			ReturnCode:    -1,
			Stderr:        err.Error(),
			ExecutionTime: math.Round(time.Since(t0).Seconds()*1000) / 1000,
			Timestamp:     time.Now().Format(time.RFC3339),
		}
	}

	pid := cmd.Process.Pid
	pgid := pid
	if g, err := syscall.Getpgid(pid); err == nil {
		pgid = g
	}

	ap := &ActiveProc{
		PID:       pid,
		PGID:      pgid,
		Command:   displayCmd,
		StartedAt: float64(t0.UnixNano()) / 1e9,
		Status:    "running",
		cancel:    cancel,
	}
	r.mu.Lock()
	r.active[pid] = ap
	r.mu.Unlock()

	err := cmd.Wait()

	r.mu.Lock()
	delete(r.active, pid)
	r.mu.Unlock()

	timedOut := ctx.Err() == context.DeadlineExceeded
	if timedOut {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}

	rc := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			rc = exitErr.ExitCode()
		} else {
			rc = -1
		}
	}

	elapsed := time.Since(t0)
	r.totalCmds.Add(1)
	r.totalMs.Add(elapsed.Milliseconds())
	ok := err == nil && !timedOut
	if ok {
		r.successCmds.Add(1)
	}

	outStr := stdout.String()
	errStr := stderr.String()
	if len(outStr) > 64000 {
		outStr = outStr[:64000] + fmt.Sprintf("\n... [truncated %d bytes]", len(outStr)-64000)
	}
	if len(errStr) > 16000 {
		errStr = errStr[len(errStr)-16000:]
	}

	return RunResult{
		Success:       ok,
		ReturnCode:    rc,
		Stdout:        outStr,
		Stderr:        errStr,
		TimedOut:      timedOut,
		ExecutionTime: math.Round(elapsed.Seconds()*1000) / 1000,
		Timestamp:     time.Now().Format(time.RFC3339),
	}
}

func (r *Runner) ListActive() []map[string]any {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]map[string]any, 0, len(r.active))
	now := float64(time.Now().UnixNano()) / 1e9
	for _, p := range r.active {
		out = append(out, map[string]any{
			"pid":         p.PID,
			"pgid":        p.PGID,
			"command":     p.Command,
			"status":      p.Status,
			"runtime_sec": math.Round((now-p.StartedAt)*10) / 10,
		})
	}
	return out
}

func (r *Runner) Terminate(pid int) map[string]any {
	r.mu.RLock()
	ap, tracked := r.active[pid]
	r.mu.RUnlock()
	if tracked {
		_ = syscall.Kill(-ap.PGID, syscall.SIGTERM)
		time.Sleep(150 * time.Millisecond)
		_ = syscall.Kill(-ap.PGID, syscall.SIGKILL)
		if ap.cancel != nil {
			ap.cancel()
		}
		return map[string]any{"success": true, "pid": pid, "pgid": ap.PGID, "message": "Terminated tracked process group"}
	}
	if pid <= 1 {
		return map[string]any{"success": false, "error": "Invalid PID"}
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return map[string]any{"success": false, "pid": pid, "error": err.Error()}
	}
	return map[string]any{"success": true, "pid": pid, "message": "Sent SIGTERM"}
}

func (r *Runner) Stats() map[string]any {
	tot := r.totalCmds.Load()
	suc := r.successCmds.Load()
	ms := r.totalMs.Load()
	avg := 0.0
	rate := 0.0
	if tot > 0 {
		avg = math.Round((float64(ms)/float64(tot)/1000.0)*100) / 100
		rate = math.Round((float64(suc)/float64(tot)*100.0)*10) / 10
	}
	return map[string]any{
		"commands_executed":      tot,
		"average_execution_time": fmt.Sprintf("%.2fs", avg),
		"success_rate":           fmt.Sprintf("%.1f%%", rate),
		"uptime_seconds":         math.Round(time.Since(r.startedAt).Seconds()*10) / 10,
	}
}
