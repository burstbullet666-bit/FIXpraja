package registry

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Entry struct {
	PID       int     `json:"pid"`
	PGID      int     `json:"pgid"`
	Port      int     `json:"port"`
	StartedAt float64 `json:"started_at"`
	Cmd       string  `json:"cmd"`
}

type Store struct {
	RegFile  string
	LockFile string
}

func NewStore(pidsDir string) *Store {
	return &Store{
		RegFile:  filepath.Join(pidsDir, "registry.json"),
		LockFile: filepath.Join(pidsDir, "registry.lock"),
	}
}

func (s *Store) withLock(exclusive bool, fn func() error) error {
	_ = os.MkdirAll(filepath.Dir(s.RegFile), 0o755)
	lf, err := os.OpenFile(s.LockFile, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return fn()
	}
	defer lf.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	_ = syscall.Flock(int(lf.Fd()), how)
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func (s *Store) Load() map[string]Entry {
	out := make(map[string]Entry)
	_ = s.withLock(false, func() error {
		b, err := os.ReadFile(s.RegFile)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(b, &out)
		return nil
	})
	return out
}

func (s *Store) Save(entries map[string]Entry) error {
	return s.withLock(true, func() error {
		b, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return err
		}
		b = append(b, '\n')
		tmp := s.RegFile + ".tmp"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, s.RegFile)
	})
}

func (s *Store) Set(key string, e Entry) error {
	return s.withLock(true, func() error {
		cur := make(map[string]Entry)
		if b, err := os.ReadFile(s.RegFile); err == nil {
			_ = json.Unmarshal(b, &cur)
		}
		cur[key] = e
		b, err := json.MarshalIndent(cur, "", "  ")
		if err != nil {
			return err
		}
		b = append(b, '\n')
		tmp := s.RegFile + ".tmp"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, s.RegFile)
	})
}

func (s *Store) Delete(key string) error {
	return s.withLock(true, func() error {
		cur := make(map[string]Entry)
		if b, err := os.ReadFile(s.RegFile); err == nil {
			_ = json.Unmarshal(b, &cur)
		}
		delete(cur, key)
		b, err := json.MarshalIndent(cur, "", "  ")
		if err != nil {
			return err
		}
		b = append(b, '\n')
		tmp := s.RegFile + ".tmp"
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, s.RegFile)
	})
}

func IsPIDAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && err != syscall.EPERM {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(b)
	if rp := strings.LastIndexByte(s, ')'); rp > 0 && rp+2 < len(s) {
		state := s[rp+2]
		if state == 'Z' || state == 'X' {
			return false
		}
	}
	return true
}

func GetPIDRSSMB(pid int) float64 {
	if pid <= 1 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "VmRSS:") {
			fields := strings.Fields(ln)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return math.Round((kb/1024.0)*10) / 10
				}
			}
		}
	}
	return 0
}

func ReadSystemUptimeSec() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func GetPIDUptimeSec(pid int, sysUptime float64) float64 {
	if pid <= 1 || sysUptime <= 0 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	rp := strings.LastIndexByte(s, ')')
	if rp < 0 || rp+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[rp+2:])
	// Field 22 (starttime) is index 19 after ') ' (field 3 is index 0)
	if len(fields) <= 19 {
		return 0
	}
	startTicks, err := strconv.ParseFloat(fields[19], 64)
	if err != nil {
		return 0
	}
	up := sysUptime - (startTicks / 100.0)
	if up < 0 {
		return 0
	}
	return math.Round(up*10) / 10
}

func CheckTCP(host string, port int, timeout time.Duration) bool {
	if port <= 0 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

var (
	cpuMu        sync.Mutex
	prevCPUTotal uint64
	prevCPUIdle  uint64
	lastCPUPct   float64
)

func readCPUJiffies() (total uint64, idle uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	firstLine, _, _ := strings.Cut(string(b), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return total, idle, total > 0
}

func sampleCPUPercent() float64 {
	cpuMu.Lock()
	defer cpuMu.Unlock()
	tot, idle, ok := readCPUJiffies()
	if !ok {
		return lastCPUPct
	}
	if prevCPUTotal > 0 && tot > prevCPUTotal {
		dt := float64(tot - prevCPUTotal)
		di := float64(idle - prevCPUIdle)
		pct := (dt - di) / dt * 100.0
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		lastCPUPct = math.Round(pct*10) / 10
	}
	prevCPUTotal = tot
	prevCPUIdle = idle
	return lastCPUPct
}

type SystemMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	MemoryUsedMB  float64 `json:"memory_used_mb"`
	MemoryTotalMB float64 `json:"memory_total_mb"`
	DiskUsage     float64 `json:"disk_usage"`
}

func ReadSystemMetrics(path string) SystemMetrics {
	m := SystemMetrics{CPUPercent: sampleCPUPercent()}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, avail float64
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseFloat(f[1], 64)
			if strings.HasPrefix(ln, "MemTotal:") {
				total = v
			} else if strings.HasPrefix(ln, "MemAvailable:") {
				avail = v
			}
		}
		if total > 0 {
			used := total - avail
			m.MemoryTotalMB = math.Round((total/1024.0)*10) / 10
			m.MemoryUsedMB = math.Round((used/1024.0)*10) / 10
			m.MemoryPercent = math.Round((used/total*100.0)*10) / 10
		}
	}
	var st syscall.Statfs_t
	if path == "" {
		path = "/"
	}
	if err := syscall.Statfs(path, &st); err == nil && st.Blocks > 0 {
		used := float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100.0
		m.DiskUsage = math.Round(used*10) / 10
	}
	return m
}
