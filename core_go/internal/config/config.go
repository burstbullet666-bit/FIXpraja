package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type Config struct {
	mu       sync.RWMutex
	RootDir  string
	EnvFile  string
	DataDir  string
	LogsDir  string
	PidsDir  string
	RegFile  string
	BurpDir  string
	Values   map[string]string
	APIKey   string
}

func ResolveRoot() string {
	if env := strings.TrimSpace(os.Getenv("FIXPRAJA_HOME")); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		if realExe, err := filepath.EvalSymlinks(exe); err == nil {
			exe = realExe
		}
		cand := filepath.Dir(filepath.Dir(exe))
		if _, err := os.Stat(filepath.Join(cand, "fixpraja.py")); err == nil {
			return cand
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(cwd, "fixpraja.py")); err == nil {
			return cwd
		}
		parent := filepath.Dir(cwd)
		if _, err := os.Stat(filepath.Join(parent, "fixpraja.py")); err == nil {
			return parent
		}
	}
	return "."
}

func ParseEnvFile(path string) map[string]string {
	out := make(map[string]string)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

func Load(root string) *Config {
	if root == "" {
		root = ResolveRoot()
	}
	c := &Config{
		RootDir: root,
		EnvFile: filepath.Join(root, "config", "fixpraja.env"),
		DataDir: filepath.Join(root, "data"),
		LogsDir: filepath.Join(root, "logs"),
		PidsDir: filepath.Join(root, "runtime", "pids"),
		RegFile: filepath.Join(root, "runtime", "pids", "registry.json"),
		BurpDir: filepath.Join(root, "data", "burp"),
		Values:  make(map[string]string),
	}
	c.Reload()
	c.APIKey = c.ensureAPIKey()
	return c
}

func (c *Config) Reload() {
	merged := ParseEnvFile(filepath.Join(c.RootDir, "config", "fixpraja.env.example"))
	for k, v := range ParseEnvFile(c.EnvFile) {
		merged[k] = v
	}
	for _, kv := range os.Environ() {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			k, v := kv[:idx], kv[idx+1:]
			if _, exists := merged[k]; exists || strings.HasPrefix(k, "FIXPRAJA_") || strings.HasPrefix(k, "BURP_") || strings.HasPrefix(k, "HEXSTRIKE_") || strings.HasPrefix(k, "PY_WORKER_") || strings.HasPrefix(k, "WAF_") || strings.HasPrefix(k, "FAST_CDP_") || strings.HasPrefix(k, "OAUTH_") || strings.HasPrefix(k, "MCP_") || strings.HasPrefix(k, "TUNNEL_") || strings.HasPrefix(k, "NGROK_") || strings.HasPrefix(k, "CF_") {
				merged[k] = v
			}
		}
	}
	c.mu.Lock()
	c.Values = merged
	c.mu.Unlock()
}

func (c *Config) ensureAPIKey() string {
	rel := c.Get("HEXSTRIKE_API_KEY_FILE", "data/api_key.txt")
	keyPath := rel
	if !filepath.IsAbs(keyPath) {
		keyPath = filepath.Join(c.RootDir, rel)
	}
	if b, err := os.ReadFile(keyPath); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	_ = os.MkdirAll(filepath.Dir(keyPath), 0o755)
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	key := hex.EncodeToString(buf)
	_ = os.WriteFile(keyPath, []byte(key+"\n"), 0o600)
	return key
}

func (c *Config) Get(key, def string) string {
	c.mu.RLock()
	v, ok := c.Values[key]
	c.mu.RUnlock()
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

func (c *Config) GetRaw(key string) string {
	c.mu.RLock()
	v := c.Values[key]
	c.mu.RUnlock()
	return strings.TrimSpace(v)
}

func (c *Config) GetInt(key string, def int) int {
	s := c.Get(key, "")
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func (c *Config) GetBool(key string, def bool) bool {
	s := strings.ToLower(c.Get(key, ""))
	if s == "" {
		return def
	}
	switch s {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func (c *Config) BindHost() string {
	return c.Get("FIXPRAJA_BIND_HOST", "127.0.0.1")
}

var splitRe = regexp.MustCompile(`[,;\r\n]+`)

func (c *Config) GetProviderKeys(baseKey string) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		for _, part := range splitRe.Split(raw, -1) {
			s := strings.Trim(strings.TrimSpace(part), `"'`)
			if s != "" && !strings.Contains(s, "••••") && !strings.Contains(s, "****") && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	add(c.Values[baseKey])
	for i := 1; i <= 10; i++ {
		add(c.Values[baseKey+"_"+strconv.Itoa(i)])
	}
	return out
}

func (c *Config) UpdateEnv(updates map[string]string) error {
	if len(updates) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	var lines []string
	if b, err := os.ReadFile(c.EnvFile); err == nil {
		lines = strings.Split(string(b), "\n")
	} else if b2, err2 := os.ReadFile(filepath.Join(c.RootDir, "config", "fixpraja.env.example")); err2 == nil {
		lines = strings.Split(string(b2), "\n")
	}

	written := make(map[string]bool)
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") || !strings.Contains(trim, "=") {
			continue
		}
		k := strings.TrimSpace(trim[:strings.IndexByte(trim, '=')])
		if newVal, ok := updates[k]; ok {
			lines[i] = k + "=" + newVal
			written[k] = true
			c.Values[k] = newVal
		}
	}
	for k, v := range updates {
		if !written[k] {
			lines = append(lines, k+"="+v)
			c.Values[k] = v
		}
	}
	_ = os.MkdirAll(filepath.Dir(c.EnvFile), 0o755)
	body := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return os.WriteFile(c.EnvFile, []byte(body), 0o600)
}
