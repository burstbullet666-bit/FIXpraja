package license

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"fixpraja-core/internal/config"
)

type VerifyResult struct {
	Allowed   bool   `json:"allowed"`
	Mode      string `json:"mode"`
	MachineID string `json:"machine_id,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

func Verify(cfg *config.Config) VerifyResult {
	mode := strings.ToLower(cfg.Get("FIXPRAJA_LICENSE_MODE", "disabled"))
	if mode == "" || mode == "disabled" || mode == "off" || mode == "dev" {
		return VerifyResult{Allowed: true, Mode: "disabled", Detail: "stage-1/2 dev mode"}
	}
	nativeBin := filepath.Join(cfg.RootDir, "cpp_native", "license_gate")
	if st, err := os.Stat(nativeBin); err == nil && !st.IsDir() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, nativeBin, "--verify")
		cmd.Env = append(os.Environ(), "FIXPRAJA_LICENSE_KEY="+cfg.GetRaw("FIXPRAJA_LICENSE_KEY"))
		out, err := cmd.Output()
		if err != nil {
			return VerifyResult{Allowed: false, Mode: mode, Detail: fmt.Sprintf("license_gate error: %v", err)}
		}
		var res VerifyResult
		if err := json.Unmarshal(out, &res); err != nil {
			return VerifyResult{Allowed: false, Mode: mode, Detail: "invalid license_gate JSON output"}
		}
		res.Mode = mode
		return res
	}
	return VerifyResult{Allowed: false, Mode: mode, Detail: "FIXPRAJA_LICENSE_MODE enabled but cpp_native/license_gate binary missing"}
}
