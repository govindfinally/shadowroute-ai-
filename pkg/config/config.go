// Package config loads the shared config/config.json and .env / NRA_* environment
// overrides so Go services (VPN tunnels, packet engines, CLI tools) share the exact
// same configuration contract as the Python AI agent runtime.
package config

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

type ProjectSettings struct {
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Version     string `json:"version"`
}

type LoggingSettings struct {
	Level         string `json:"level"`
	Format        string `json:"format"`
	ConsoleOutput bool   `json:"console_output"`
	LogDir        string `json:"log_dir"`
	SystemLogFile string `json:"system_log_file"`
	AuditLogFile  string `json:"audit_log_file"`
	MaxBytes      int64  `json:"max_bytes"`
	BackupCount   int    `json:"backup_count"`
}

type NetworkScopeSettings struct {
	AuthorizedCIDRs          []string `json:"authorized_cidrs"`
	ProtectedPorts           []int    `json:"protected_ports"`
	RestrictedPorts          []int    `json:"restricted_ports"`
	DefaultCommandTimeoutSec int      `json:"default_command_timeout_sec"`
}

type RuntimeSettings struct {
	PythonServiceName                string `json:"python_service_name"`
	GoServiceName                    string `json:"go_service_name"`
	PluginsDir                       string `json:"plugins_dir"`
	KaliContainerName                string `json:"kali_container_name"`
	RequireHumanApprovalForMutations bool   `json:"require_human_approval_for_mutations"`
}

type AppConfig struct {
	RootDir      string               `json:"-"`
	Project      ProjectSettings      `json:"project"`
	Logging      LoggingSettings      `json:"logging"`
	NetworkScope NetworkScopeSettings `json:"network_scope"`
	Runtime      RuntimeSettings      `json:"runtime"`
}

func (c *AppConfig) LogDirPath() string {
	if filepath.IsAbs(c.Logging.LogDir) {
		return c.Logging.LogDir
	}
	return filepath.Join(c.RootDir, c.Logging.LogDir)
}

func FindWorkspaceRoot(startDir string) string {
	dir := startDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "."
		}
		dir = wd
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	curr := abs
	for {
		candidate := filepath.Join(curr, "config", "config.json")
		if _, err := os.Stat(candidate); err == nil {
			return curr
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			break
		}
		curr = parent
	}
	return abs
}

func loadDotEnv(path string) map[string]string {
	out := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		out[k] = v
	}
	return out
}

func Load(customConfigPath string) (*AppConfig, error) {
	root := FindWorkspaceRoot("")
	cfgPath := customConfigPath
	if cfgPath == "" {
		cfgPath = filepath.Join(root, "config", "config.json")
	} else {
		root = FindWorkspaceRoot(filepath.Dir(cfgPath))
	}

	cfg := &AppConfig{
		RootDir: root,
		Project: ProjectSettings{
			Name:        "network-routing-agent",
			Environment: "development",
			Version:     "0.1.0",
		},
		Logging: LoggingSettings{
			Level:         "INFO",
			Format:        "json",
			ConsoleOutput: true,
			LogDir:        "logs",
			SystemLogFile: "system.jsonl",
			AuditLogFile:  "audit.jsonl",
			MaxBytes:      10485760,
			BackupCount:   5,
		},
		Runtime: RuntimeSettings{
			PythonServiceName:                "py-agent",
			GoServiceName:                    "go-netcore",
			PluginsDir:                       "plugins",
			KaliContainerName:                "nra-kali-sandbox",
			RequireHumanApprovalForMutations: true,
		},
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}

	dotEnv := loadDotEnv(filepath.Join(root, ".env"))
	getEnv := func(key string) string {
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return dotEnv[key]
	}

	if v := getEnv("NRA_ENV"); v != "" {
		cfg.Project.Environment = v
	}
	if v := getEnv("NRA_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = strings.ToUpper(v)
	}
	if v := getEnv("NRA_LOG_FORMAT"); v != "" {
		cfg.Logging.Format = strings.ToLower(v)
	}
	if v := getEnv("NRA_LOG_DIR"); v != "" {
		cfg.Logging.LogDir = v
	}
	if v := getEnv("NRA_KALI_CONTAINER"); v != "" {
		cfg.Runtime.KaliContainerName = v
	}
	if v := getEnv("NRA_REQUIRE_APPROVAL"); v != "" {
		lower := strings.ToLower(v)
		cfg.Runtime.RequireHumanApprovalForMutations = (lower == "1" || lower == "true" || lower == "yes")
	}

	return cfg, nil
}
