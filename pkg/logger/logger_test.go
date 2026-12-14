package logger_test

import (
	"os"
	"path/filepath"
	"testing"

	"network_routing_agent/pkg/config"
	"network_routing_agent/pkg/logger"
)

func TestConfigAndLogger(t *testing.T) {
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("failed to load shared config: %v", err)
	}
	if cfg.Project.Name != "network-routing-agent" {
		t.Fatalf("unexpected project name: %s", cfg.Project.Name)
	}

	log, err := logger.New(cfg, "go_smoke_test")
	if err != nil {
		t.Fatalf("failed to initialize go logger: %v", err)
	}

	log.Info("Go logger smoke test ok", map[string]interface{}{"runtime": "golang"}, "tr-smoke-go")
	log.Audit("GO_SETUP_VERIFY", "ALLOWED", "system", "127.0.0.1", "LOW", "tr-smoke-go", nil)

	sysLog := filepath.Join(cfg.LogDirPath(), cfg.Logging.SystemLogFile)
	if _, err := os.Stat(sysLog); err != nil {
		t.Fatalf("expected system log file at %s: %v", sysLog, err)
	}
}
