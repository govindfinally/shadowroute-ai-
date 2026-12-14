// Package logger provides thread-safe, size-rotating JSONL system and security
// audit loggers for Go services (VPNs, packet routers, CLI tools).
// It emits the exact same JSON schema as Python's infra/logger.py so logs from
// both runtimes interleave cleanly in logs/system.jsonl and logs/audit.jsonl.
package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"network_routing_agent/pkg/config"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func parseLevel(raw string) Level {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "DEBUG":
		return LevelDebug
	case "WARN", "WARNING":
		return LevelWarn
	case "ERROR":
		return LevelError
	default:
		return LevelInfo
	}
}

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	default:
		return "INFO"
	}
}

type LogEntry struct {
	Timestamp string                 `json:"timestamp"`
	Level     string                 `json:"level"`
	Service   string                 `json:"service"`
	Component string                 `json:"component"`
	Message   string                 `json:"message"`
	TraceID   string                 `json:"trace_id,omitempty"`
	Fields    map[string]interface{} `json:"fields,omitempty"`
}

type rotatingWriter struct {
	mu          sync.Mutex
	filePath    string
	maxBytes    int64
	backupCount int
}

func newRotatingWriter(path string, maxBytes int64, backupCount int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return &rotatingWriter{
		filePath:    path,
		maxBytes:    maxBytes,
		backupCount: backupCount,
	}, nil
}

func (w *rotatingWriter) writeLine(line []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if info, err := os.Stat(w.filePath); err == nil && w.maxBytes > 0 {
		if info.Size()+int64(len(line))+1 > w.maxBytes {
			w.rotate()
		}
	}

	f, err := os.OpenFile(w.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(append(line, '\n'))
	return err
}

func (w *rotatingWriter) rotate() {
	if w.backupCount <= 0 {
		_ = os.Remove(w.filePath)
		return
	}
	oldest := fmt.Sprintf("%s.%d", w.filePath, w.backupCount)
	_ = os.Remove(oldest)

	for i := w.backupCount - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.filePath, i)
		dst := fmt.Sprintf("%s.%d", w.filePath, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	_ = os.Rename(w.filePath, fmt.Sprintf("%s.1", w.filePath))
}

type Logger struct {
	service   string
	component string
	minLevel  Level
	format    string
	console   bool
	sysWriter *rotatingWriter
	audWriter *rotatingWriter
}

func New(cfg *config.AppConfig, component string) (*Logger, error) {
	logDir := cfg.LogDirPath()
	sysPath := filepath.Join(logDir, cfg.Logging.SystemLogFile)
	audPath := filepath.Join(logDir, cfg.Logging.AuditLogFile)

	sysW, err := newRotatingWriter(sysPath, cfg.Logging.MaxBytes, cfg.Logging.BackupCount)
	if err != nil {
		return nil, err
	}
	audW, err := newRotatingWriter(audPath, cfg.Logging.MaxBytes, cfg.Logging.BackupCount)
	if err != nil {
		return nil, err
	}

	return &Logger{
		service:   cfg.Runtime.GoServiceName,
		component: component,
		minLevel:  parseLevel(cfg.Logging.Level),
		format:    cfg.Logging.Format,
		console:   cfg.Logging.ConsoleOutput,
		sysWriter: sysW,
		audWriter: audW,
	}, nil
}

func (l *Logger) emit(level Level, msg string, traceID string, fields map[string]interface{}) {
	if level < l.minLevel {
		return
	}
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     level.String(),
		Service:   l.service,
		Component: l.component,
		Message:   msg,
		TraceID:   traceID,
		Fields:    fields,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = l.sysWriter.writeLine(raw)

	if l.console {
		if l.format == "json" {
			fmt.Println(string(raw))
		} else {
			fmt.Printf("%s [%-5s] (%s/%s) %s\n",
				entry.Timestamp, entry.Level, entry.Service, entry.Component, entry.Message)
		}
	}
}

func (l *Logger) Debug(msg string, fields map[string]interface{}, traceID string) {
	l.emit(LevelDebug, msg, traceID, fields)
}

func (l *Logger) Info(msg string, fields map[string]interface{}, traceID string) {
	l.emit(LevelInfo, msg, traceID, fields)
}

func (l *Logger) Warn(msg string, fields map[string]interface{}, traceID string) {
	l.emit(LevelWarn, msg, traceID, fields)
}

func (l *Logger) Error(msg string, fields map[string]interface{}, traceID string) {
	l.emit(LevelError, msg, traceID, fields)
}

// Audit writes a security, VPN, routing, or command audit record to logs/audit.jsonl.
func (l *Logger) Audit(action, decision, actor, target, riskTier, traceID string, details map[string]interface{}) {
	fields := map[string]interface{}{
		"action":    action,
		"decision":  decision,
		"actor":     actor,
		"risk_tier": riskTier,
	}
	if target != "" {
		fields["target"] = target
	}
	if len(details) > 0 {
		fields["details"] = details
	}

	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     "INFO",
		Service:   l.service,
		Component: "audit",
		Message:   fmt.Sprintf("AUDIT %s -> %s", action, decision),
		TraceID:   traceID,
		Fields:    fields,
	}
	if raw, err := json.Marshal(entry); err == nil {
		_ = l.audWriter.writeLine(raw)
	}
}
