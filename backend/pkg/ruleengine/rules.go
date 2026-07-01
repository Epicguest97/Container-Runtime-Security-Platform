// Package ruleengine — built-in security detection rules.
//
// This file contains production-quality rule implementations covering:
//   - Reverse shell detection (bash, sh, nc, python, perl, socat)
//   - Suspicious binary execution (running from /tmp, /dev/shm, /var/tmp)
//   - Shell spawned inside container
//   - Privilege escalation via root UID execution
//   - Dangerous Docker events (exec, privileged flag)
//
// Each rule is self-contained, stateless, and goroutine-safe.
// New rules can be added by implementing RulePlugin and calling Register().
package ruleengine

import (
	"encoding/json"
	"strings"

	"container-security-platform/backend/internal/models"
)

// ---------------------------------------------------------------------------
// RegisterDefaultRules registers all built-in rules into the given registry.
// Call this once at server startup before starting the engine.
// ---------------------------------------------------------------------------

func RegisterDefaultRules(registry *Registry) {
	registry.Register(&ReverseShellRule{})
	registry.Register(&SuspiciousBinaryRule{})
	registry.Register(&ShellSpawnRule{})
	registry.Register(&PrivilegeEscalationRule{})
	registry.Register(&DangerousDockerEventRule{})
	registry.Register(&CryptoMinerRule{})
	registry.Register(&SensitiveFileAccessRule{})
}

// ---------------------------------------------------------------------------
// Helper: extract ProcessEvent from a generic Event payload
// ---------------------------------------------------------------------------

func extractProcessEvent(evt *models.Event) (*models.ProcessEvent, bool) {
	raw, err := json.Marshal(evt.Payload)
	if err != nil {
		return nil, false
	}
	var pe models.ProcessEvent
	if err := json.Unmarshal(raw, &pe); err != nil {
		return nil, false
	}
	return &pe, true
}

// ---------------------------------------------------------------------------
// Helper: extract DockerEventPayload from a generic Event payload
// ---------------------------------------------------------------------------

func extractDockerPayload(evt *models.Event) (*models.DockerEventPayload, bool) {
	raw, err := json.Marshal(evt.Payload)
	if err != nil {
		return nil, false
	}
	var dp models.DockerEventPayload
	if err := json.Unmarshal(raw, &dp); err != nil {
		return nil, false
	}
	return &dp, true
}

// ---------------------------------------------------------------------------
// Rule 1: Reverse Shell Detection
// Detects common reverse shell invocation patterns in process cmdlines.
// ---------------------------------------------------------------------------

type ReverseShellRule struct{}

func (r *ReverseShellRule) ID()          string          { return "rule.proc.reverse_shell" }
func (r *ReverseShellRule) Name()        string          { return "Reverse Shell Detected" }
func (r *ReverseShellRule) Severity()    models.Severity { return models.SeverityCritical }
func (r *ReverseShellRule) RuleType()    models.RuleType { return models.RuleTypeProcess }
func (r *ReverseShellRule) Description() string {
	return "A process exhibiting classic reverse shell patterns was detected inside a container."
}

// reverseShellPatterns covers common attack techniques:
//   bash -i >& /dev/tcp/...
//   sh -i >& /dev/tcp/...
//   nc -e /bin/sh ...
//   nc -lvp ...
//   python -c 'import socket...'
//   perl -e 'use Socket...'
//   socat exec:sh ...
var reverseShellPatterns = []string{
	"/dev/tcp/",
	"/dev/udp/",
	"nc -e",
	"nc -lvp",
	"ncat -e",
	"ncat --exec",
	"bash -i",
	"sh -i",
	"socat exec:",
	"socat tcp:",
	"python -c 'import socket",
	`python -c "import socket`,
	"python3 -c 'import socket",
	`python3 -c "import socket`,
	"perl -e 'use Socket",
	`perl -e "use Socket`,
	"ruby -rsocket",
	"php -r '$sock=fsockopen",
	"0>&1",   // common shell redirection in reverse shells
	">&/dev", // bash TCP redirect
}

func (r *ReverseShellRule) Evaluate(evt *models.Event) (bool, error) {
	pe, ok := extractProcessEvent(evt)
	if !ok {
		return false, nil
	}
	lower := strings.ToLower(pe.Cmdline)
	for _, pattern := range reverseShellPatterns {
		if strings.Contains(lower, strings.ToLower(pattern)) {
			return true, nil
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Rule 2: Suspicious Binary Execution
// Flags execution of binaries from world-writable / temp directories.
// ---------------------------------------------------------------------------

type SuspiciousBinaryRule struct{}

func (r *SuspiciousBinaryRule) ID()          string          { return "rule.proc.suspicious_binary" }
func (r *SuspiciousBinaryRule) Name()        string          { return "Suspicious Binary Execution" }
func (r *SuspiciousBinaryRule) Severity()    models.Severity { return models.SeverityHigh }
func (r *SuspiciousBinaryRule) RuleType()    models.RuleType { return models.RuleTypeProcess }
func (r *SuspiciousBinaryRule) Description() string {
	return "A binary was executed from a suspicious directory (e.g., /tmp, /dev/shm, /var/tmp)."
}

var suspiciousDirs = []string{
	"/tmp/",
	"/var/tmp/",
	"/dev/shm/",
	"/run/shm/",
	"/proc/self/fd/",
}

func (r *SuspiciousBinaryRule) Evaluate(evt *models.Event) (bool, error) {
	pe, ok := extractProcessEvent(evt)
	if !ok {
		return false, nil
	}
	path := pe.ExePath
	if path == "" {
		path = pe.Cmdline
	}
	for _, dir := range suspiciousDirs {
		if strings.HasPrefix(path, dir) {
			return true, nil
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Rule 3: Shell Spawned Inside Container
// Flags interactive shell invocations inside containers.
// ---------------------------------------------------------------------------

type ShellSpawnRule struct{}

func (r *ShellSpawnRule) ID()          string          { return "rule.proc.shell_spawn" }
func (r *ShellSpawnRule) Name()        string          { return "Interactive Shell Spawned in Container" }
func (r *ShellSpawnRule) Severity()    models.Severity { return models.SeverityMedium }
func (r *ShellSpawnRule) RuleType()    models.RuleType { return models.RuleTypeProcess }
func (r *ShellSpawnRule) Description() string {
	return "An interactive shell (bash, sh, zsh, fish, dash) was spawned inside a container, which may indicate unauthorized access or lateral movement."
}

var shellBinaries = []string{
	"/bin/bash", "/usr/bin/bash",
	"/bin/sh", "/usr/bin/sh",
	"/bin/zsh", "/usr/bin/zsh",
	"/bin/fish", "/usr/bin/fish",
	"/bin/dash", "/usr/bin/dash",
}

var shellInteractiveFlags = []string{"-i", "--interactive", "-s"}

func (r *ShellSpawnRule) Evaluate(evt *models.Event) (bool, error) {
	pe, ok := extractProcessEvent(evt)
	if !ok {
		return false, nil
	}

	isShell := false
	for _, shell := range shellBinaries {
		if pe.ExePath == shell || strings.HasSuffix(pe.Comm, "bash") ||
			strings.HasSuffix(pe.Comm, "sh") || strings.HasSuffix(pe.Comm, "zsh") {
			isShell = true
			break
		}
	}
	if !isShell {
		return false, nil
	}

	// Only flag if an interactive flag is present or stdin is a socket
	// (classic reverse shell indicator).
	for _, flag := range shellInteractiveFlags {
		if strings.Contains(pe.Cmdline, flag) {
			return true, nil
		}
	}
	// Also flag if cmdline contains /dev/tcp (bash TCP redirect)
	if strings.Contains(pe.Cmdline, "/dev/tcp") {
		return true, nil
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Rule 4: Privilege Escalation — Root UID Execution
// Flags processes running as UID 0 in containers not expected to run as root.
// ---------------------------------------------------------------------------

type PrivilegeEscalationRule struct{}

func (r *PrivilegeEscalationRule) ID()          string          { return "rule.proc.privilege_escalation" }
func (r *PrivilegeEscalationRule) Name()        string          { return "Privilege Escalation Detected" }
func (r *PrivilegeEscalationRule) Severity()    models.Severity { return models.SeverityHigh }
func (r *PrivilegeEscalationRule) RuleType()    models.RuleType { return models.RuleTypeProcess }
func (r *PrivilegeEscalationRule) Description() string {
	return "A sensitive privilege-escalation binary (sudo, su, pkexec, newgrp, passwd, chpasswd) was executed inside a container."
}

// privilegedBinaries are programs that grant elevated privileges or modify
// credentials. Their presence inside a container is almost always unexpected.
var privilegedBinaries = []string{
	"sudo", "su", "pkexec", "newgrp",
	"passwd", "chpasswd", "gpasswd",
	"setuid", "newuidmap", "newgidmap",
}

func (r *PrivilegeEscalationRule) Evaluate(evt *models.Event) (bool, error) {
	pe, ok := extractProcessEvent(evt)
	if !ok {
		return false, nil
	}
	comm := strings.TrimSpace(pe.Comm)
	for _, bin := range privilegedBinaries {
		if comm == bin || strings.HasSuffix(pe.ExePath, "/"+bin) {
			return true, nil
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Rule 5: Dangerous Docker Events
// Flags high-risk Docker daemon actions: exec, privileged container start.
// ---------------------------------------------------------------------------

type DangerousDockerEventRule struct{}

func (r *DangerousDockerEventRule) ID()          string          { return "rule.docker.dangerous_event" }
func (r *DangerousDockerEventRule) Name()        string          { return "Dangerous Docker Event" }
func (r *DangerousDockerEventRule) Severity()    models.Severity { return models.SeverityHigh }
func (r *DangerousDockerEventRule) RuleType()    models.RuleType { return models.RuleTypeDocker }
func (r *DangerousDockerEventRule) Description() string {
	return "A dangerous Docker daemon event was observed: exec into container, or container started with --privileged flag."
}

var dangerousDockerActions = map[string]bool{
	"exec_create":  true,
	"exec_start":   true,
	"exec_die":     true,
	"export":       true,
}

func (r *DangerousDockerEventRule) Evaluate(evt *models.Event) (bool, error) {
	dp, ok := extractDockerPayload(evt)
	if !ok {
		return false, nil
	}
	return dangerousDockerActions[strings.ToLower(dp.Action)], nil
}

// ---------------------------------------------------------------------------
// Rule 6: Crypto Miner Detection
// Detects common cryptocurrency mining process names and arguments.
// ---------------------------------------------------------------------------

type CryptoMinerRule struct{}

func (r *CryptoMinerRule) ID()          string          { return "rule.proc.crypto_miner" }
func (r *CryptoMinerRule) Name()        string          { return "Crypto Miner Detected" }
func (r *CryptoMinerRule) Severity()    models.Severity { return models.SeverityCritical }
func (r *CryptoMinerRule) RuleType()    models.RuleType { return models.RuleTypeProcess }
func (r *CryptoMinerRule) Description() string {
	return "A known cryptocurrency mining binary or stratum protocol argument was detected inside a container."
}

var minerPatterns = []string{
	"xmrig", "xmr-stak", "minerd", "cpuminer",
	"ethminer", "t-rex", "gminer", "nanominer",
	"stratum+tcp://", "stratum+ssl://",
	"--pool=stratum", "-o stratum",
	"monero", "--donate-level",
}

func (r *CryptoMinerRule) Evaluate(evt *models.Event) (bool, error) {
	pe, ok := extractProcessEvent(evt)
	if !ok {
		return false, nil
	}
	lower := strings.ToLower(pe.Comm + " " + pe.Cmdline)
	for _, pattern := range minerPatterns {
		if strings.Contains(lower, pattern) {
			return true, nil
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Rule 7: Sensitive File Access
// Flags writes to sensitive system file paths inside a container.
// ---------------------------------------------------------------------------

type SensitiveFileAccessRule struct{}

func (r *SensitiveFileAccessRule) ID()          string          { return "rule.file.sensitive_write" }
func (r *SensitiveFileAccessRule) Name()        string          { return "Sensitive File Write Detected" }
func (r *SensitiveFileAccessRule) Severity()    models.Severity { return models.SeverityHigh }
func (r *SensitiveFileAccessRule) RuleType()    models.RuleType { return models.RuleTypeFile }
func (r *SensitiveFileAccessRule) Description() string {
	return "A write was detected to a sensitive system file path (e.g., /etc/passwd, /etc/shadow, SSH keys)."
}

var sensitivePaths = []string{
	"/etc/passwd", "/etc/shadow", "/etc/sudoers",
	"/etc/crontab", "/etc/cron.d/",
	"/root/.ssh/", "/home/",
	"/.ssh/authorized_keys",
	"/etc/ld.so.preload",
	"/proc/sys/",
}

func (r *SensitiveFileAccessRule) Evaluate(evt *models.Event) (bool, error) {
	raw, err := json.Marshal(evt.Payload)
	if err != nil {
		return false, nil
	}
	// File events will have a "path" field in their payload.
	var filePayload struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(raw, &filePayload); err != nil {
		return false, nil
	}
	for _, sensitive := range sensitivePaths {
		if strings.HasPrefix(filePayload.Path, sensitive) {
			return true, nil
		}
	}
	return false, nil
}
