// Package process implements a Linux process monitor that discovers processes
// running inside Docker containers using the /proc filesystem and cgroup v2
// hierarchy. It works entirely in user-space without requiring eBPF or kernel
// modules, making it compatible with any modern Linux kernel.
//
// Architecture:
//
//	ProcessMonitor polls /proc at a configurable interval. For each numeric
//	entry (a PID directory) it reads:
//	  • /proc/<pid>/status     → PID, PPID, Name, UID
//	  • /proc/<pid>/cmdline    → full command line
//	  • /proc/<pid>/exe        → resolved executable path
//	  • /proc/<pid>/cgroup     → cgroup membership used to resolve container ID
//
//	The container ID is extracted from the cgroup path by matching the standard
//	Docker/containerd cgroup naming pattern:
//	  cgroup v2: /sys/fs/cgroup/system.slice/docker-<ID>.scope
//	  cgroup v1: /proc/<pid>/cgroup → 11:memory:/docker/<ID>
//
//	If the resolved container ID maps to an active container (supplied by the
//	DockerMonitor), a ProcessEvent is emitted on the outbound channel.
package process

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/rs/zerolog/log"
)

// containerIDRe matches the container ID in a Docker cgroup path.
// Supports both cgroup v1 (/docker/<64-char-hex>) and
// cgroup v2 (docker-<64-char-hex>.scope).
var containerIDRe = regexp.MustCompile(`(?:docker[/-])([a-f0-9]{64})`)

// ProcessMonitor polls /proc and emits ProcessEvents for container processes.
type ProcessMonitor struct {
	pollInterval time.Duration

	// knownContainers is a live copy of the active container ID set,
	// updated atomically by the agent's Docker monitor goroutine.
	mu               sync.RWMutex
	knownContainerIDs map[string]struct{}

	// seenPIDs tracks which (containerID, pid) pairs have already been
	// emitted so we only send new/changed processes.
	seenMu   sync.Mutex
	seenPIDs map[pidKey]string // key → cmdline (detect cmdline change)
}

type pidKey struct {
	containerID string
	pid         int
}

// NewProcessMonitor creates a monitor with the given poll interval.
func NewProcessMonitor(pollInterval time.Duration) *ProcessMonitor {
	return &ProcessMonitor{
		pollInterval:     pollInterval,
		knownContainerIDs: make(map[string]struct{}),
		seenPIDs:         make(map[pidKey]string),
	}
}

// UpdateContainers replaces the set of known active container IDs.
// Called by the agent whenever the container list changes.
func (m *ProcessMonitor) UpdateContainers(ids []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.knownContainerIDs = make(map[string]struct{}, len(ids))
	for _, id := range ids {
		m.knownContainerIDs[id] = struct{}{}
	}
}

// RemoveContainer purges a container from tracking and clears its seen PIDs.
func (m *ProcessMonitor) RemoveContainer(id string) {
	m.mu.Lock()
	delete(m.knownContainerIDs, id)
	m.mu.Unlock()

	m.seenMu.Lock()
	for k := range m.seenPIDs {
		if k.containerID == id {
			delete(m.seenPIDs, k)
		}
	}
	m.seenMu.Unlock()
}

// Start begins polling /proc in a background goroutine. All discovered
// container process events are sent on eventChan.
func (m *ProcessMonitor) Start(ctx context.Context, eventChan chan<- *models.Event) {
	log.Info().Dur("poll_interval", m.pollInterval).Msg("Process monitor started (procfs mode)")

	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("Process monitor stopped")
			return
		case <-ticker.C:
			m.scan(ctx, eventChan)
		}
	}
}

// scan iterates /proc and emits events for new container processes.
func (m *ProcessMonitor) scan(ctx context.Context, eventChan chan<- *models.Event) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		log.Error().Err(err).Msg("Failed to read /proc")
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue // not a PID directory
		}

		procEvt, err := m.readProc(pid)
		if err != nil {
			continue // process may have exited already
		}

		// Only emit events for processes belonging to tracked containers.
		m.mu.RLock()
		_, tracked := m.knownContainerIDs[procEvt.ContainerID]
		m.mu.RUnlock()

		if !tracked || procEvt.ContainerID == "" {
			continue
		}

		key := pidKey{containerID: procEvt.ContainerID, pid: pid}
		m.seenMu.Lock()
		prevCmdline, alreadySeen := m.seenPIDs[key]
		if alreadySeen && prevCmdline == procEvt.Cmdline {
			m.seenMu.Unlock()
			continue // nothing changed for this process
		}
		m.seenPIDs[key] = procEvt.Cmdline
		m.seenMu.Unlock()

		evt := &models.Event{
			ID:          fmt.Sprintf("proc-%d-%d", pid, time.Now().UnixNano()),
			ContainerID: procEvt.ContainerID,
			EventType:   models.EventTypeProcess,
			Payload:     procEvt,
			CreatedAt:   time.Now().UTC(),
		}

		select {
		case eventChan <- evt:
		case <-ctx.Done():
			return
		default:
			log.Warn().Int("pid", pid).Msg("Event channel full — dropping process event")
		}
	}
}

// readProc extracts process metadata from /proc/<pid>/*.
func (m *ProcessMonitor) readProc(pid int) (*models.ProcessEvent, error) {
	procDir := fmt.Sprintf("/proc/%d", pid)

	// --- /proc/<pid>/status → PID, PPID, Name, UID ---------------------
	status, err := parseStatus(filepath.Join(procDir, "status"))
	if err != nil {
		return nil, err
	}

	// --- /proc/<pid>/cmdline → full argument list -----------------------
	cmdline, err := readCmdline(filepath.Join(procDir, "cmdline"))
	if err != nil {
		cmdline = status.comm // fall back to comm name
	}

	// --- /proc/<pid>/exe → resolved binary path -------------------------
	exePath, _ := os.Readlink(filepath.Join(procDir, "exe"))

	// --- /proc/<pid>/cgroup → container ID ------------------------------
	containerID, err := resolveContainerID(filepath.Join(procDir, "cgroup"))
	if err != nil {
		return nil, fmt.Errorf("pid %d: cannot resolve container: %w", pid, err)
	}

	// --- resolve UID to username ----------------------------------------
	username := resolveUsername(status.uid)

	return &models.ProcessEvent{
		PID:         pid,
		PPID:        status.ppid,
		Comm:        status.comm,
		Cmdline:     cmdline,
		ExePath:     exePath,
		Username:    username,
		UID:         status.uid,
		ContainerID: containerID,
	}, nil
}

// -----------------------------------------------------------------------------
// /proc/<pid>/status parser
// -----------------------------------------------------------------------------

type statusFields struct {
	comm int
	ppid int
	uid  int
}

type procStatus struct {
	comm string
	ppid int
	uid  int
}

func parseStatus(path string) (*procStatus, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var s procStatus
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "Name:"):
			s.comm = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "PPid:"):
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")), "%d", &s.ppid)
		case strings.HasPrefix(line, "Uid:"):
			// Format: "Uid:\treal effective saved fs"
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				fmt.Sscanf(fields[0], "%d", &s.uid)
			}
		}
	}
	return &s, scanner.Err()
}

// -----------------------------------------------------------------------------
// /proc/<pid>/cmdline reader
// -----------------------------------------------------------------------------

func readCmdline(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("empty cmdline")
	}
	// cmdline is NUL-delimited; replace with spaces.
	for i, b := range data {
		if b == 0 {
			data[i] = ' '
		}
	}
	return strings.TrimSpace(string(data)), nil
}

// -----------------------------------------------------------------------------
// Container ID resolver
// -----------------------------------------------------------------------------

func resolveContainerID(cgroupPath string) (string, error) {
	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return "", err
	}

	matches := containerIDRe.FindSubmatch(data)
	if matches == nil {
		return "", fmt.Errorf("no docker container ID found in cgroup")
	}
	return string(matches[1]), nil
}

// -----------------------------------------------------------------------------
// UID → username resolver
// -----------------------------------------------------------------------------

func resolveUsername(uid int) string {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return strconv.Itoa(uid)
	}
	return u.Username
}
