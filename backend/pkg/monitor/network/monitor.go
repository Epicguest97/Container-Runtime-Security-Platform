// Package network implements a Linux network activity monitor that reads
// /proc/net/tcp and /proc/net/tcp6 to detect new outbound TCP connections
// made by container processes.
//
// This is the user-space fallback for network monitoring. It does not require
// eBPF, kernel modules, or any special capabilities beyond /proc read access.
//
// Architecture:
//
//	NetworkMonitor polls /proc/net/tcp6 (IPv6 + IPv4-mapped) every poll
//	interval. For each established connection it reads:
//	  • local address / port
//	  • remote address / port
//	  • UID owning the socket
//	  • inode number (used to cross-reference /proc/<pid>/fd/ for container mapping)
//
//	The container mapping works by correlating socket inodes with the file
//	descriptors open in /proc/<pid>/fd/, then resolving the PID to a container
//	via the same /proc/<pid>/cgroup logic as the ProcessMonitor.
//
//	Only NEW connections (not previously seen) emit events to avoid flooding.
package network

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/rs/zerolog/log"
)

// containerIDRe is the same cgroup pattern used by the process monitor.
var containerIDRe = regexp.MustCompile(`(?:docker[/-])([a-f0-9]{64})`)

// ConnectionKey uniquely identifies a TCP connection. Used to detect new connections.
type ConnectionKey struct {
	ContainerID string
	LocalAddr   string
	RemoteAddr  string
	RemotePort  int
}

// NetworkMonitor polls /proc/net/tcp6 and emits NetworkEvents for new
// outbound TCP connections from tracked container processes.
type NetworkMonitor struct {
	pollInterval time.Duration

	mu               sync.RWMutex
	knownContainerIDs map[string]struct{}

	seenMu  sync.Mutex
	seenConns map[ConnectionKey]struct{}
}

// NewNetworkMonitor constructs a monitor with the specified poll interval.
func NewNetworkMonitor(pollInterval time.Duration) *NetworkMonitor {
	return &NetworkMonitor{
		pollInterval:     pollInterval,
		knownContainerIDs: make(map[string]struct{}),
		seenConns:        make(map[ConnectionKey]struct{}),
	}
}

// UpdateContainers replaces the set of actively tracked container IDs.
func (m *NetworkMonitor) UpdateContainers(ids []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.knownContainerIDs = make(map[string]struct{}, len(ids))
	for _, id := range ids {
		m.knownContainerIDs[id] = struct{}{}
	}
}

// RemoveContainer removes a container and purges its connection tracking.
func (m *NetworkMonitor) RemoveContainer(id string) {
	m.mu.Lock()
	delete(m.knownContainerIDs, id)
	m.mu.Unlock()

	m.seenMu.Lock()
	for k := range m.seenConns {
		if k.ContainerID == id {
			delete(m.seenConns, k)
		}
	}
	m.seenMu.Unlock()
}

// Start begins polling /proc/net/tcp6. Events are sent on outChan.
func (m *NetworkMonitor) Start(ctx context.Context, outChan chan<- *models.Event) {
	log.Info().Dur("poll_interval", m.pollInterval).Msg("Network monitor started (/proc/net/tcp6)")

	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("Network monitor stopped")
			return
		case <-ticker.C:
			m.scan(ctx, outChan)
		}
	}
}

// scan reads /proc/net/tcp6, correlates entries with container PIDs, and
// emits NetworkEvents for newly seen outbound connections.
func (m *NetworkMonitor) scan(ctx context.Context, outChan chan<- *models.Event) {
	// Build a inode → containerID map by scanning /proc/<pid>/fd.
	inodeToContainer := m.buildInodeContainerMap()
	if len(inodeToContainer) == 0 {
		return
	}

	// Parse /proc/net/tcp6 (covers both IPv4-mapped and IPv6 connections).
	entries, err := parseProcNetTCP("/proc/net/tcp6")
	if err != nil {
		// Fall back to IPv4 only.
		entries, err = parseProcNetTCP("/proc/net/tcp")
		if err != nil {
			return
		}
	}

	for _, entry := range entries {
		// State 01 = ESTABLISHED, 02 = SYN_SENT — only care about active outbound.
		if entry.State != "01" && entry.State != "02" {
			continue
		}

		containerID, ok := inodeToContainer[entry.Inode]
		if !ok {
			continue
		}

		m.mu.RLock()
		_, tracked := m.knownContainerIDs[containerID]
		m.mu.RUnlock()
		if !tracked {
			continue
		}

		key := ConnectionKey{
			ContainerID: containerID,
			LocalAddr:   entry.LocalAddr,
			RemoteAddr:  entry.RemoteAddr,
			RemotePort:  entry.RemotePort,
		}

		m.seenMu.Lock()
		_, alreadySeen := m.seenConns[key]
		if alreadySeen {
			m.seenMu.Unlock()
			continue
		}
		m.seenConns[key] = struct{}{}
		m.seenMu.Unlock()

		payload := models.NetworkEvent{
			ContainerID: containerID,
			LocalAddr:   entry.LocalAddr,
			LocalPort:   entry.LocalPort,
			RemoteAddr:  entry.RemoteAddr,
			RemotePort:  entry.RemotePort,
			Protocol:    "TCP",
			Direction:   "OUTBOUND",
		}

		evt := &models.Event{
			ID:          fmt.Sprintf("net-%s-%d-%d", containerID[:12], entry.RemotePort, time.Now().UnixNano()),
			ContainerID: containerID,
			EventType:   models.EventTypeNetwork,
			Payload:     payload,
			CreatedAt:   time.Now().UTC(),
		}

		select {
		case outChan <- evt:
		case <-ctx.Done():
			return
		default:
			log.Warn().Str("container_id", containerID).Msg("Event channel full — dropping network event")
		}
	}
}

// ---------------------------------------------------------------------------
// /proc/net/tcp6 parser
// ---------------------------------------------------------------------------

type tcpEntry struct {
	LocalAddr  string
	LocalPort  int
	RemoteAddr string
	RemotePort int
	State      string
	Inode      uint64
}

func parseProcNetTCP(path string) ([]tcpEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []tcpEntry
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue // skip header line
		}
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) < 12 {
			continue
		}

		localAddr, localPort, err := parseHexAddr(fields[1])
		if err != nil {
			continue
		}
		remoteAddr, remotePort, err := parseHexAddr(fields[2])
		if err != nil {
			continue
		}
		inode, _ := strconv.ParseUint(fields[9], 10, 64)

		entries = append(entries, tcpEntry{
			LocalAddr:  localAddr,
			LocalPort:  localPort,
			RemoteAddr: remoteAddr,
			RemotePort: remotePort,
			State:      fields[3],
			Inode:      inode,
		})
	}
	return entries, scanner.Err()
}

// parseHexAddr converts a hex address:port string from /proc/net/tcp(6) to
// a human-readable IP:port pair.
// Format examples:
//   IPv4: "0100007F:0050"  → "127.0.0.1", 80
//   IPv6: "00000000000000000000000001000000:0050" → "::1", 80
func parseHexAddr(addrPort string) (string, int, error) {
	parts := strings.Split(addrPort, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid addr:port %q", addrPort)
	}

	portHex := parts[1]
	addrHex := parts[0]

	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return "", 0, err
	}

	addrBytes, err := hex.DecodeString(addrHex)
	if err != nil {
		return "", 0, err
	}

	var ip net.IP
	switch len(addrBytes) {
	case 4:
		// IPv4 — stored in little-endian byte order in /proc/net/tcp
		ip = net.IP([]byte{addrBytes[3], addrBytes[2], addrBytes[1], addrBytes[0]})
	case 16:
		// IPv6 — stored in four 32-bit little-endian words
		reversed := make([]byte, 16)
		for i := 0; i < 4; i++ {
			reversed[i*4+0] = addrBytes[i*4+3]
			reversed[i*4+1] = addrBytes[i*4+2]
			reversed[i*4+2] = addrBytes[i*4+1]
			reversed[i*4+3] = addrBytes[i*4+0]
		}
		ip = net.IP(reversed)
	default:
		return "", 0, fmt.Errorf("unexpected address length %d", len(addrBytes))
	}

	return ip.String(), int(port), nil
}

// ---------------------------------------------------------------------------
// Inode → Container mapping via /proc/<pid>/fd
// ---------------------------------------------------------------------------

// buildInodeContainerMap scans /proc, reads socket inodes from /proc/<pid>/fd/,
// and resolves each PID to a container ID via /proc/<pid>/cgroup.
// Returns a map of inode → containerID.
func (m *NetworkMonitor) buildInodeContainerMap() map[uint64]string {
	inodeMap := make(map[uint64]string)

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return inodeMap
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		// Resolve container ID for this PID.
		containerID := resolveContainerIDFromCgroup(pid)
		if containerID == "" {
			continue
		}

		m.mu.RLock()
		_, tracked := m.knownContainerIDs[containerID]
		m.mu.RUnlock()
		if !tracked {
			continue
		}

		// Read socket inodes from /proc/<pid>/fd/
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			// Socket symlinks look like: "socket:[12345]"
			if strings.HasPrefix(target, "socket:[") {
				inodeStr := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				inode, err := strconv.ParseUint(inodeStr, 10, 64)
				if err == nil {
					inodeMap[inode] = containerID
				}
			}
		}
	}
	return inodeMap
}

// resolveContainerIDFromCgroup reads /proc/<pid>/cgroup and extracts the
// Docker container ID (64-char hex) from the cgroup path.
func resolveContainerIDFromCgroup(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	matches := containerIDRe.FindSubmatch(data)
	if matches == nil {
		return ""
	}
	return string(matches[1])
}
