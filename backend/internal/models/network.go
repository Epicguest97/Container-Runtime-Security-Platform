package models

// NetworkEvent is the normalized payload for a new TCP connection detected
// by the NetworkMonitor (/proc/net/tcp6 scanner).
type NetworkEvent struct {
	ContainerID string `json:"container_id"`
	LocalAddr   string `json:"local_addr"`
	LocalPort   int    `json:"local_port"`
	RemoteAddr  string `json:"remote_addr"`
	RemotePort  int    `json:"remote_port"`
	Protocol    string `json:"protocol"` // "TCP" | "UDP"
	Direction   string `json:"direction"` // "OUTBOUND" | "INBOUND"
}

// FileEvent is the normalized payload for a file system write event.
// Currently populated by the file-activity rules; will be filled by eBPF
// sys_enter_write hooks in a future milestone.
type FileEvent struct {
	ContainerID string `json:"container_id"`
	PID         int    `json:"pid"`
	FilePath    string `json:"path"`
	Operation   string `json:"operation"` // "write" | "create" | "delete" | "rename"
	BytesCount  int    `json:"bytes_count,omitempty"`
}
