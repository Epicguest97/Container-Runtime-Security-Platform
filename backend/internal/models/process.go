package models

import "time"

// ProcessEvent is the normalized payload for a process lifecycle event collected by the agent.
type ProcessEvent struct {
	PID         int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Comm        string `json:"comm"`        // short executable name (comm)
	Cmdline     string `json:"cmdline"`     // full command line from /proc/<pid>/cmdline
	ExePath     string `json:"exe_path"`    // resolved from /proc/<pid>/exe symlink
	Username    string `json:"username"`    // resolved UID → username
	UID         int    `json:"uid"`
	ContainerID string `json:"container_id"` // resolved via cgroup inspection
}

// Process is the full DB record for a live container process.
type Process struct {
	ContainerID string    `json:"container_id"`
	PID         int       `json:"pid"`
	PPID        int       `json:"ppid"`
	Comm        string    `json:"comm"`
	Cmdline     string    `json:"cmdline"`
	Username    string    `json:"username"`
	CreatedAt   time.Time `json:"created_at"`
}

// ListContainersResponse wraps a paginated container list response.
type ListContainersResponse struct {
	Containers []Container `json:"containers"`
	Total      int         `json:"total"`
}

// ListAlertsResponse wraps a paginated alert list response.
type ListAlertsResponse struct {
	Alerts []Alert `json:"alerts"`
	Total  int     `json:"total"`
}

// ListEventsResponse wraps a paginated event list response.
type ListEventsResponse struct {
	Events []Event `json:"events"`
	Total  int     `json:"total"`
}

// UpdateAlertStatusRequest is the body for PATCH /alerts/:id/status.
type UpdateAlertStatusRequest struct {
	Status string `json:"status" binding:"required,oneof=OPEN RESOLVED MUTED"`
}
