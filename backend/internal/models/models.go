package models

import (
	"time"
)

type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type RuleType string

const (
	RuleTypeProcess   RuleType = "PROCESS"
	RuleTypeFile      RuleType = "FILE"
	RuleTypeNetwork   RuleType = "NETWORK"
	RuleTypeDocker    RuleType = "DOCKER"
)

type EventType string

const (
	EventTypeProcess EventType = "PROCESS"
	EventTypeFile    EventType = "FILE"
	EventTypeNetwork EventType = "NETWORK"
	EventTypeDocker  EventType = "DOCKER"
)

type Container struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Image           string            `json:"image"`
	Status          string            `json:"status"`
	CreatedAt       time.Time         `json:"created_at"`
	Labels          map[string]string `json:"labels"`
	NetworkSettings map[string]any    `json:"network_settings,omitempty"`
	Mounts          []any             `json:"mounts,omitempty"`
}

type Event struct {
	ID          string    `json:"id"`
	ContainerID string    `json:"container_id"`
	EventType   EventType `json:"event_type"`
	Payload     any       `json:"payload"` // Detailed information specific to event type
	CreatedAt   time.Time `json:"created_at"`
}

type Alert struct {
	ID            string    `json:"id"`
	RuleID        string    `json:"rule_id"`
	ContainerID   string    `json:"container_id"`
	EventID       string    `json:"event_id"`
	Title         string    `json:"title"`
	Description   string    `json:"description"`
	Severity      Severity  `json:"severity"`
	Payload       any       `json:"payload"`
	Status        string    `json:"status"` // "OPEN", "RESOLVED", "MUTED"
	CreatedAt     time.Time `json:"created_at"`
}

type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Severity    Severity  `json:"severity"`
	RuleType    RuleType  `json:"rule_type"`
	Definition  any       `json:"definition"`
	IsActive    bool      `json:"is_active"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DockerEventPayload defines the normalized payload for container events.
type DockerEventPayload struct {
	Action   string            `json:"action"` // start, stop, restart, kill, exec, die, etc.
	Image    string            `json:"image"`
	Name     string            `json:"name"`
	HostPID  int               `json:"host_pid,omitempty"`
	ExitCode string            `json:"exit_code,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}
