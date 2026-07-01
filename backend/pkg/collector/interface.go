// Package collector defines the EventCollector abstraction that decouples
// event collection from the monitoring backend. The agent chooses between
// the eBPF collector (high-fidelity, kernel-level) and the procfs/netlink
// fallback collector (wide compatibility, user-space).
//
// Adding a new collection backend is done by implementing this interface
// and registering it in the agent's main.go — no other code changes required.
package collector

import (
	"context"

	"container-security-platform/backend/internal/models"
)

// EventCollector is the top-level interface that every collection backend
// must implement. Both the eBPF driver and the procfs/netlink driver satisfy
// this contract so the agent can switch between them transparently.
type EventCollector interface {
	// Start begins event collection and sends normalised events on outChan.
	// It must block until ctx is cancelled, then perform cleanup and return.
	Start(ctx context.Context, outChan chan<- *models.Event) error

	// Stop signals the collector to halt. Start() will return after Stop()
	// is called. May be called from a different goroutine.
	Stop() error

	// Mode returns a human-readable label for the active collection mode.
	Mode() string
}
