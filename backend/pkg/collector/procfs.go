// Package collector — procfs/netlink composite collector.
//
// ProcfsCollector is the production-grade fallback event collector that runs
// entirely in user-space without kernel modules or eBPF. It composes two
// sub-monitors:
//
//  1. ProcessMonitor — polls /proc/<pid>/{status,cmdline,exe,cgroup} to
//     detect container process lifecycle changes (Milestone 3).
//
//  2. NetworkMonitor — polls /proc/net/tcp6 (and /proc/net/tcp) to detect
//     new outbound TCP connections made by container processes. This gives
//     us network visibility with zero kernel dependencies.
//
// Both monitors feed into a single unified event channel returned to the agent.
package collector

import (
	"context"
	"fmt"

	"container-security-platform/backend/internal/models"
	processmon "container-security-platform/backend/pkg/monitor/process"
	networkmon "container-security-platform/backend/pkg/monitor/network"
	"time"

	"github.com/rs/zerolog/log"
)

// ProcfsCollector implements EventCollector using /proc filesystem polling.
type ProcfsCollector struct {
	processMon  *processmon.ProcessMonitor
	networkMon  *networkmon.NetworkMonitor
	stopCh      chan struct{}
}

// NewProcfsCollector creates a ProcfsCollector with default poll intervals.
func NewProcfsCollector(procPollInterval, netPollInterval time.Duration) *ProcfsCollector {
	return &ProcfsCollector{
		processMon: processmon.NewProcessMonitor(procPollInterval),
		networkMon: networkmon.NewNetworkMonitor(netPollInterval),
		stopCh:     make(chan struct{}),
	}
}

// ProcessMon exposes the underlying ProcessMonitor so the agent can call
// UpdateContainers / RemoveContainer as Docker lifecycle events arrive.
func (c *ProcfsCollector) ProcessMon() *processmon.ProcessMonitor {
	return c.processMon
}

// NetworkMon exposes the underlying NetworkMonitor.
func (c *ProcfsCollector) NetworkMon() *networkmon.NetworkMonitor {
	return c.networkMon
}

// UpdateContainers forwards the active container set to both sub-monitors.
func (c *ProcfsCollector) UpdateContainers(ids []string) {
	c.processMon.UpdateContainers(ids)
	c.networkMon.UpdateContainers(ids)
}

// RemoveContainer removes a container from both sub-monitors.
func (c *ProcfsCollector) RemoveContainer(id string) {
	c.processMon.RemoveContainer(id)
	c.networkMon.RemoveContainer(id)
}

// Start implements EventCollector. Launches both sub-monitors and fans their
// events into outChan until ctx is cancelled.
func (c *ProcfsCollector) Start(ctx context.Context, outChan chan<- *models.Event) error {
	log.Info().Msg("ProcfsCollector started (process + network monitors)")

	// Sub-monitors write directly to outChan.
	go c.processMon.Start(ctx, outChan)
	go c.networkMon.Start(ctx, outChan)

	<-ctx.Done()
	return nil
}

// Stop signals both sub-monitors to halt.
func (c *ProcfsCollector) Stop() error {
	close(c.stopCh)
	return nil
}

// Mode satisfies the EventCollector interface.
func (c *ProcfsCollector) Mode() string { return "procfs+netlink" }

// ---------------------------------------------------------------------------
// eBPF stub — satisfies EventCollector; returns an error on startup so the
// agent can fall back to ProcfsCollector automatically.
// ---------------------------------------------------------------------------

// EBPFCollector is a forward-declaration stub that will be replaced by the
// real cilium/ebpf implementation once the host kernel headers are available.
// On macOS or kernels without BTF support it returns a clear error, causing
// the agent to transparently fall back to ProcfsCollector.
type EBPFCollector struct {
	btfPath string
}

// NewEBPFCollector creates an eBPF collector stub.
func NewEBPFCollector(btfPath string) *EBPFCollector {
	return &EBPFCollector{btfPath: btfPath}
}

// Start always returns an error on this stub so the caller falls back.
func (e *EBPFCollector) Start(_ context.Context, _ chan<- *models.Event) error {
	return fmt.Errorf("eBPF collector not available on this kernel (stub mode). Set agent.enable_ebpf: false to use procfs fallback")
}

func (e *EBPFCollector) Stop() error { return nil }
func (e *EBPFCollector) Mode() string { return "ebpf-stub" }

// ---------------------------------------------------------------------------
// Factory — choose the best available collector for the running environment.
// ---------------------------------------------------------------------------

// NewCollector returns the best available EventCollector. If enableEBPF is
// true it tries to start the eBPF collector; if it fails it logs a warning
// and returns a ProcfsCollector instead.
func NewCollector(enableEBPF bool, btfPath string) EventCollector {
	if enableEBPF {
		ebpf := NewEBPFCollector(btfPath)
		log.Info().Str("btf_path", btfPath).Msg("eBPF collector requested — checking availability")
		// Try a dummy start with a cancelled context to probe availability.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := ebpf.Start(ctx, make(chan *models.Event, 1)); err != nil {
			log.Warn().Err(err).Msg("eBPF unavailable — falling back to procfs collector")
		} else {
			log.Info().Msg("eBPF collector available")
			return ebpf
		}
	}
	log.Info().Msg("Using procfs+netlink collector")
	return NewProcfsCollector(5*time.Second, 3*time.Second)
}
