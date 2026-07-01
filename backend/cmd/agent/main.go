package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"container-security-platform/backend/internal/config"
	"container-security-platform/backend/internal/logger"
	"container-security-platform/backend/internal/models"
	containermon "container-security-platform/backend/pkg/monitor/container"
	processmon "container-security-platform/backend/pkg/monitor/process"

	"github.com/rs/zerolog/log"
)

func main() {
	configPath := flag.String("config", "configs/agent.yaml", "Path to agent configuration file")
	devMode := flag.Bool("dev", true, "Enable development log output format")
	flag.Parse()

	cfg, err := config.LoadAgentConfig(*configPath)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load agent configuration")
	}

	logger.Init(cfg.Agent.LogLevel, *devMode)

	log.Info().Str("agent_id", cfg.Agent.ID).Msg("Starting Container Security Platform Agent...")

	// ------------------------------------------------------------------
	// Docker Monitor
	// ------------------------------------------------------------------
	dockerMon, err := containermon.NewDockerMonitor(cfg.Agent.DockerSocket)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize Docker monitor")
	}

	// ------------------------------------------------------------------
	// Process Monitor (procfs / cgroup fallback)
	// ------------------------------------------------------------------
	procMon := processmon.NewProcessMonitor(5 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Graceful shutdown on SIGINT / SIGTERM.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigChan
		log.Info().Str("signal", sig.String()).Msg("Shutdown signal received")
		cancel()
	}()

	// ------------------------------------------------------------------
	// Unified event channel — all monitors feed into this single channel.
	// ------------------------------------------------------------------
	eventChan := make(chan *models.Event, 10_000)

	// ------------------------------------------------------------------
	// Startup: sync active containers to server & seed process monitor.
	// ------------------------------------------------------------------
	activeContainers, err := dockerMon.SyncActiveContainers(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Failed to sync active containers on startup")
	} else {
		log.Info().Int("count", len(activeContainers)).Msg("Synced active containers at startup")
		sendContainerSync(ctx, cfg.Agent.ServerURL, activeContainers)

		// Seed process monitor with known container IDs.
		ids := make([]string, 0, len(activeContainers))
		for _, c := range activeContainers {
			ids = append(ids, c.ID)
		}
		procMon.UpdateContainers(ids)
	}

	// ------------------------------------------------------------------
	// Start Docker event listener.
	// ------------------------------------------------------------------
	if err := dockerMon.StartEventListener(ctx, eventChan); err != nil {
		log.Fatal().Err(err).Msg("Failed to start Docker event listener")
	}

	// ------------------------------------------------------------------
	// Start Process monitor.
	// ------------------------------------------------------------------
	go procMon.Start(ctx, eventChan)

	// ------------------------------------------------------------------
	// Event forwarder — reads from the shared channel and POSTs to server.
	// Also keeps the process monitor container list in sync.
	// ------------------------------------------------------------------
	go eventForwarder(ctx, cfg.Agent.ServerURL, eventChan, procMon)

	<-ctx.Done()
	log.Info().Msg("Agent stopped")
}

// sendContainerSync POSTs the initial active container snapshot to the server.
// It retries until the server is reachable or the context is cancelled.
func sendContainerSync(ctx context.Context, serverURL string, containers []models.Container) {
	httpClient := &http.Client{Timeout: 5 * time.Second}
	url := "http://" + serverURL + "/api/v1/agent/sync"

	data, err := json.Marshal(containers)
	if err != nil {
		log.Error().Err(err).Msg("Failed to marshal container sync payload")
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(data))
		req.Header.Set("Content-Type", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			log.Warn().Err(err).Msg("Server unreachable for container sync — retrying in 3s")
			time.Sleep(3 * time.Second)
			continue
		}
		resp.Body.Close()
		log.Info().Int("status", resp.StatusCode).Msg("Container sync delivered to server")
		return
	}
}

// eventForwarder reads from eventChan and forwards each event to the server via HTTP.
// It also keeps the process monitor's container set updated based on Docker events.
func eventForwarder(
	ctx context.Context,
	serverURL string,
	eventChan <-chan *models.Event,
	procMon *processmon.ProcessMonitor,
) {
	httpClient := &http.Client{Timeout: 5 * time.Second}
	url := "http://" + serverURL + "/api/v1/agent/events"

	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-eventChan:
			if !ok {
				return
			}

			// Keep process monitor container list in sync.
			if evt.EventType == models.EventTypeDocker {
				var payload models.DockerEventPayload
				raw, _ := json.Marshal(evt.Payload)
				json.Unmarshal(raw, &payload)

				switch payload.Action {
				case "start":
					procMon.UpdateContainers([]string{evt.ContainerID})
				case "destroy", "die":
					procMon.RemoveContainer(evt.ContainerID)
				}
			}

			// Forward to server.
			data, err := json.Marshal(evt)
			if err != nil {
				log.Error().Err(err).Msg("Failed to marshal event for forwarding")
				continue
			}

			req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(data))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")

			resp, err := httpClient.Do(req)
			if err != nil {
				log.Error().Err(err).Str("event_id", evt.ID).Msg("Failed to forward event")
				continue
			}
			resp.Body.Close()

			log.Debug().
				Str("event_id", evt.ID).
				Str("type", string(evt.EventType)).
				Msg("Event forwarded to server")
		}
	}
}
