package container

import (
	"context"
	"fmt"
	"strings"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
	"github.com/rs/zerolog/log"
)

type DockerMonitor struct {
	cli        *client.Client
	socketPath string
}

func NewDockerMonitor(socketPath string) (*DockerMonitor, error) {
	var cli *client.Client
	var err error

	if socketPath != "" {
		cli, err = client.NewClientWithOpts(client.WithHost(socketPath), client.WithAPIVersionNegotiation())
	} else {
		cli, err = client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create docker client: %w", err)
	}

	return &DockerMonitor{
		cli:        cli,
		socketPath: socketPath,
	}, nil
}

// SyncActiveContainers lists all currently active containers on start
func (m *DockerMonitor) SyncActiveContainers(ctx context.Context) ([]models.Container, error) {
	list, err := m.cli.ContainerList(ctx, container.ListOptions{All: false})
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	var containers []models.Container
	for _, c := range list {
		createdTime := time.Unix(c.Created, 0)
		
		inspect, err := m.cli.ContainerInspect(ctx, c.ID)
		if err != nil {
			log.Warn().Err(err).Str("container_id", c.ID).Msg("Failed to inspect container during sync")
			continue
		}

		containers = append(containers, models.Container{
			ID:        c.ID,
			Name:      strings.TrimPrefix(inspect.Name, "/"),
			Image:     c.Image,
			Status:    c.State,
			CreatedAt: createdTime,
			Labels:    c.Labels,
		})
	}

	return containers, nil
}

// StartEventListener starts tailing the docker socket for container events
func (m *DockerMonitor) StartEventListener(ctx context.Context, eventChan chan<- *models.Event) error {
	log.Info().Msg("Starting Docker event listener...")

	filter := filters.NewArgs()
	filter.Add("type", "container")

	msgChan, errChan := m.cli.Events(ctx, events.ListOptions{
		Filters: filter,
	})

	go func() {
		for {
			select {
			case <-ctx.Done():
				log.Info().Msg("Stopping Docker event listener due to context cancel")
				return
			case err := <-errChan:
				if err != nil {
					log.Error().Err(err).Msg("Docker event stream error")
				}
				return
			case msg := <-msgChan:
				m.handleDockerEvent(ctx, msg, eventChan)
			}
		}
	}()

	return nil
}

func (m *DockerMonitor) handleDockerEvent(ctx context.Context, msg events.Message, eventChan chan<- *models.Event) {
	log.Debug().
		Str("action", string(msg.Action)).
		Str("container_id", msg.Actor.ID).
		Msg("Received raw docker event")

	evt := &models.Event{
		ID:          fmt.Sprintf("%s-%d", msg.Actor.ID, msg.Time),
		ContainerID: msg.Actor.ID,
		EventType:   models.EventTypeDocker,
		CreatedAt:   time.Unix(msg.Time, msg.TimeNano),
	}

	payload := models.DockerEventPayload{
		Action: string(msg.Action),
		Image:  msg.Actor.Attributes["image"],
		Name:   msg.Actor.Attributes["name"],
	}

	if string(msg.Action) == "start" {
		inspect, err := m.cli.ContainerInspect(ctx, msg.Actor.ID)
		if err == nil && inspect.State != nil {
			payload.HostPID = inspect.State.Pid
		}
	}

	if exitCode, ok := msg.Actor.Attributes["exitCode"]; ok {
		payload.ExitCode = exitCode
	}

	evt.Payload = payload
	eventChan <- evt
}
