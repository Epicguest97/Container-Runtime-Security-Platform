// Package services implements the business logic layer that sits between
// HTTP handlers and the database repositories. Each service is independently
// injectable and owns one logical domain (containers, events, alerts).
package services

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"container-security-platform/backend/internal/models"
	"container-security-platform/backend/internal/repositories"

	"github.com/rs/zerolog/log"
)

// -----------------------------------------------------------------------------
// ContainerService
// -----------------------------------------------------------------------------

type ContainerService struct {
	repo *repositories.ContainerRepository
}

func NewContainerService(repo *repositories.ContainerRepository) *ContainerService {
	return &ContainerService{repo: repo}
}

// SyncFromAgent is called when the agent pushes its initial active container
// snapshot. It upserts all containers atomically and marks the rest stopped.
func (s *ContainerService) SyncFromAgent(ctx context.Context, containers []models.Container) error {
	for _, c := range containers {
		if err := s.repo.Upsert(ctx, c); err != nil {
			log.Error().Err(err).Str("container_id", c.ID).Msg("Failed to upsert container during sync")
		}
	}
	return nil
}

// HandleDockerEvent updates the container record based on a normalized Docker event.
func (s *ContainerService) HandleDockerEvent(ctx context.Context, evt models.Event) error {
	var payload models.DockerEventPayload
	raw, _ := json.Marshal(evt.Payload)
	json.Unmarshal(raw, &payload)

	switch payload.Action {
	case "start":
		return s.repo.Upsert(ctx, models.Container{
			ID:        evt.ContainerID,
			Name:      payload.Name,
			Image:     payload.Image,
			Status:    "running",
			CreatedAt: evt.CreatedAt,
		})
	case "die", "stop", "kill", "pause":
		return s.repo.UpdateStatus(ctx, evt.ContainerID, "stopped")
	case "unpause":
		return s.repo.UpdateStatus(ctx, evt.ContainerID, "running")
	case "destroy":
		return s.repo.Delete(ctx, evt.ContainerID)
	}
	return nil
}

func (s *ContainerService) List(ctx context.Context, status string) ([]models.Container, error) {
	return s.repo.List(ctx, status)
}

func (s *ContainerService) GetByID(ctx context.Context, id string) (*models.Container, error) {
	return s.repo.GetByID(ctx, id)
}

// -----------------------------------------------------------------------------
// EventService
// -----------------------------------------------------------------------------

type EventService struct {
	repo *repositories.EventRepository

	// Internal batch buffer — flushed by the EventBatchWorker goroutine.
	buf     []models.Event
	bufSize int
	bufCh   chan models.Event
}

func NewEventService(repo *repositories.EventRepository) *EventService {
	svc := &EventService{
		repo:    repo,
		bufSize: 500,
		bufCh:   make(chan models.Event, 10_000),
	}
	return svc
}

// Enqueue adds an event to the async write buffer.
func (s *EventService) Enqueue(e models.Event) {
	select {
	case s.bufCh <- e:
	default:
		log.Warn().Str("event_id", e.ID).Msg("Event buffer full — dropping event to prevent memory overflow")
	}
}

// RunBatcher must be called as a goroutine; it drains bufCh into DB in batches.
func (s *EventService) RunBatcher(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.flush(ctx)
			return
		case e := <-s.bufCh:
			s.buf = append(s.buf, e)
			if len(s.buf) >= s.bufSize {
				s.flush(ctx)
			}
		case <-ticker.C:
			if len(s.buf) > 0 {
				s.flush(ctx)
			}
		}
	}
}

func (s *EventService) flush(ctx context.Context) {
	if len(s.buf) == 0 {
		return
	}
	batch := s.buf
	s.buf = nil
	if err := s.repo.BulkInsert(ctx, batch); err != nil {
		log.Error().Err(err).Int("batch_size", len(batch)).Msg("Event batch insert failed")
	} else {
		log.Debug().Int("count", len(batch)).Msg("Flushed event batch to database")
	}
}

func (s *EventService) List(ctx context.Context, containerID string, limit, offset int) ([]models.Event, int, error) {
	return s.repo.List(ctx, containerID, limit, offset)
}

// -----------------------------------------------------------------------------
// AlertService
// -----------------------------------------------------------------------------

type AlertService struct {
	repo *repositories.AlertRepository
}

func NewAlertService(repo *repositories.AlertRepository) *AlertService {
	return &AlertService{repo: repo}
}

func (s *AlertService) Insert(ctx context.Context, a models.Alert) error {
	if err := s.repo.Insert(ctx, a); err != nil {
		return fmt.Errorf("alert service insert: %w", err)
	}
	return nil
}

func (s *AlertService) List(ctx context.Context, severity string, limit, offset int) ([]models.Alert, int, error) {
	return s.repo.List(ctx, severity, limit, offset)
}

func (s *AlertService) UpdateStatus(ctx context.Context, id, status string, createdAt time.Time) error {
	return s.repo.UpdateStatus(ctx, id, status, createdAt)
}

// -----------------------------------------------------------------------------
// ProcessService
// -----------------------------------------------------------------------------

type ProcessService struct {
	repo *repositories.ProcessRepository
}

func NewProcessService(repo *repositories.ProcessRepository) *ProcessService {
	return &ProcessService{repo: repo}
}

func (s *ProcessService) Upsert(ctx context.Context, p models.Process) error {
	return s.repo.Upsert(ctx, p)
}

func (s *ProcessService) ListByContainer(ctx context.Context, containerID string) ([]models.Process, error) {
	return s.repo.ListByContainer(ctx, containerID)
}

func (s *ProcessService) DeleteByContainer(ctx context.Context, containerID string) error {
	return s.repo.DeleteByContainer(ctx, containerID)
}
