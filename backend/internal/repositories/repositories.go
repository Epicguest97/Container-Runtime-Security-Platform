package repositories

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ContainerRepository handles all persistence operations for Container entities.
type ContainerRepository struct {
	pool *pgxpool.Pool
}

func NewContainerRepository(pool *pgxpool.Pool) *ContainerRepository {
	return &ContainerRepository{pool: pool}
}

// Upsert inserts or updates a container record (idempotent on container ID).
func (r *ContainerRepository) Upsert(ctx context.Context, c models.Container) error {
	labelsJSON, _ := json.Marshal(c.Labels)
	netJSON, _ := json.Marshal(c.NetworkSettings)
	mountsJSON, _ := json.Marshal(c.Mounts)

	_, err := r.pool.Exec(ctx, `
		INSERT INTO containers (id, name, image, status, created_at, labels, network_settings, mounts)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (id) DO UPDATE
		  SET name             = EXCLUDED.name,
		      image            = EXCLUDED.image,
		      status           = EXCLUDED.status,
		      labels           = EXCLUDED.labels,
		      network_settings = EXCLUDED.network_settings,
		      mounts           = EXCLUDED.mounts
	`, c.ID, c.Name, c.Image, c.Status, c.CreatedAt, labelsJSON, netJSON, mountsJSON)
	if err != nil {
		return fmt.Errorf("container upsert failed: %w", err)
	}
	return nil
}

// UpdateStatus changes only the status column for an existing container.
func (r *ContainerRepository) UpdateStatus(ctx context.Context, id, status string) error {
	_, err := r.pool.Exec(ctx, `UPDATE containers SET status = $1 WHERE id = $2`, status, id)
	if err != nil {
		return fmt.Errorf("container status update failed: %w", err)
	}
	return nil
}

// Delete removes a container row by ID.
func (r *ContainerRepository) Delete(ctx context.Context, id string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM containers WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("container delete failed: %w", err)
	}
	return nil
}

// List returns all containers optionally filtered by status.
func (r *ContainerRepository) List(ctx context.Context, status string) ([]models.Container, error) {
	query := `SELECT id, name, image, status, created_at, labels FROM containers`
	args := []any{}
	if status != "" {
		query += ` WHERE status = $1`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("container list query failed: %w", err)
	}
	defer rows.Close()

	var containers []models.Container
	for rows.Next() {
		var c models.Container
		var labelsBytes []byte
		if err := rows.Scan(&c.ID, &c.Name, &c.Image, &c.Status, &c.CreatedAt, &labelsBytes); err != nil {
			return nil, fmt.Errorf("container row scan failed: %w", err)
		}
		if labelsBytes != nil {
			json.Unmarshal(labelsBytes, &c.Labels)
		}
		containers = append(containers, c)
	}
	return containers, rows.Err()
}

// GetByID fetches a single container by its ID.
func (r *ContainerRepository) GetByID(ctx context.Context, id string) (*models.Container, error) {
	var c models.Container
	var labelsBytes []byte

	err := r.pool.QueryRow(ctx,
		`SELECT id, name, image, status, created_at, labels FROM containers WHERE id = $1`, id,
	).Scan(&c.ID, &c.Name, &c.Image, &c.Status, &c.CreatedAt, &labelsBytes)
	if err != nil {
		return nil, fmt.Errorf("container get by ID failed: %w", err)
	}
	if labelsBytes != nil {
		json.Unmarshal(labelsBytes, &c.Labels)
	}
	return &c, nil
}

// -----------------------------------------------------------------------------

// EventRepository handles all persistence operations for Event entities.
type EventRepository struct {
	pool *pgxpool.Pool
}

func NewEventRepository(pool *pgxpool.Pool) *EventRepository {
	return &EventRepository{pool: pool}
}

// Insert persists a single event row.
func (r *EventRepository) Insert(ctx context.Context, e models.Event) error {
	payloadJSON, _ := json.Marshal(e.Payload)
	_, err := r.pool.Exec(ctx, `
		INSERT INTO events (id, container_id, event_type, payload, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT DO NOTHING
	`, e.ID, e.ContainerID, string(e.EventType), payloadJSON, e.CreatedAt)
	if err != nil {
		return fmt.Errorf("event insert failed: %w", err)
	}
	return nil
}

// BulkInsert uses pgx CopyFrom for high-throughput batch writes.
func (r *EventRepository) BulkInsert(ctx context.Context, events []models.Event) error {
	if len(events) == 0 {
		return nil
	}

	rows := make([][]any, 0, len(events))
	for _, e := range events {
		payloadJSON, _ := json.Marshal(e.Payload)
		rows = append(rows, []any{e.ID, e.ContainerID, string(e.EventType), payloadJSON, e.CreatedAt})
	}

	_, err := r.pool.CopyFrom(ctx,
		[]string{"events"},
		[]string{"id", "container_id", "event_type", "payload", "created_at"},
		&copyFromRows{rows: rows},
	)
	if err != nil {
		// Fall back to individual inserts on conflict errors
		for _, e := range events {
			_ = r.Insert(ctx, e)
		}
	}
	return nil
}

// List retrieves paginated events for a given container.
func (r *EventRepository) List(ctx context.Context, containerID string, limit, offset int) ([]models.Event, int, error) {
	var total int
	countQuery := `SELECT COUNT(*) FROM events WHERE ($1 = '' OR container_id = $1)`
	r.pool.QueryRow(ctx, countQuery, containerID).Scan(&total)

	query := `SELECT id, container_id, event_type, payload, created_at FROM events
		WHERE ($1 = '' OR container_id = $1)
		ORDER BY created_at DESC LIMIT $2 OFFSET $3`

	rows, err := r.pool.Query(ctx, query, containerID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("event list query failed: %w", err)
	}
	defer rows.Close()

	var result []models.Event
	for rows.Next() {
		var e models.Event
		var payloadBytes []byte
		if err := rows.Scan(&e.ID, &e.ContainerID, &e.EventType, &payloadBytes, &e.CreatedAt); err != nil {
			return nil, 0, err
		}
		json.Unmarshal(payloadBytes, &e.Payload)
		result = append(result, e)
	}
	return result, total, rows.Err()
}

// -----------------------------------------------------------------------------

// AlertRepository handles all persistence operations for Alert entities.
type AlertRepository struct {
	pool *pgxpool.Pool
}

func NewAlertRepository(pool *pgxpool.Pool) *AlertRepository {
	return &AlertRepository{pool: pool}
}

// Insert persists a new alert.
func (r *AlertRepository) Insert(ctx context.Context, a models.Alert) error {
	payloadJSON, _ := json.Marshal(a.Payload)
	_, err := r.pool.Exec(ctx, `
		INSERT INTO alerts (id, rule_id, container_id, event_id, title, description, severity, payload, status, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT DO NOTHING
	`, a.ID, a.RuleID, a.ContainerID, a.EventID, a.Title, a.Description,
		string(a.Severity), payloadJSON, a.Status, a.CreatedAt)
	if err != nil {
		return fmt.Errorf("alert insert failed: %w", err)
	}
	return nil
}

// UpdateStatus changes the lifecycle status of an alert.
func (r *AlertRepository) UpdateStatus(ctx context.Context, id, status string, createdAt time.Time) error {
	_, err := r.pool.Exec(ctx, `UPDATE alerts SET status = $1 WHERE id = $2 AND created_at = $3`, status, id, createdAt)
	if err != nil {
		return fmt.Errorf("alert update status failed: %w", err)
	}
	return nil
}

// List retrieves paginated alerts with optional severity filter.
func (r *AlertRepository) List(ctx context.Context, severity string, limit, offset int) ([]models.Alert, int, error) {
	var total int
	r.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts WHERE ($1 = '' OR severity = $1)`, severity,
	).Scan(&total)

	rows, err := r.pool.Query(ctx, `
		SELECT id, rule_id, container_id, event_id, title, description, severity, payload, status, created_at
		FROM alerts
		WHERE ($1 = '' OR severity = $1)
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`, severity, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("alert list query failed: %w", err)
	}
	defer rows.Close()

	var result []models.Alert
	for rows.Next() {
		var a models.Alert
		var payloadBytes []byte
		if err := rows.Scan(&a.ID, &a.RuleID, &a.ContainerID, &a.EventID,
			&a.Title, &a.Description, &a.Severity, &payloadBytes, &a.Status, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		json.Unmarshal(payloadBytes, &a.Payload)
		result = append(result, a)
	}
	return result, total, rows.Err()
}

// ProcessRepository handles persistence for process snapshots.
type ProcessRepository struct {
	pool *pgxpool.Pool
}

func NewProcessRepository(pool *pgxpool.Pool) *ProcessRepository {
	return &ProcessRepository{pool: pool}
}

// Upsert inserts or updates a process entry keyed on (container_id, pid).
func (r *ProcessRepository) Upsert(ctx context.Context, p models.Process) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO processes (container_id, pid, ppid, comm, cmdline, username, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (container_id, pid) DO UPDATE
		  SET ppid     = EXCLUDED.ppid,
		      comm     = EXCLUDED.comm,
		      cmdline  = EXCLUDED.cmdline,
		      username = EXCLUDED.username
	`, p.ContainerID, p.PID, p.PPID, p.Comm, p.Cmdline, p.Username, p.CreatedAt)
	if err != nil {
		return fmt.Errorf("process upsert failed: %w", err)
	}
	return nil
}

// ListByContainer returns all processes belonging to a container.
func (r *ProcessRepository) ListByContainer(ctx context.Context, containerID string) ([]models.Process, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT container_id, pid, ppid, comm, cmdline, username, created_at
		FROM processes
		WHERE container_id = $1
		ORDER BY pid ASC
	`, containerID)
	if err != nil {
		return nil, fmt.Errorf("process list query failed: %w", err)
	}
	defer rows.Close()

	var result []models.Process
	for rows.Next() {
		var p models.Process
		if err := rows.Scan(&p.ContainerID, &p.PID, &p.PPID, &p.Comm, &p.Cmdline, &p.Username, &p.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

// DeleteByContainer removes all process rows for a container (on container death).
func (r *ProcessRepository) DeleteByContainer(ctx context.Context, containerID string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM processes WHERE container_id = $1`, containerID)
	return err
}

// -----------------------------------------------------------------------------
// copyFromRows adapts a [][]any slice to pgx.CopyFromSource.
type copyFromRows struct {
	rows [][]any
	idx  int
}

func (c *copyFromRows) Next() bool {
	c.idx++
	return c.idx <= len(c.rows)
}

func (c *copyFromRows) Values() ([]any, error) {
	return c.rows[c.idx-1], nil
}

func (c *copyFromRows) Err() error {
	return nil
}
