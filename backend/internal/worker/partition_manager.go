// Package worker implements background maintenance jobs for the CRSP server.
//
// PartitionManager creates weekly PostgreSQL partitions for the events and
// alerts tables up to 4 weeks in advance, and drops partitions older than
// the configured retention period. It runs as a goroutine on a weekly cron.
//
// This eliminates the need for pg_partman while keeping partition maintenance
// fully in-application and version-controllable.
package worker

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

// PartitionManager creates and drops PostgreSQL range partitions for the
// events and alerts tables on a weekly schedule.
type PartitionManager struct {
	pool           *pgxpool.Pool
	retentionWeeks int
	lookaheadWeeks int
}

// NewPartitionManager creates a manager. retentionWeeks is how many weeks of
// data to keep; lookaheadWeeks is how far ahead to pre-create partitions.
func NewPartitionManager(pool *pgxpool.Pool, retentionWeeks, lookaheadWeeks int) *PartitionManager {
	if retentionWeeks <= 0 {
		retentionWeeks = 4
	}
	if lookaheadWeeks <= 0 {
		lookaheadWeeks = 2
	}
	return &PartitionManager{
		pool:           pool,
		retentionWeeks: retentionWeeks,
		lookaheadWeeks: lookaheadWeeks,
	}
}

// Run starts the partition manager. It runs once immediately, then weekly.
// Blocks until ctx is cancelled.
func (p *PartitionManager) Run(ctx context.Context) {
	log.Info().
		Int("retention_weeks", p.retentionWeeks).
		Int("lookahead_weeks", p.lookaheadWeeks).
		Msg("Partition manager started")

	// Run immediately at startup.
	p.tick(ctx)

	// Then every 24 hours (daily check is fine; partitions are weekly).
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("Partition manager stopped")
			return
		case <-ticker.C:
			p.tick(ctx)
		}
	}
}

// tick is called on each maintenance cycle.
func (p *PartitionManager) tick(ctx context.Context) {
	now := time.Now().UTC()

	// Pre-create partitions for the next N weeks.
	for i := 0; i <= p.lookaheadWeeks; i++ {
		week := now.AddDate(0, 0, i*7)
		if err := p.ensurePartitions(ctx, week); err != nil {
			log.Error().Err(err).Time("week", week).Msg("Failed to ensure partitions")
		}
	}

	// Drop partitions older than retention window.
	cutoff := now.AddDate(0, 0, -p.retentionWeeks*7)
	if err := p.dropOldPartitions(ctx, cutoff); err != nil {
		log.Error().Err(err).Msg("Failed to drop old partitions")
	}
}

// ensurePartitions creates the events and alerts partitions for the ISO week
// containing the given time if they do not already exist.
func (p *PartitionManager) ensurePartitions(ctx context.Context, t time.Time) error {
	// Calculate the Monday and Sunday of the ISO week.
	weekStart := isoWeekStart(t)
	weekEnd := weekStart.AddDate(0, 0, 7)
	suffix := weekStart.Format("2006_01_02")

	for _, table := range []string{"events", "alerts"} {
		partName := fmt.Sprintf("%s_%s", table, suffix)
		sql := fmt.Sprintf(`
			CREATE TABLE IF NOT EXISTS %s
			PARTITION OF %s
			FOR VALUES FROM ('%s') TO ('%s')
		`,
			partName, table,
			weekStart.Format("2006-01-02"),
			weekEnd.Format("2006-01-02"),
		)
		if _, err := p.pool.Exec(ctx, sql); err != nil {
			return fmt.Errorf("create partition %s: %w", partName, err)
		}
		log.Debug().Str("partition", partName).Msg("Partition ensured")
	}
	return nil
}

// dropOldPartitions finds and drops partitions with a start date before cutoff.
func (p *PartitionManager) dropOldPartitions(ctx context.Context, cutoff time.Time) error {
	// Query pg_inherits to find child tables of events and alerts.
	rows, err := p.pool.Query(ctx, `
		SELECT c.relname
		FROM   pg_inherits i
		JOIN   pg_class    c ON c.oid  = i.inhrelid
		JOIN   pg_class    p ON p.oid  = i.inhparent
		WHERE  p.relname IN ('events', 'alerts')
		AND    c.relname ~ '^(events|alerts)_\d{4}_\d{2}_\d{2}$'
	`)
	if err != nil {
		return fmt.Errorf("query partitions: %w", err)
	}
	defer rows.Close()

	var toDrop []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			continue
		}
		// Extract date from suffix: events_2026_06_01 → 2026_06_01
		parts := splitPartitionName(name)
		if parts == "" {
			continue
		}
		t, err := time.Parse("2006_01_02", parts)
		if err != nil {
			continue
		}
		if t.Before(cutoff) {
			toDrop = append(toDrop, name)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, name := range toDrop {
		if _, err := p.pool.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", name)); err != nil {
			log.Error().Err(err).Str("partition", name).Msg("Failed to drop partition")
		} else {
			log.Info().Str("partition", name).Msg("Old partition dropped")
		}
	}
	return nil
}

// isoWeekStart returns the Monday of the ISO week containing t.
func isoWeekStart(t time.Time) time.Time {
	weekday := int(t.Weekday())
	if weekday == 0 {
		weekday = 7 // Sunday → 7
	}
	return time.Date(t.Year(), t.Month(), t.Day()-weekday+1, 0, 0, 0, 0, time.UTC)
}

// splitPartitionName extracts the date suffix from a partition name.
// "events_2026_06_01" → "2026_06_01"
func splitPartitionName(name string) string {
	for _, prefix := range []string{"events_", "alerts_"} {
		if len(name) > len(prefix) && name[:len(prefix)] == prefix {
			return name[len(prefix):]
		}
	}
	return ""
}
