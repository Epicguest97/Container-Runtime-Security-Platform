package database

import (
	"context"
	"fmt"
	"os"
	"time"

	"container-security-platform/backend/internal/config"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

type Database struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context, cfg *config.ServerConfig) (*Database, error) {
	connStr := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=%s",
		cfg.Database.User,
		cfg.Database.Password,
		cfg.Database.Host,
		cfg.Database.Port,
		cfg.Database.DBName,
		cfg.Database.SSLMode,
	)

	log.Info().Str("host", cfg.Database.Host).Int("port", cfg.Database.Port).Msg("Connecting to PostgreSQL...")

	poolCfg, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse connection config: %w", err)
	}

	poolCfg.MaxConns = 20
	poolCfg.MinConns = 2
	poolCfg.MaxConnIdleTime = 15 * time.Minute

	var pool *pgxpool.Pool
	for i := 1; i <= 5; i++ {
		pool, err = pgxpool.NewWithConfig(ctx, poolCfg)
		if err == nil {
			err = pool.Ping(ctx)
			if err == nil {
				break
			}
		}

		log.Warn().Err(err).Msgf("PostgreSQL connection attempt %d failed, retrying in 3 seconds...", i)
		time.Sleep(3 * time.Second)
	}

	if err != nil {
		return nil, fmt.Errorf("unable to connect to database after retries: %w", err)
	}

	log.Info().Msg("PostgreSQL connected successfully")
	db := &Database{Pool: pool}

	if err := db.RunMigrations(ctx); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return db, nil
}

func (db *Database) RunMigrations(ctx context.Context) error {
	log.Info().Msg("Running database migrations...")
	
	// Read from project root path
	sqlPath := "database/migrations/000001_init_schema.up.sql"
	sqlBytes, err := os.ReadFile(sqlPath)
	if err != nil {
		return fmt.Errorf("failed to read migrations file %s: %w", sqlPath, err)
	}

	_, err = db.Pool.Exec(ctx, string(sqlBytes))
	if err != nil {
		return fmt.Errorf("failed to execute migrations SQL: %w", err)
	}

	log.Info().Msg("Database migrations completed successfully")
	return nil
}

func (db *Database) Close() {
	if db.Pool != nil {
		db.Pool.Close()
		log.Info().Msg("PostgreSQL connection pool closed")
	}
}
