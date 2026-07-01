// Package redisclient provides a production-ready Redis client wrapper with
// connection pooling, Pub/Sub, caching helpers, and live counter support.
//
// Redis key namespacing convention used throughout this package:
//
//	crsp:cache:containers         → Hash: containerID → JSON container metadata
//	crsp:cache:pid:<containerID>  → Hash: hostPID → containerID (reverse PID map)
//	crsp:counter:events           → String: total events processed
//	crsp:counter:alerts           → String: total alerts generated
//	crsp:counter:events:rate      → String: events per second (refreshed by batcher)
//	crsp:pubsub:alerts            → Pub/Sub channel for real-time alert broadcasting
//	crsp:pubsub:events            → Pub/Sub channel for real-time event broadcasting
package redisclient

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"container-security-platform/backend/internal/config"
	"container-security-platform/backend/internal/models"

	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
)

const (
	// Pub/Sub channel names
	ChannelAlerts = "crsp:pubsub:alerts"
	ChannelEvents = "crsp:pubsub:events"

	// Cache key prefixes
	keyContainerCache = "crsp:cache:containers"
	keyPIDPrefix      = "crsp:cache:pid:"
	keyCounterEvents  = "crsp:counter:events"
	keyCounterAlerts  = "crsp:counter:alerts"

	// Default TTLs
	containerCacheTTL = 10 * time.Minute
	pidCacheTTL       = 5 * time.Minute
)

// Client wraps go-redis and exposes domain-specific helpers.
type Client struct {
	rdb *goredis.Client
}

// Connect creates a Redis client, pings the server, and returns the wrapper.
func Connect(ctx context.Context, cfg *config.ServerConfig) (*Client, error) {
	rdb := goredis.NewClient(&goredis.Options{
		Addr:         cfg.Redis.Addr,
		Password:     cfg.Redis.Password,
		DB:           cfg.Redis.DB,
		PoolSize:     20,
		MinIdleConns: 5,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	})

	log.Info().Str("addr", cfg.Redis.Addr).Msg("Connecting to Redis...")

	if err := rdb.Ping(ctx).Err(); err != nil {
		rdb.Close()
		return nil, fmt.Errorf("redis ping failed: %w", err)
	}

	log.Info().Msg("Redis connected successfully")
	return &Client{rdb: rdb}, nil
}

// Close shuts down the Redis connection pool.
func (c *Client) Close() error {
	return c.rdb.Close()
}

// ---------------------------------------------------------------------------
// Pub/Sub
// ---------------------------------------------------------------------------

// PublishAlert serializes an alert and publishes it to the alerts channel.
func (c *Client) PublishAlert(ctx context.Context, alert *models.Alert) error {
	data, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}
	return c.rdb.Publish(ctx, ChannelAlerts, data).Err()
}

// PublishEvent serializes an event and publishes it to the events channel.
func (c *Client) PublishEvent(ctx context.Context, evt *models.Event) error {
	data, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	return c.rdb.Publish(ctx, ChannelEvents, data).Err()
}

// Subscribe returns a Pub/Sub subscription to one or more channels.
// The caller is responsible for calling sub.Close() when done.
func (c *Client) Subscribe(ctx context.Context, channels ...string) *goredis.PubSub {
	return c.rdb.Subscribe(ctx, channels...)
}

// ---------------------------------------------------------------------------
// Container cache
// ---------------------------------------------------------------------------

// CacheContainer stores container metadata in a Redis hash with TTL refresh.
func (c *Client) CacheContainer(ctx context.Context, container *models.Container) error {
	data, err := json.Marshal(container)
	if err != nil {
		return fmt.Errorf("marshal container: %w", err)
	}
	pipe := c.rdb.Pipeline()
	pipe.HSet(ctx, keyContainerCache, container.ID, data)
	pipe.Expire(ctx, keyContainerCache, containerCacheTTL)
	_, err = pipe.Exec(ctx)
	return err
}

// GetCachedContainer fetches a single container from the cache.
func (c *Client) GetCachedContainer(ctx context.Context, id string) (*models.Container, error) {
	data, err := c.rdb.HGet(ctx, keyContainerCache, id).Bytes()
	if err != nil {
		return nil, fmt.Errorf("container cache miss: %w", err)
	}
	var container models.Container
	if err := json.Unmarshal(data, &container); err != nil {
		return nil, fmt.Errorf("unmarshal container: %w", err)
	}
	return &container, nil
}

// GetAllCachedContainers returns all containers from the Redis hash.
func (c *Client) GetAllCachedContainers(ctx context.Context) ([]models.Container, error) {
	result, err := c.rdb.HGetAll(ctx, keyContainerCache).Result()
	if err != nil {
		return nil, fmt.Errorf("container cache get all: %w", err)
	}
	containers := make([]models.Container, 0, len(result))
	for _, v := range result {
		var c models.Container
		if err := json.Unmarshal([]byte(v), &c); err == nil {
			containers = append(containers, c)
		}
	}
	return containers, nil
}

// DeleteContainerCache removes a single container from the cache hash.
func (c *Client) DeleteContainerCache(ctx context.Context, id string) error {
	return c.rdb.HDel(ctx, keyContainerCache, id).Err()
}

// ---------------------------------------------------------------------------
// PID → Container ID reverse map
// ---------------------------------------------------------------------------

// SetPIDMap maps a host PID to a Docker container ID (used by process monitor
// for fast O(1) container resolution without scanning /proc/<pid>/cgroup).
func (c *Client) SetPIDMap(ctx context.Context, containerID string, pids []int) error {
	key := keyPIDPrefix + containerID
	pipe := c.rdb.Pipeline()
	for _, pid := range pids {
		pipe.HSet(ctx, key, fmt.Sprintf("%d", pid), containerID)
	}
	pipe.Expire(ctx, key, pidCacheTTL)
	_, err := pipe.Exec(ctx)
	return err
}

// LookupPID resolves a host PID to its container ID.
func (c *Client) LookupPID(ctx context.Context, containerID string, pid int) (string, error) {
	key := keyPIDPrefix + containerID
	return c.rdb.HGet(ctx, key, fmt.Sprintf("%d", pid)).Result()
}

// DeletePIDMap removes the PID map for a container (on container death).
func (c *Client) DeletePIDMap(ctx context.Context, containerID string) error {
	return c.rdb.Del(ctx, keyPIDPrefix+containerID).Err()
}

// ---------------------------------------------------------------------------
// Live counters
// ---------------------------------------------------------------------------

// IncrEventCounter atomically increments the total event counter and returns
// the new value.
func (c *Client) IncrEventCounter(ctx context.Context) (int64, error) {
	return c.rdb.Incr(ctx, keyCounterEvents).Result()
}

// IncrAlertCounter atomically increments the total alert counter and returns
// the new value.
func (c *Client) IncrAlertCounter(ctx context.Context) (int64, error) {
	return c.rdb.Incr(ctx, keyCounterAlerts).Result()
}

// GetCounters returns a snapshot of the live event and alert counters.
func (c *Client) GetCounters(ctx context.Context) (events, alerts int64, err error) {
	pipe := c.rdb.Pipeline()
	evtCmd := pipe.Get(ctx, keyCounterEvents)
	altCmd := pipe.Get(ctx, keyCounterAlerts)
	if _, err = pipe.Exec(ctx); err != nil && err != goredis.Nil {
		return 0, 0, fmt.Errorf("get counters: %w", err)
	}
	events, _ = evtCmd.Int64()
	alerts, _ = altCmd.Int64()
	return events, alerts, nil
}
