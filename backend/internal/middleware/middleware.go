// Package middleware provides reusable Gin middleware components.
package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// ZerologRequestLogger returns a Gin middleware that emits structured request logs.
func ZerologRequestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		if q := c.Request.URL.RawQuery; q != "" {
			path += "?" + q
		}

		c.Next()

		latency := time.Since(start)
		status := c.Writer.Status()

		l := log.Info()
		if status >= 500 {
			l = log.Error()
		} else if status >= 400 {
			l = log.Warn()
		}

		l.Str("method", c.Request.Method).
			Str("path", path).
			Int("status", status).
			Dur("latency", latency).
			Str("ip", c.ClientIP()).
			Str("error", c.Errors.ByType(gin.ErrorTypePrivate).String()).
			Msg("request")
	}
}

// CORS returns permissive CORS headers suitable for local development.
// In production, restrict AllowOrigins to your frontend domain.
func CORS() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Authorization")

		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// -----------------------------------------------------------------------------
// Simple in-process sliding-window rate limiter (per IP).
// Swap for Redis-backed implementation in production.
// -----------------------------------------------------------------------------

type rateLimitEntry struct {
	count    int
	windowAt time.Time
}

type RateLimiter struct {
	mu       sync.Mutex
	entries  map[string]*rateLimitEntry
	limit    int
	window   time.Duration
}

func NewRateLimiter(requestsPerWindow int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		entries: make(map[string]*rateLimitEntry),
		limit:   requestsPerWindow,
		window:  window,
	}
	// Background cleanup goroutine.
	go func() {
		for range time.Tick(window * 2) {
			rl.mu.Lock()
			now := time.Now()
			for k, v := range rl.entries {
				if now.Sub(v.windowAt) > window {
					delete(rl.entries, k)
				}
			}
			rl.mu.Unlock()
		}
	}()
	return rl
}

func (rl *RateLimiter) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()

		rl.mu.Lock()
		entry, ok := rl.entries[ip]
		now := time.Now()
		if !ok || now.Sub(entry.windowAt) > rl.window {
			rl.entries[ip] = &rateLimitEntry{count: 1, windowAt: now}
			rl.mu.Unlock()
			c.Next()
			return
		}
		entry.count++
		if entry.count > rl.limit {
			rl.mu.Unlock()
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "rate limit exceeded",
			})
			return
		}
		rl.mu.Unlock()
		c.Next()
	}
}
