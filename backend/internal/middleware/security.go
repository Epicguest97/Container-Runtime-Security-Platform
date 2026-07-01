// Package middleware — security headers, request ID injection, and config validation.
// This file extends middleware.go with production-hardening handlers.
package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// RequestID adds a unique X-Request-ID header to every request and injects
// the ID into the Gin context for downstream logging correlation.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetHeader("X-Request-ID")
		if requestID == "" {
			requestID = uuid.New().String()
		}
		c.Set("request_id", requestID)
		c.Header("X-Request-ID", requestID)
		c.Next()
	}
}

// SecurityHeaders adds defence-in-depth HTTP security headers equivalent
// to a minimal Helmet.js configuration. Suitable for API servers.
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Prevent MIME sniffing attacks.
		c.Header("X-Content-Type-Options", "nosniff")

		// Prevent clickjacking via iframe embedding.
		c.Header("X-Frame-Options", "DENY")

		// Enable XSS filter in legacy browsers (belt-and-suspenders).
		c.Header("X-XSS-Protection", "1; mode=block")

		// Prevent the browser from sending referrer to external sites.
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")

		// Aggressive CSP for pure API servers — no HTML content served.
		c.Header("Content-Security-Policy", "default-src 'none'")

		// Remove the X-Powered-By header (gin sets "gin" by default in some builds).
		c.Header("X-Powered-By", "")

		// HSTS: require HTTPS for one year (enable only when TLS is terminated here).
		// c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

		c.Next()
	}
}

// AgentAuth is a simple pre-shared key middleware for the agent-facing ingest
// routes. The agent sends "X-Agent-Key: <configured_key>" with every request.
// This prevents arbitrary clients from injecting fake events.
func AgentAuth(agentKey string) gin.HandlerFunc {
	if agentKey == "" {
		// No key configured — allow all ingest (dev mode).
		return func(c *gin.Context) { c.Next() }
	}
	return func(c *gin.Context) {
		key := c.GetHeader("X-Agent-Key")
		if key != agentKey {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid agent key"})
			return
		}
		c.Next()
	}
}
