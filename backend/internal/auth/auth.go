// Package auth implements JWT-based authentication and RBAC middleware for
// the CRSP API server.
//
// Roles (in ascending privilege order):
//
//	viewer   — read-only access to containers, events, alerts
//	operator — viewer + can update alert status
//	admin    — operator + can register users, manage rules, view audit log
//
// JWT claims structure:
//
//	{
//	  "sub": "<user_id>",
//	  "username": "<username>",
//	  "role": "viewer|operator|admin",
//	  "exp": <unix_timestamp>,
//	  "iat": <unix_timestamp>
//	}
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// ─── Role definitions ─────────────────────────────────────────────────────────

// Role represents a user permission level.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

// rolePriority maps roles to numeric priority for comparison.
var rolePriority = map[Role]int{
	RoleViewer:   1,
	RoleOperator: 2,
	RoleAdmin:    3,
}

// HasAtLeast returns true if r is at least as privileged as required.
func (r Role) HasAtLeast(required Role) bool {
	return rolePriority[r] >= rolePriority[required]
}

// ─── JWT Claims ───────────────────────────────────────────────────────────────

// Claims extends jwt.RegisteredClaims with CRSP-specific fields.
type Claims struct {
	UserID   string `json:"sub"`
	Username string `json:"username"`
	Role     Role   `json:"role"`
	jwt.RegisteredClaims
}

// contextKey is an unexported type for context keys to prevent collisions.
type contextKey string

const claimsKey contextKey = "claims"

// ─── Token generation ─────────────────────────────────────────────────────────

// GenerateToken creates and signs a JWT for the given user.
func GenerateToken(user *models.User, jwtSecret string, expirationHours int) (string, error) {
	if expirationHours <= 0 {
		expirationHours = 24
	}
	claims := Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     Role(user.Role),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Duration(expirationHours) * time.Hour)),
			Issuer:    "crsp",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(jwtSecret))
}

// ParseToken validates a raw JWT string and returns its claims.
func ParseToken(tokenString, jwtSecret string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(jwtSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}
	return claims, nil
}

// ClaimsFromContext extracts validated JWT claims from a Gin context.
func ClaimsFromContext(c *gin.Context) (*Claims, bool) {
	val, exists := c.Get(string(claimsKey))
	if !exists {
		return nil, false
	}
	claims, ok := val.(*Claims)
	return claims, ok
}

// ClaimsFromGoContext extracts JWT claims from a standard context.Context.
func ClaimsFromGoContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsKey).(*Claims)
	return claims, ok
}

// ─── Password hashing ─────────────────────────────────────────────────────────

// HashPassword hashes a plaintext password using bcrypt cost 12.
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", fmt.Errorf("bcrypt hash: %w", err)
	}
	return string(hash), nil
}

// CheckPassword compares a bcrypt hash against a plaintext password.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// ─── Gin middleware ───────────────────────────────────────────────────────────

// JWTMiddleware validates the Bearer token in the Authorization header and
// stores the parsed claims in the Gin context. Unauthenticated requests
// receive a 401 response. Call this on route groups that require auth.
func JWTMiddleware(jwtSecret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" {
			// Also accept token as query parameter for WebSocket upgrades.
			if t := c.Query("token"); t != "" {
				header = "Bearer " + t
			} else {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization header"})
				return
			}
		}

		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "malformed authorization header"})
			return
		}

		claims, err := ParseToken(parts[1], jwtSecret)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}

		c.Set(string(claimsKey), claims)
		c.Next()
	}
}

// RequireRole returns middleware that enforces a minimum role level.
// Must be chained after JWTMiddleware.
func RequireRole(minimum Role) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, ok := ClaimsFromContext(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "no claims in context"})
			return
		}
		if !claims.Role.HasAtLeast(minimum) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": fmt.Sprintf("role '%s' is insufficient; requires '%s'", claims.Role, minimum),
			})
			return
		}
		c.Next()
	}
}
