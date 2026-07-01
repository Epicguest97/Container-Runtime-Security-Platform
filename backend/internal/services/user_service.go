package services

import (
	"context"
	"fmt"
	"time"

	"container-security-platform/backend/internal/auth"
	"container-security-platform/backend/internal/models"
	"container-security-platform/backend/internal/repositories"

	"github.com/google/uuid"
)

// UserService handles user registration, authentication, and JWT issuance.
type UserService struct {
	repo               *repositories.UserRepository
	jwtSecret          string
	jwtExpirationHours int
}

func NewUserService(repo *repositories.UserRepository, jwtSecret string, expirationHours int) *UserService {
	return &UserService{
		repo:               repo,
		jwtSecret:          jwtSecret,
		jwtExpirationHours: expirationHours,
	}
}

// Register creates a new user account. The first registered user is
// automatically given the admin role regardless of the requested role.
func (s *UserService) Register(ctx context.Context, req models.RegisterRequest) (*models.User, error) {
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	role := req.Role
	if role == "" {
		role = string(auth.RoleViewer)
	}

	// Auto-promote first user to admin.
	count, _ := s.repo.CountUsers(ctx)
	if count == 0 {
		role = string(auth.RoleAdmin)
	}

	now := time.Now().UTC()
	user := &models.User{
		ID:           uuid.New().String(),
		Username:     req.Username,
		PasswordHash: hash,
		Role:         role,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.repo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// Login verifies credentials and returns a signed JWT on success.
func (s *UserService) Login(ctx context.Context, req models.LoginRequest) (*models.LoginResponse, error) {
	user, err := s.repo.GetByUsername(ctx, req.Username)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		return nil, fmt.Errorf("invalid credentials")
	}

	token, err := auth.GenerateToken(user, s.jwtSecret, s.jwtExpirationHours)
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}

	return &models.LoginResponse{
		Token:     token,
		ExpiresIn: s.jwtExpirationHours * 3600,
		User:      user,
	}, nil
}

// GetByID returns a user by their UUID.
func (s *UserService) GetByID(ctx context.Context, id string) (*models.User, error) {
	return s.repo.GetByID(ctx, id)
}
