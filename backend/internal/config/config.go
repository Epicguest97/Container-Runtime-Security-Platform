// Package config — YAML configuration loading with environment variable
// overrides and startup validation.
//
// Environment variable override convention (all prefixed with CRSP_):
//
//	CRSP_SERVER_PORT              → server.port
//	CRSP_SERVER_LOG_LEVEL         → server.log_level
//	CRSP_SERVER_JWT_SECRET        → server.jwt_secret
//	CRSP_DB_HOST                  → database.host
//	CRSP_DB_PORT                  → database.port
//	CRSP_DB_USER                  → database.user
//	CRSP_DB_PASSWORD              → database.password
//	CRSP_DB_NAME                  → database.dbname
//	CRSP_DB_SSLMODE               → database.sslmode
//	CRSP_REDIS_ADDR               → redis.addr
//	CRSP_REDIS_PASSWORD           → redis.password
//	CRSP_AGENT_SERVER_URL         → agent.server_url
//	CRSP_AGENT_KEY                → agent.key  (PSK sent to server)
package config

import (
	"fmt"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

type AgentConfig struct {
	Agent struct {
		ID              string   `yaml:"id"`
		ServerURL       string   `yaml:"server_url"`
		AgentKey        string   `yaml:"agent_key"` // PSK for X-Agent-Key header
		LogLevel        string   `yaml:"log_level"`
		DockerSocket    string   `yaml:"docker_socket"`
		EnableEBPF      bool     `yaml:"enable_ebpf"`
		EBPF            struct {
			BTFPath string `yaml:"btf_path"`
		} `yaml:"ebpf"`
		SyncIntervalSec int      `yaml:"sync_interval_sec"`
		Filters         struct {
			ExcludeImages []string `yaml:"exclude_images"`
		} `yaml:"filters"`
	} `yaml:"agent"`
}

type ServerConfig struct {
	Server struct {
		Port               int    `yaml:"port"`
		GRPCPort           int    `yaml:"grpc_port"`
		LogLevel           string `yaml:"log_level"`
		JWTSecret          string `yaml:"jwt_secret"`
		JWTExpirationHours int    `yaml:"jwt_expiration_hours"`
		AgentKey           string `yaml:"agent_key"` // PSK agents must present
	} `yaml:"server"`
	Database struct {
		Host     string `yaml:"host"`
		Port     int    `yaml:"port"`
		User     string `yaml:"user"`
		Password string `yaml:"password"`
		DBName   string `yaml:"dbname"`
		SSLMode  string `yaml:"sslmode"`
	} `yaml:"database"`
	Redis struct {
		Addr     string `yaml:"addr"`
		Password string `yaml:"password"`
		DB       int    `yaml:"db"`
	} `yaml:"redis"`
	Rules struct {
		Directory string `yaml:"directory"`
	} `yaml:"rules"`
}

// LoadServerConfig reads a YAML config file then applies CRSP_ env overrides.
func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config %s: %w", path, err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}

	// Apply environment variable overrides.
	applyServerEnv(&cfg)

	if err := validateServerConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadAgentConfig reads a YAML config file then applies CRSP_ env overrides.
func LoadAgentConfig(path string) (*AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config %s: %w", path, err)
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent config: %w", err)
	}

	applyAgentEnv(&cfg)

	if err := validateAgentConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ---------------------------------------------------------------------------
// Environment variable overrides
// ---------------------------------------------------------------------------

func applyServerEnv(cfg *ServerConfig) {
	if v := os.Getenv("CRSP_SERVER_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Server.Port = n
		}
	}
	if v := os.Getenv("CRSP_SERVER_LOG_LEVEL"); v != "" {
		cfg.Server.LogLevel = v
	}
	if v := os.Getenv("CRSP_SERVER_JWT_SECRET"); v != "" {
		cfg.Server.JWTSecret = v
	}
	if v := os.Getenv("CRSP_SERVER_JWT_EXPIRATION_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Server.JWTExpirationHours = n
		}
	}
	if v := os.Getenv("CRSP_SERVER_AGENT_KEY"); v != "" {
		cfg.Server.AgentKey = v
	}
	if v := os.Getenv("CRSP_DB_HOST"); v != "" {
		cfg.Database.Host = v
	}
	if v := os.Getenv("CRSP_DB_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Database.Port = n
		}
	}
	if v := os.Getenv("CRSP_DB_USER"); v != "" {
		cfg.Database.User = v
	}
	if v := os.Getenv("CRSP_DB_PASSWORD"); v != "" {
		cfg.Database.Password = v
	}
	if v := os.Getenv("CRSP_DB_NAME"); v != "" {
		cfg.Database.DBName = v
	}
	if v := os.Getenv("CRSP_DB_SSLMODE"); v != "" {
		cfg.Database.SSLMode = v
	}
	if v := os.Getenv("CRSP_REDIS_ADDR"); v != "" {
		cfg.Redis.Addr = v
	}
	if v := os.Getenv("CRSP_REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}
}

func applyAgentEnv(cfg *AgentConfig) {
	if v := os.Getenv("CRSP_AGENT_ID"); v != "" {
		cfg.Agent.ID = v
	}
	if v := os.Getenv("CRSP_AGENT_SERVER_URL"); v != "" {
		cfg.Agent.ServerURL = v
	}
	if v := os.Getenv("CRSP_AGENT_KEY"); v != "" {
		cfg.Agent.AgentKey = v
	}
	if v := os.Getenv("CRSP_AGENT_LOG_LEVEL"); v != "" {
		cfg.Agent.LogLevel = v
	}
}

// ---------------------------------------------------------------------------
// Startup validation
// ---------------------------------------------------------------------------

// validateServerConfig checks all required server config fields are present.
func validateServerConfig(cfg *ServerConfig) error {
	if cfg.Server.Port <= 0 || cfg.Server.Port > 65535 {
		return fmt.Errorf("config: server.port must be 1-65535, got %d", cfg.Server.Port)
	}
	if cfg.Server.JWTSecret == "" {
		return fmt.Errorf("config: server.jwt_secret must be set (use CRSP_SERVER_JWT_SECRET env var in production)")
	}
	if len(cfg.Server.JWTSecret) < 32 {
		// Warn but don't fail — allow short secrets in dev.
		fmt.Fprintf(os.Stderr, "WARNING: jwt_secret is shorter than 32 bytes — insecure for production\n")
	}
	if cfg.Server.JWTExpirationHours <= 0 {
		cfg.Server.JWTExpirationHours = 24
	}
	if cfg.Database.Port <= 0 {
		cfg.Database.Port = 5432
	}
	if cfg.Database.SSLMode == "" {
		cfg.Database.SSLMode = "disable"
	}
	if cfg.Redis.Addr == "" {
		cfg.Redis.Addr = "127.0.0.1:6379"
	}
	return nil
}

// validateAgentConfig checks all required agent config fields are present.
func validateAgentConfig(cfg *AgentConfig) error {
	if cfg.Agent.ServerURL == "" {
		return fmt.Errorf("config: agent.server_url must be set")
	}
	if cfg.Agent.DockerSocket == "" {
		cfg.Agent.DockerSocket = "unix:///var/run/docker.sock"
	}
	if cfg.Agent.SyncIntervalSec <= 0 {
		cfg.Agent.SyncIntervalSec = 10
	}
	if cfg.Agent.LogLevel == "" {
		cfg.Agent.LogLevel = "info"
	}
	return nil
}
