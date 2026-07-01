package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"container-security-platform/backend/internal/api"
	"container-security-platform/backend/internal/auth"
	"container-security-platform/backend/internal/config"
	"container-security-platform/backend/internal/database"
	"container-security-platform/backend/internal/logger"
	"container-security-platform/backend/internal/middleware"
	"container-security-platform/backend/internal/models"
	"container-security-platform/backend/internal/repositories"
	"container-security-platform/backend/internal/services"
	"container-security-platform/backend/internal/worker"
	"container-security-platform/backend/pkg/redisclient"
	"container-security-platform/backend/pkg/ruleengine"
	wspkg "container-security-platform/backend/pkg/websocket"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// Build-time variables injected via -ldflags.
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

func main() {
	configPath := flag.String("config", "configs/server.yaml", "Path to server configuration file")
	devMode := flag.Bool("dev", true, "Enable development log output format")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("crsp-server version=%s commit=%s built=%s\n", Version, GitCommit, BuildTime)
		os.Exit(0)
	}

	cfg, err := config.LoadServerConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL config error: %v\n", err)
		os.Exit(1)
	}

	logger.Init(cfg.Server.LogLevel, *devMode)

	if !*devMode {
		gin.SetMode(gin.ReleaseMode)
	}

	log.Info().
		Str("version", Version).
		Str("commit", GitCommit).
		Str("built", BuildTime).
		Msg("Starting Container Runtime Security Platform Server")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// -----------------------------------------------------------------------
	// Database
	// -----------------------------------------------------------------------
	db, err := database.Connect(ctx, cfg)
	if err != nil {
		log.Warn().Err(err).Msg("PostgreSQL unavailable — running in DB-less mode")
		db = nil
	}
	if db != nil {
		defer db.Close()
		// Start partition manager.
		pm := worker.NewPartitionManager(db.Pool, 8, 2) // 8-week retention
		go pm.Run(ctx)
	}

	// -----------------------------------------------------------------------
	// Redis
	// -----------------------------------------------------------------------
	var redisClient *redisclient.Client
	if rc, err := redisclient.Connect(ctx, cfg); err != nil {
		log.Warn().Err(err).Msg("Redis unavailable — real-time streaming disabled")
	} else {
		redisClient = rc
		defer redisClient.Close()
	}

	// -----------------------------------------------------------------------
	// WebSocket Hub
	// -----------------------------------------------------------------------
	hub := wspkg.NewHub(redisClient)
	go hub.Run(ctx)

	// -----------------------------------------------------------------------
	// Repositories & Services
	// -----------------------------------------------------------------------
	var (
		containerSvc *services.ContainerService
		eventSvc     *services.EventService
		alertSvc     *services.AlertService
		processSvc   *services.ProcessService
		userSvc      *services.UserService
	)

	if db != nil {
		contRepo := repositories.NewContainerRepository(db.Pool)
		evtRepo := repositories.NewEventRepository(db.Pool)
		alertRepo := repositories.NewAlertRepository(db.Pool)
		procRepo := repositories.NewProcessRepository(db.Pool)
		userRepo := repositories.NewUserRepository(db.Pool)

		containerSvc = services.NewContainerService(contRepo)
		eventSvc = services.NewEventService(evtRepo)
		alertSvc = services.NewAlertService(alertRepo)
		processSvc = services.NewProcessService(procRepo)
		userSvc = services.NewUserService(userRepo, cfg.Server.JWTSecret, cfg.Server.JWTExpirationHours)

		go eventSvc.RunBatcher(ctx)
		log.Info().Msg("Database-backed services initialized")
	} else {
		log.Warn().Msg("Running without PostgreSQL — persistence disabled")
	}

	// -----------------------------------------------------------------------
	// Rule Engine
	// -----------------------------------------------------------------------
	registry := ruleengine.NewRegistry()
	ruleengine.RegisterDefaultRules(registry)
	ruleengine.RegisterNetworkRules(registry)

	alertCallback := func(callbackCtx context.Context, alert *models.Alert) {
		if alertSvc != nil {
			alertSvc.Insert(callbackCtx, *alert)
		}
		if redisClient != nil {
			redisClient.PublishAlert(callbackCtx, alert)
			redisClient.IncrAlertCounter(callbackCtx)
		}
		hub.Broadcast("alerts", alert)
	}

	engine := ruleengine.NewEngine(registry, runtime.NumCPU(), alertCallback)
	go engine.Run(ctx)

	// -----------------------------------------------------------------------
	// Gin Router
	// -----------------------------------------------------------------------
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(middleware.RequestID())
	r.Use(middleware.SecurityHeaders())
	r.Use(middleware.ZerologRequestLogger())
	r.Use(middleware.CORS())

	rl := middleware.NewRateLimiter(200, 60*time.Second)
	r.Use(rl.Middleware())

	// -----------------------------------------------------------------------
	// Public routes (no auth required)
	// -----------------------------------------------------------------------
	authHandler := api.NewAuthHandler(userSvc)
	authRoutes := r.Group("/api/v1/auth")
	{
		authRoutes.POST("/register", authHandler.Register)
		authRoutes.POST("/login", authHandler.Login)
	}

	// Health + version (public)
	r.GET("/api/v1/health", func(c *gin.Context) {
		dbStatus := "unavailable"
		if db != nil {
			if err := db.Pool.Ping(c.Request.Context()); err == nil {
				dbStatus = "ok"
			}
		}
		redisStatus := "unavailable"
		if redisClient != nil {
			redisStatus = "ok"
		}
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"db":      dbStatus,
			"redis":   redisStatus,
			"version": Version,
			"commit":  GitCommit,
			"time":    time.Now().UTC(),
		})
	})

	// -----------------------------------------------------------------------
	// Agent ingest routes (PSK auth — no JWT required)
	// -----------------------------------------------------------------------
	agent := r.Group("/api/v1/agent")
	agent.Use(middleware.AgentAuth(cfg.Server.AgentKey))
	{
		agent.POST("/sync", handleAgentSync(containerSvc, redisClient))
		agent.POST("/events", handleAgentEvent(eventSvc, containerSvc, processSvc, redisClient, hub, engine))
	}

	// -----------------------------------------------------------------------
	// Authenticated REST API routes
	// -----------------------------------------------------------------------
	jwtMW := auth.JWTMiddleware(cfg.Server.JWTSecret)

	v1 := r.Group("/api/v1")
	v1.Use(jwtMW)
	{
		// /me
		v1.GET("/auth/me", authHandler.Me)

		// Stats (any authenticated user)
		v1.GET("/stats", func(c *gin.Context) {
			var evtCount, alertCount int64
			if redisClient != nil {
				evtCount, alertCount, _ = redisClient.GetCounters(c.Request.Context())
			}
			c.JSON(http.StatusOK, gin.H{
				"events_total":     evtCount,
				"alerts_total":     alertCount,
				"ws_clients":       hub.ConnectedClients(),
				"rules_registered": registry.Count(),
				"version":          Version,
			})
		})

		// Containers (viewer+)
		contHandler := api.NewContainerHandler(containerSvc)
		v1.GET("/containers", contHandler.List)
		v1.GET("/containers/:id", contHandler.GetByID)

		// Processes (viewer+)
		procHandler := api.NewProcessHandler(processSvc)
		v1.GET("/containers/:id/processes", procHandler.ListByContainer)

		// Events (viewer+)
		evtHandler := api.NewEventHandler(eventSvc)
		v1.GET("/events", evtHandler.List)

		// Alerts (viewer+)
		alertHandler := api.NewAlertHandler(alertSvc)
		v1.GET("/alerts", alertHandler.List)

		// Update alert status (operator+)
		v1.PATCH("/alerts/:id/status",
			auth.RequireRole(auth.RoleOperator),
			alertHandler.UpdateStatus,
		)

		// WebSocket (any authenticated user — token via ?token= query param)
		v1.GET("/ws", hub.ServeWS)
	}

	// -----------------------------------------------------------------------
	// HTTP Server
	// -----------------------------------------------------------------------
	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Server.Port),
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Info().
			Int("port", cfg.Server.Port).
			Int("rules", registry.Count()).
			Msg("Server listening")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal().Err(err).Msg("HTTP server error")
		}
	}()

	// -----------------------------------------------------------------------
	// Graceful shutdown
	// -----------------------------------------------------------------------
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Info().Msg("Shutdown signal received...")
	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error().Err(err).Msg("HTTP server forced shutdown")
	}
	log.Info().Msg("Server stopped cleanly")
}

// ---------------------------------------------------------------------------
// Extracted handler funcs (keep main readable)
// ---------------------------------------------------------------------------

func handleAgentSync(
	containerSvc *services.ContainerService,
	redisClient *redisclient.Client,
) gin.HandlerFunc {
	return func(c *gin.Context) {
		var containers []models.Container
		if err := c.ShouldBindJSON(&containers); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		log.Info().Int("count", len(containers)).Msg("Agent container sync")
		if containerSvc != nil {
			containerSvc.SyncFromAgent(c.Request.Context(), containers)
		}
		if redisClient != nil {
			for i := range containers {
				redisClient.CacheContainer(c.Request.Context(), &containers[i])
			}
		}
		c.JSON(http.StatusOK, gin.H{"status": "ok", "synced": len(containers)})
	}
}

func handleAgentEvent(
	eventSvc *services.EventService,
	containerSvc *services.ContainerService,
	processSvc *services.ProcessService,
	redisClient *redisclient.Client,
	hub *wspkg.Hub,
	engine *ruleengine.Engine,
) gin.HandlerFunc {
	return func(c *gin.Context) {
		var evt models.Event
		if err := c.ShouldBindJSON(&evt); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		log.Info().
			Str("event_id", evt.ID).
			Str("container_id", evt.ContainerID).
			Str("type", string(evt.EventType)).
			Msg("Received security event")

		if eventSvc != nil {
			eventSvc.Enqueue(evt)
		}
		if redisClient != nil {
			redisClient.PublishEvent(c.Request.Context(), &evt)
			redisClient.IncrEventCounter(c.Request.Context())
		}
		hub.Broadcast("events", &evt)
		engine.Submit(&evt)

		if containerSvc != nil && evt.EventType == models.EventTypeDocker {
			containerSvc.HandleDockerEvent(c.Request.Context(), evt)
			if redisClient != nil {
				var dp models.DockerEventPayload
				raw, _ := json.Marshal(evt.Payload)
				json.Unmarshal(raw, &dp)
				switch dp.Action {
				case "start":
					redisClient.CacheContainer(c.Request.Context(), &models.Container{
						ID: evt.ContainerID, Name: dp.Name, Image: dp.Image, Status: "running",
					})
				case "destroy":
					redisClient.DeleteContainerCache(c.Request.Context(), evt.ContainerID)
					redisClient.DeletePIDMap(c.Request.Context(), evt.ContainerID)
				}
			}
		}

		if processSvc != nil && evt.EventType == models.EventTypeProcess {
			var pe models.ProcessEvent
			raw, _ := json.Marshal(evt.Payload)
			if json.Unmarshal(raw, &pe) == nil {
				processSvc.Upsert(c.Request.Context(), models.Process{
					ContainerID: evt.ContainerID, PID: pe.PID, PPID: pe.PPID,
					Comm: pe.Comm, Cmdline: pe.Cmdline, Username: pe.Username,
					CreatedAt: evt.CreatedAt,
				})
			}
		}

		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	}
}
