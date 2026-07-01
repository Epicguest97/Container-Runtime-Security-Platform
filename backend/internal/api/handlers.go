// Package api contains all Gin HTTP handler functions.
// Handlers are kept thin — they parse/validate input, delegate to the service
// layer, and serialize the response. No business logic lives here.
package api

import (
	"net/http"
	"strconv"
	"time"

	"container-security-platform/backend/internal/models"
	"container-security-platform/backend/internal/services"

	"github.com/gin-gonic/gin"
)

// -----------------------------------------------------------------------------
// ContainerHandler
// -----------------------------------------------------------------------------

type ContainerHandler struct {
	svc *services.ContainerService
}

func NewContainerHandler(svc *services.ContainerService) *ContainerHandler {
	return &ContainerHandler{svc: svc}
}

// GET /api/v1/containers
func (h *ContainerHandler) List(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	status := c.Query("status") // optional: "running" | "stopped"
	containers, err := h.svc.List(c.Request.Context(), status)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if containers == nil {
		containers = []models.Container{}
	}
	c.JSON(http.StatusOK, models.ListContainersResponse{
		Containers: containers,
		Total:      len(containers),
	})
}

// GET /api/v1/containers/:id
func (h *ContainerHandler) GetByID(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	id := c.Param("id")
	container, err := h.svc.GetByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "container not found"})
		return
	}
	c.JSON(http.StatusOK, container)
}

// -----------------------------------------------------------------------------
// EventHandler
// -----------------------------------------------------------------------------

type EventHandler struct {
	svc *services.EventService
}

func NewEventHandler(svc *services.EventService) *EventHandler {
	return &EventHandler{svc: svc}
}

// GET /api/v1/events
func (h *EventHandler) List(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	containerID := c.Query("container_id")
	limit := queryInt(c, "limit", 50)
	offset := queryInt(c, "offset", 0)

	events, total, err := h.svc.List(c.Request.Context(), containerID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if events == nil {
		events = []models.Event{}
	}
	c.JSON(http.StatusOK, models.ListEventsResponse{Events: events, Total: total})
}

// -----------------------------------------------------------------------------
// AlertHandler
// -----------------------------------------------------------------------------

type AlertHandler struct {
	svc *services.AlertService
}

func NewAlertHandler(svc *services.AlertService) *AlertHandler {
	return &AlertHandler{svc: svc}
}

// GET /api/v1/alerts
func (h *AlertHandler) List(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	severity := c.Query("severity")
	limit := queryInt(c, "limit", 50)
	offset := queryInt(c, "offset", 0)

	alerts, total, err := h.svc.List(c.Request.Context(), severity, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if alerts == nil {
		alerts = []models.Alert{}
	}
	c.JSON(http.StatusOK, models.ListAlertsResponse{Alerts: alerts, Total: total})
}

// PATCH /api/v1/alerts/:id/status
func (h *AlertHandler) UpdateStatus(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	id := c.Param("id")

	var req models.UpdateAlertStatusRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// We use current time as a sentinel — in a partitioned table the real
	// timestamp would come from the alert record itself (future: lookup first).
	if err := h.svc.UpdateStatus(c.Request.Context(), id, req.Status, time.Now()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

// -----------------------------------------------------------------------------
// ProcessHandler
// -----------------------------------------------------------------------------

type ProcessHandler struct {
	svc *services.ProcessService
}

func NewProcessHandler(svc *services.ProcessService) *ProcessHandler {
	return &ProcessHandler{svc: svc}
}

// GET /api/v1/containers/:id/processes
func (h *ProcessHandler) ListByContainer(c *gin.Context) {
	if h.svc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return
	}
	containerID := c.Param("id")
	procs, err := h.svc.ListByContainer(c.Request.Context(), containerID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if procs == nil {
		procs = []models.Process{}
	}
	c.JSON(http.StatusOK, gin.H{"processes": procs, "total": len(procs)})
}

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

func queryInt(c *gin.Context, key string, defaultVal int) int {
	v := c.Query(key)
	if v == "" {
		return defaultVal
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return defaultVal
	}
	return n
}
