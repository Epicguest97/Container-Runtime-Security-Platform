// Package ruleengine implements the pluggable, concurrent security rule
// evaluation engine for the CRSP platform.
//
// # Design
//
// Every detection rule implements the RulePlugin interface. Rules are
// registered at startup with the Registry. When an event arrives, the
// Engine fans it out to a worker pool — each worker evaluates the full
// rule set against that event concurrently.
//
// Rule authors never touch the dispatch or alert-generation code; they
// only implement RulePlugin and register the rule with Register().
//
// # Severity Ordering
//
//	CRITICAL > HIGH > MEDIUM > LOW
//
// # Extensibility
//
// New rule types are added by:
//  1. Creating a new file in this package (or an external package).
//  2. Implementing the RulePlugin interface.
//  3. Calling engine.Register(myRule) at server startup.
//
// No other code changes are required.
package ruleengine

import (
	"context"
	"sync"
	"time"

	"container-security-platform/backend/internal/models"

	"github.com/rs/zerolog/log"
)

// ---------------------------------------------------------------------------
// RulePlugin — the core extensibility interface
// ---------------------------------------------------------------------------

// RulePlugin is the interface that every detection rule must implement.
// Implementations are expected to be stateless and goroutine-safe.
type RulePlugin interface {
	// ID returns a unique, machine-readable rule identifier.
	// Example: "rule.proc.reverse_shell"
	ID() string

	// Name returns a human-readable display name.
	Name() string

	// Description returns a human-readable explanation of what the rule detects.
	Description() string

	// Severity returns the criticality level of a match.
	Severity() models.Severity

	// RuleType declares which event categories this rule handles.
	// The engine will only call Evaluate for matching event types.
	RuleType() models.RuleType

	// Evaluate inspects an event and returns true when a security violation
	// is detected. Returning an error suppresses alert generation for that
	// evaluation cycle (treated as a non-match with logging).
	Evaluate(event *models.Event) (bool, error)
}

// ---------------------------------------------------------------------------
// Registry — rule registration and lookup
// ---------------------------------------------------------------------------

// Registry holds all registered rules indexed by ID.
type Registry struct {
	mu    sync.RWMutex
	rules map[string]RulePlugin
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{rules: make(map[string]RulePlugin)}
}

// Register adds a rule to the registry. Panics on duplicate IDs (detected
// at startup, not at runtime).
func (r *Registry) Register(rule RulePlugin) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.rules[rule.ID()]; exists {
		panic("ruleengine: duplicate rule ID: " + rule.ID())
	}
	r.rules[rule.ID()] = rule
	log.Info().Str("rule_id", rule.ID()).Str("severity", string(rule.Severity())).Msg("Security rule registered")
}

// All returns a snapshot of all registered rules.
func (r *Registry) All() []RulePlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RulePlugin, 0, len(r.rules))
	for _, rule := range r.rules {
		out = append(out, rule)
	}
	return out
}

// Get returns a single rule by ID and a bool indicating whether it exists.
func (r *Registry) Get(id string) (RulePlugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rule, ok := r.rules[id]
	return rule, ok
}

// Count returns the number of registered rules.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rules)
}

// ---------------------------------------------------------------------------
// AlertCallback — called by the engine when a rule fires
// ---------------------------------------------------------------------------

// AlertCallback is invoked synchronously in the worker goroutine whenever
// a rule match is detected. Implementations must be goroutine-safe and
// should not block for long (use a channel or async queue internally).
type AlertCallback func(ctx context.Context, alert *models.Alert)

// ---------------------------------------------------------------------------
// Engine — concurrent rule evaluation
// ---------------------------------------------------------------------------

// Engine drives event evaluation across a pool of worker goroutines.
type Engine struct {
	registry  *Registry
	workers   int
	eventChan chan *models.Event
	onAlert   AlertCallback
}

// NewEngine creates an Engine with the given worker count. A larger worker
// count increases throughput at the cost of CPU cores.
func NewEngine(registry *Registry, workers int, onAlert AlertCallback) *Engine {
	if workers <= 0 {
		workers = 4
	}
	return &Engine{
		registry:  registry,
		workers:   workers,
		eventChan: make(chan *models.Event, 10_000),
		onAlert:   onAlert,
	}
}

// Submit enqueues an event for evaluation. Non-blocking; drops on overflow.
func (e *Engine) Submit(evt *models.Event) {
	select {
	case e.eventChan <- evt:
	default:
		log.Warn().Str("event_id", evt.ID).Msg("Rule engine queue full — event dropped")
	}
}

// Run starts the worker pool. Blocks until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	log.Info().Int("workers", e.workers).Int("rules", e.registry.Count()).Msg("Rule engine started")

	var wg sync.WaitGroup
	for i := 0; i < e.workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			e.workerLoop(ctx, workerID)
		}(i)
	}
	wg.Wait()
	log.Info().Msg("Rule engine stopped")
}

// workerLoop processes events until the context is cancelled.
func (e *Engine) workerLoop(ctx context.Context, workerID int) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-e.eventChan:
			if !ok {
				return
			}
			e.evaluate(ctx, evt)
		}
	}
}

// evaluate runs all rules whose type matches the event type.
func (e *Engine) evaluate(ctx context.Context, evt *models.Event) {
	rules := e.registry.All()
	for _, rule := range rules {
		// Type filter: skip rules that don't handle this event category.
		if !ruleMatchesEventType(rule.RuleType(), evt.EventType) {
			continue
		}

		matched, err := rule.Evaluate(evt)
		if err != nil {
			log.Error().Err(err).Str("rule_id", rule.ID()).Str("event_id", evt.ID).Msg("Rule evaluation error")
			continue
		}

		if matched {
			alert := buildAlert(rule, evt)
			log.Warn().
				Str("rule_id", rule.ID()).
				Str("severity", string(rule.Severity())).
				Str("container_id", evt.ContainerID).
				Str("alert_id", alert.ID).
				Msg("Security alert generated")

			if e.onAlert != nil {
				e.onAlert(ctx, alert)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// ruleMatchesEventType returns true if the rule's declared type matches the
// event's type. A rule with RuleType "DOCKER" handles EventTypeDocker, etc.
func ruleMatchesEventType(ruleType models.RuleType, eventType models.EventType) bool {
	switch ruleType {
	case models.RuleTypeProcess:
		return eventType == models.EventTypeProcess
	case models.RuleTypeFile:
		return eventType == models.EventTypeFile
	case models.RuleTypeNetwork:
		return eventType == models.EventTypeNetwork
	case models.RuleTypeDocker:
		return eventType == models.EventTypeDocker
	}
	return false
}

// buildAlert constructs an Alert value from a matched rule and its triggering event.
func buildAlert(rule RulePlugin, evt *models.Event) *models.Alert {
	return &models.Alert{
		ID:          generateAlertID(evt),
		RuleID:      rule.ID(),
		ContainerID: evt.ContainerID,
		EventID:     evt.ID,
		Title:       rule.Name(),
		Description: rule.Description(),
		Severity:    rule.Severity(),
		Payload:     evt.Payload,
		Status:      "OPEN",
		CreatedAt:   time.Now().UTC(),
	}
}

// generateAlertID creates a deterministic alert ID from the event details.
func generateAlertID(evt *models.Event) string {
	return "alert-" + evt.ID + "-" + string(rune(time.Now().UnixNano()))
}
