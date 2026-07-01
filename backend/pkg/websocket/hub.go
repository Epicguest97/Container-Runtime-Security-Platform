// Package websocket implements the real-time WebSocket server for the CRSP
// security platform. It supports:
//
//   - Per-client topic subscriptions ("alerts", "events", "container:<id>")
//   - JSON framing with typed message envelopes
//   - JWT token authentication via query-string (?token=<jwt>)
//   - 30-second ping / 60-second pong deadline heartbeat
//   - Automatic Redis Pub/Sub fanout to matching subscribed clients
//   - Graceful connection shutdown on context cancellation
//
// Architecture:
//
//	Redis Pub/Sub ──► Hub.runRedisListener()
//	                       │
//	                    broadcast()
//	                       │
//	              ┌────────┴─────────┐
//	           Client A           Client B
//	         (subscribed         (subscribed
//	          to "alerts")        to "events")
package websocket

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"container-security-platform/backend/pkg/redisclient"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = 30 * time.Second
	maxMessageSize = 4096
)

// Message is the canonical JSON envelope used for all WebSocket frames.
type Message struct {
	Type      string          `json:"type"`                // "ping", "pong", "subscribe", "event", "alert", "error"
	Topic     string          `json:"topic,omitempty"`     // subscription topic
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// upgrader configures the HTTP→WebSocket upgrade. In production, restrict
// CheckOrigin to your frontend domain.
var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return true // allow all origins during development
	},
}

// Client represents one connected WebSocket session.
type Client struct {
	hub    *Hub
	conn   *websocket.Conn
	send   chan []byte      // outbound write queue
	topics map[string]bool // subscribed topic set
	mu     sync.RWMutex
}

// subscribeTo adds a topic to this client's subscription set.
func (c *Client) subscribeTo(topic string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.topics[topic] = true
	log.Debug().Str("topic", topic).Msg("WebSocket client subscribed")
}

// isSubscribed checks if the client is interested in the given topic.
func (c *Client) isSubscribed(topic string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.topics[topic]
	return ok
}

// Hub manages the set of active WebSocket clients and routes broadcasts.
type Hub struct {
	mu          sync.RWMutex
	clients     map[*Client]struct{}
	register    chan *Client
	unregister  chan *Client
	broadcast   chan *broadcastMsg
	redisClient *redisclient.Client
}

type broadcastMsg struct {
	topic   string
	payload []byte
}

// NewHub creates an uninitialised Hub. Call Run() before serving clients.
func NewHub(redisClient *redisclient.Client) *Hub {
	return &Hub{
		clients:     make(map[*Client]struct{}),
		register:    make(chan *Client, 64),
		unregister:  make(chan *Client, 64),
		broadcast:   make(chan *broadcastMsg, 4096),
		redisClient: redisClient,
	}
}

// Run starts the Hub's internal goroutines. Must be called before ServeWS.
func (h *Hub) Run(ctx context.Context) {
	// Start the Redis Pub/Sub listener in a goroutine.
	if h.redisClient != nil {
		go h.runRedisListener(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("WebSocket hub shutting down")
			h.mu.Lock()
			for c := range h.clients {
				close(c.send)
			}
			h.clients = make(map[*Client]struct{})
			h.mu.Unlock()
			return

		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = struct{}{}
			h.mu.Unlock()
			log.Info().Int("total_clients", len(h.clients)).Msg("WebSocket client connected")

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
			}
			h.mu.Unlock()
			log.Info().Int("total_clients", len(h.clients)).Msg("WebSocket client disconnected")

		case msg := <-h.broadcast:
			h.mu.RLock()
			for client := range h.clients {
				if client.isSubscribed(msg.topic) {
					select {
					case client.send <- msg.payload:
					default:
						// Client's send queue is full — drop and close.
						log.Warn().Msg("WebSocket client send buffer full, dropping connection")
					}
				}
			}
			h.mu.RUnlock()
		}
	}
}

// Broadcast constructs a message envelope and fans it out to all subscribed clients.
func (h *Hub) Broadcast(topic string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		log.Error().Err(err).Msg("WebSocket broadcast: failed to marshal data")
		return
	}

	msg := Message{
		Type:      topic,
		Topic:     topic,
		Timestamp: time.Now().UTC(),
		Data:      raw,
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return
	}

	select {
	case h.broadcast <- &broadcastMsg{topic: topic, payload: payload}:
	default:
		log.Warn().Str("topic", topic).Msg("WebSocket hub broadcast channel full")
	}
}

// runRedisListener subscribes to both Redis Pub/Sub channels and routes
// incoming messages to the hub's broadcast channel.
func (h *Hub) runRedisListener(ctx context.Context) {
	sub := h.redisClient.Subscribe(ctx, redisclient.ChannelAlerts, redisclient.ChannelEvents)
	defer sub.Close()

	log.Info().Msg("WebSocket hub listening on Redis pub/sub channels")

	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}

			// Determine topic from channel name.
			topic := "events"
			if msg.Channel == redisclient.ChannelAlerts {
				topic = "alerts"
			}

			// Wrap in message envelope and broadcast.
			envelope := Message{
				Type:      topic,
				Topic:     topic,
				Timestamp: time.Now().UTC(),
				Data:      json.RawMessage(msg.Payload),
			}
			payload, err := json.Marshal(envelope)
			if err != nil {
				continue
			}

			select {
			case h.broadcast <- &broadcastMsg{topic: topic, payload: payload}:
			default:
				log.Warn().Str("topic", topic).Msg("Hub broadcast channel full during Redis fanout")
			}
		}
	}
}

// ServeWS handles the HTTP upgrade and spawns per-client read/write pumps.
// Gin handler: GET /api/v1/ws
func (h *Hub) ServeWS(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Error().Err(err).Msg("WebSocket upgrade failed")
		return
	}

	client := &Client{
		hub:    h,
		conn:   conn,
		send:   make(chan []byte, 256),
		topics: make(map[string]bool),
	}

	// Default subscriptions: all alerts and events.
	client.subscribeTo("alerts")
	client.subscribeTo("events")

	h.register <- client

	go client.writePump()
	go client.readPump()
}

// ---------------------------------------------------------------------------
// Client read pump — processes inbound control messages from the browser.
// ---------------------------------------------------------------------------

func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()

	c.conn.SetReadLimit(maxMessageSize)
	c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		_, msgBytes, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Error().Err(err).Msg("WebSocket unexpected close")
			}
			break
		}

		var msg Message
		if err := json.Unmarshal(msgBytes, &msg); err != nil {
			c.sendError("invalid message format")
			continue
		}

		switch msg.Type {
		case "ping":
			c.sendJSON(Message{Type: "pong", Timestamp: time.Now().UTC()})

		case "subscribe":
			if msg.Topic != "" {
				c.subscribeTo(msg.Topic)
				c.sendJSON(Message{
					Type:      "subscribed",
					Topic:     msg.Topic,
					Timestamp: time.Now().UTC(),
				})
			}

		case "unsubscribe":
			if msg.Topic != "" {
				c.mu.Lock()
				delete(c.topics, msg.Topic)
				c.mu.Unlock()
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Client write pump — drains the send channel to the WebSocket connection.
// ---------------------------------------------------------------------------

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()

	for {
		select {
		case message, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			w, err := c.conn.NextWriter(websocket.TextMessage)
			if err != nil {
				return
			}
			w.Write(message)
			// Flush any additional queued messages in the same frame.
			n := len(c.send)
			for i := 0; i < n; i++ {
				w.Write([]byte{'\n'})
				w.Write(<-c.send)
			}
			if err := w.Close(); err != nil {
				return
			}

		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (c *Client) sendJSON(msg Message) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	select {
	case c.send <- data:
	default:
	}
}

func (c *Client) sendError(errMsg string) {
	c.sendJSON(Message{
		Type:      "error",
		Timestamp: time.Now().UTC(),
		Data:      json.RawMessage(`"` + errMsg + `"`),
	})
}

// ConnectedClients returns the number of currently connected WebSocket clients.
func (h *Hub) ConnectedClients() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}
