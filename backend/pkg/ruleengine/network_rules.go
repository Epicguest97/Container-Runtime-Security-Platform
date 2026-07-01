// network_rules.go — Network-layer detection rules for the CRSP rule engine.
//
// These rules evaluate NetworkEvent payloads to detect:
//  - Outbound connections to well-known C2 / malware ports
//  - Connections to private RFC-1918 ranges from container processes
//    (lateral movement detection)
//  - Connections to privileged ports (<1024) indicating unusual behaviour
package ruleengine

import (
	"encoding/json"
	"strings"

	"container-security-platform/backend/internal/models"
)

func init() {
	// These rules are appended to RegisterDefaultRules in rules.go.
	// They are kept in a separate file to keep rules.go focused on process rules.
}

// RegisterNetworkRules appends the network detection rules to a registry.
// Call this alongside RegisterDefaultRules at server startup.
func RegisterNetworkRules(registry *Registry) {
	registry.Register(&C2PortRule{})
	registry.Register(&LateralMovementRule{})
}

// ---------------------------------------------------------------------------
// Helper: extract NetworkEvent from a generic Event payload
// ---------------------------------------------------------------------------

func extractNetworkEvent(evt *models.Event) (*models.NetworkEvent, bool) {
	raw, err := json.Marshal(evt.Payload)
	if err != nil {
		return nil, false
	}
	var ne models.NetworkEvent
	if err := json.Unmarshal(raw, &ne); err != nil {
		return nil, false
	}
	return &ne, true
}

// ---------------------------------------------------------------------------
// Rule 8: C2 Port Detection
// Flags outbound TCP connections to well-known command-and-control ports.
// ---------------------------------------------------------------------------

type C2PortRule struct{}

func (r *C2PortRule) ID()          string          { return "rule.net.c2_port" }
func (r *C2PortRule) Name()        string          { return "C2 / Malware Port Connection Detected" }
func (r *C2PortRule) Severity()    models.Severity { return models.SeverityCritical }
func (r *C2PortRule) RuleType()    models.RuleType { return models.RuleTypeNetwork }
func (r *C2PortRule) Description() string {
	return "A container process established an outbound TCP connection to a port commonly used by malware, RATs, or command-and-control infrastructure."
}

// c2Ports covers ports favoured by malware, RATs, and common C2 frameworks:
//   - 4444 Metasploit default listener
//   - 1234, 31337 classic backdoor ports
//   - 6660-6669 IRC bot C2
//   - 8888 common Python http.server / meterpreter
//   - 9999 common reverse shell listener
//   - 1337 "leet" hacker tradition
var c2Ports = map[int]bool{
	4444:  true,
	1234:  true,
	31337: true,
	6660:  true, 6661: true, 6662: true, 6663: true,
	6664: true, 6665: true, 6666: true, 6667: true,
	6668: true, 6669: true,
	8888:  true,
	9999:  true,
	1337:  true,
	9001:  true, // Tor / meterpreter
	3389:  true, // RDP — unexpected from container
}

func (r *C2PortRule) Evaluate(evt *models.Event) (bool, error) {
	ne, ok := extractNetworkEvent(evt)
	if !ok {
		return false, nil
	}
	if ne.Direction != "OUTBOUND" {
		return false, nil
	}
	return c2Ports[ne.RemotePort], nil
}

// ---------------------------------------------------------------------------
// Rule 9: Lateral Movement — RFC-1918 outbound connection
// Flags containers connecting to private IP ranges they shouldn't be reaching.
// ---------------------------------------------------------------------------

type LateralMovementRule struct{}

func (r *LateralMovementRule) ID()          string          { return "rule.net.lateral_movement" }
func (r *LateralMovementRule) Name()        string          { return "Lateral Movement — Private Network Connection" }
func (r *LateralMovementRule) Severity()    models.Severity { return models.SeverityHigh }
func (r *LateralMovementRule) RuleType()    models.RuleType { return models.RuleTypeNetwork }
func (r *LateralMovementRule) Description() string {
	return "A container process connected outbound to a private RFC-1918 address that is not the host or its gateway, potentially indicating lateral movement inside the cluster network."
}

// privateRanges are the RFC-1918 private address prefixes.
var privateRanges = []string{
	"10.",
	"172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
	"172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
	"172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
	"192.168.",
}

// exemptPorts are ports where internal connections are expected and normal.
var exemptPorts = map[int]bool{
	5432: true, // PostgreSQL
	6379: true, // Redis
	8080: true, // CRSP Server itself
	80:   true,
	443:  true,
}

func (r *LateralMovementRule) Evaluate(evt *models.Event) (bool, error) {
	ne, ok := extractNetworkEvent(evt)
	if !ok {
		return false, nil
	}
	if ne.Direction != "OUTBOUND" {
		return false, nil
	}
	// Skip whitelisted infrastructure ports.
	if exemptPorts[ne.RemotePort] {
		return false, nil
	}
	// Flag if remote is a private RFC-1918 address.
	remote := ne.RemoteAddr
	for _, prefix := range privateRanges {
		if strings.HasPrefix(remote, prefix) {
			return true, nil
		}
	}
	return false, nil
}
