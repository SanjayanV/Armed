package routes

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"armed/db"
	"armed/utils"
)

type SecurityEventView struct {
	ID          int    `json:"id"`
	UserID      int    `json:"user_id"`
	SessionID   int64  `json:"session_id"`
	EventType   string `json:"event_type"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	ExpectedIP  string `json:"expected_ip"`
	ObservedIP  string `json:"observed_ip"`
	ActionTaken string `json:"action_taken"`
	CreatedAt   string `json:"created_at"`
}

// SecurityMetricsHandler returns real-time post-auth session metrics
func SecurityMetricsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var activeSessions, hijacksBlocked int
	var avgTrust float64

	db.DB.QueryRow(
		"SELECT COUNT(*), COALESCE(AVG(trust_score), 100) FROM sessions WHERE revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP",
	).Scan(&activeSessions, &avgTrust)

	db.DB.QueryRow(
		"SELECT COUNT(*) FROM security_events WHERE event_type IN ('session_hijack_blocked', 'refresh_hijack_blocked')",
	).Scan(&hijacksBlocked)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":          true,
		"active_sessions":  activeSessions,
		"hijacks_blocked":  hijacksBlocked,
		"avg_trust_score":  avgTrust,
	})
}

// SecurityThreatsHandler returns recent post-auth security events
func SecurityThreatsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rows, err := db.DB.Query(`
		SELECT id, COALESCE(user_id, 0), COALESCE(session_id, 0), event_type, severity, description,
		       COALESCE(expected_ip, ''), COALESCE(observed_ip, ''), action_taken,
		       DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s')
		FROM security_events
		ORDER BY created_at DESC
		LIMIT 50
	`)
	if err != nil {
		http.Error(w, "Failed to query security events", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	events := make([]SecurityEventView, 0)
	for rows.Next() {
		var ev SecurityEventView
		var createdAt sql.NullString
		if err := rows.Scan(&ev.ID, &ev.UserID, &ev.SessionID, &ev.EventType, &ev.Severity, &ev.Description, &ev.ExpectedIP, &ev.ObservedIP, &ev.ActionTaken, &createdAt); err == nil {
			if createdAt.Valid {
				ev.CreatedAt = createdAt.String
			}
			events = append(events, ev)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"events":  events,
		"count":   len(events),
	})
}

// SecurityActionHandler allows revoking a specific session
func SecurityActionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		SessionID int64  `json:"session_id"`
		Action    string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SessionID <= 0 {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	if req.Action == "revoke" {
		utils.RevokeSession(req.SessionID)
		utils.LogSecurityEvent(0, req.SessionID, "manual_revocation", "high", "Session manually revoked via Security Intel.", "", "", "", "", "session_revoked")
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Security action executed",
	})
}

