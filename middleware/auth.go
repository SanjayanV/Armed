package middleware

import (
	"armed/db"
	"armed/utils"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type contextKey string

const (
	UserIDKey      contextKey = "userID"
	SessionIDKey   contextKey = "sessionID"
	UserContextKey contextKey = "authUser"
)

type AuthUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Status   string `json:"status"`
	IsAdmin  bool   `json:"is_admin"`
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   msg,
	})
}

// RequireAuth ensures the user has a valid access token, active uncompromised session, and approved status.
func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(utils.AccessTokenCookieName)
		if err != nil || cookie.Value == "" {
			writeJSONError(w, http.StatusUnauthorized, "Unauthorized: No valid session token found")
			return
		}

		userID, sessionID, err := utils.VerifyAccessToken(cookie.Value)
		if err != nil {
			utils.ClearTokenCookies(w)
			writeJSONError(w, http.StatusUnauthorized, "Unauthorized: Session expired or invalid")
			return
		}

		// Continuous Post-Authentication Verification:
		// Validate that the session is still active and belongs to the same device/network
		var storedIP, storedLastIP, storedUA, storedFP sql.NullString
		var revokedAt, lastUsedAt sql.NullTime
		err = db.DB.QueryRow(
			`SELECT ip_address, last_ip, user_agent, fingerprint_hash, revoked_at, last_used_at
			 FROM sessions 
			 WHERE id = ? AND user_id = ? AND expires_at > CURRENT_TIMESTAMP`,
			sessionID, userID,
		).Scan(&storedIP, &storedLastIP, &storedUA, &storedFP, &revokedAt, &lastUsedAt)

		if err != nil || revokedAt.Valid {
			utils.ClearTokenCookies(w)
			writeJSONError(w, http.StatusUnauthorized, "Unauthorized: Session revoked or expired")
			return
		}

		currentIP := utils.GetClientIP(r)
		currentUA := r.UserAgent()
		currentFP := utils.ComputeFingerprint(r)

		fpMismatch := storedFP.Valid && storedFP.String != "" && storedFP.String != currentFP
		uaMismatch := storedUA.Valid && storedUA.String != "" && storedUA.String != currentUA
		ipMismatch := storedIP.Valid && storedIP.String != "" && !utils.SameSubnet(storedIP.String, currentIP)

		if fpMismatch || uaMismatch || ipMismatch {
			reason := "Session hijack attempt detected: "
			if fpMismatch || uaMismatch {
				reason += "device fingerprint/User-Agent mismatch"
			}
			if ipMismatch {
				if fpMismatch || uaMismatch {
					reason += " and "
				}
				reason += "IP subnet mismatch"
			}

			utils.RevokeSession(sessionID)
			utils.LogSecurityEvent(
				userID, sessionID,
				"session_hijack_blocked", "critical",
				reason,
				storedIP.String, currentIP, storedUA.String, currentUA, "session_revoked",
			)
			utils.ClearTokenCookies(w)
			writeJSONError(w, http.StatusUnauthorized, "Session terminated: "+reason)
			return
		}

		// Minor IP drift within same /24 subnet: log once when IP changes from last_ip
		prevIP := storedIP.String
		if storedLastIP.Valid && storedLastIP.String != "" {
			prevIP = storedLastIP.String
		}

		if prevIP != "" && prevIP != currentIP {
			db.DB.Exec(
				"UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP, last_ip = ?, trust_score = GREATEST(trust_score - 5, 50) WHERE id = ?",
				currentIP, sessionID,
			)
			utils.LogSecurityEvent(
				userID, sessionID,
				"ip_subnet_drift", "low",
				"Client IP changed within same /24 subnet; session allowed with reduced trust score.",
				prevIP, currentIP, storedUA.String, currentUA, "allowed_with_drift",
			)
		} else if !lastUsedAt.Valid || time.Since(lastUsedAt.Time) > time.Minute {
			// Throttle last_used_at writes to at most once per minute
			db.DB.Exec("UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?", sessionID)
		}

		var u AuthUser
		err = db.DB.QueryRow(
			"SELECT id, username, role, status, is_admin FROM users WHERE id = ?",
			userID,
		).Scan(&u.ID, &u.Username, &u.Role, &u.Status, &u.IsAdmin)

		if err != nil {
			if err == sql.ErrNoRows {
				utils.ClearTokenCookies(w)
				writeJSONError(w, http.StatusUnauthorized, "User no longer exists")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "Database error")
			return
		}

		// Only approved users (or admins) may proceed
		if !u.IsAdmin && u.Role != "admin" && u.Status != "approved" {
			utils.ClearTokenCookies(w)
			writeJSONError(w, http.StatusForbidden, "Account is not approved")
			return
		}

		ctx := context.WithValue(r.Context(), UserIDKey, u.ID)
		ctx = context.WithValue(ctx, SessionIDKey, sessionID)
		ctx = context.WithValue(ctx, UserContextKey, u)
		next(w, r.WithContext(ctx))
	}
}

// RequireAdmin ensures the user is authenticated and has admin privileges
func RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		u, ok := r.Context().Value(UserContextKey).(AuthUser)
		if !ok || (!u.IsAdmin && u.Role != "admin") {
			writeJSONError(w, http.StatusForbidden, "Forbidden: Admin access required")
			return
		}

		next(w, r)
	})
}

// RequireRole ensures the user is authenticated and has either the specified role or is an admin
func RequireRole(role string, next http.HandlerFunc) http.HandlerFunc {
	return RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		u, ok := r.Context().Value(UserContextKey).(AuthUser)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}

		if u.IsAdmin || u.Role == "admin" || strings.EqualFold(u.Role, role) {
			next(w, r)
			return
		}

		writeJSONError(w, http.StatusForbidden, "Forbidden: Insufficient role permissions")
	})
}
