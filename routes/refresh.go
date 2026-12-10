package routes

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"armed/db"
	"armed/utils"
)

func RefreshHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cookie, err := r.Cookie(utils.RefreshTokenCookieName)
	if err != nil || cookie.Value == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	tokenHash := utils.HashToken(cookie.Value)

	var sessionID int64
	var userID int
	var storedIP, storedUA, storedFP sql.NullString

	err = db.DB.QueryRow(
		`SELECT id, user_id, ip_address, user_agent, fingerprint_hash FROM sessions 
		 WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP AND revoked_at IS NULL`,
		tokenHash,
	).Scan(&sessionID, &userID, &storedIP, &storedUA, &storedFP)

	if err != nil {
		utils.ClearTokenCookies(w)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	currentIP := utils.GetClientIP(r)
	currentUA := r.UserAgent()
	currentFP := utils.ComputeFingerprint(r)

	// Validate device fingerprint & IP subnet on refresh
	if (storedFP.Valid && storedFP.String != "" && storedFP.String != currentFP) ||
		(storedUA.Valid && storedUA.String != "" && storedUA.String != currentUA) ||
		(storedIP.Valid && storedIP.String != "" && !utils.SameSubnet(storedIP.String, currentIP)) {

		utils.RevokeSession(sessionID)
		utils.LogSecurityEvent(
			userID, sessionID,
			"refresh_hijack_blocked", "critical",
			"Refresh token used from mismatched IP or device fingerprint; session revoked.",
			storedIP.String, currentIP, storedUA.String, currentUA, "session_revoked",
		)
		utils.ClearTokenCookies(w)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Session security violation detected. Please log in again.",
		})
		return
	}

	// Token is valid and continuous verification passed; generate a new Access Token
	accessToken, err := utils.GenerateAccessToken(userID, sessionID)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Update last_used_at and last_ip for the refresh token
	db.DB.Exec("UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP, last_ip = ? WHERE id = ?", currentIP, sessionID)

	// Set the new Access Token cookie (the refresh token remains the same)
	utils.SetTokenCookies(w, accessToken, cookie.Value)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Token refreshed successfully",
	})
}
