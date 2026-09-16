package routes

import (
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

	var userID int
	err = db.DB.QueryRow(
		`SELECT user_id FROM sessions 
		 WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP AND revoked_at IS NULL`,
		tokenHash,
	).Scan(&userID)

	if err != nil {
		utils.ClearTokenCookies(w)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Token is valid, generate a new Access Token
	accessToken, err := utils.GenerateAccessToken(userID)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Update last_used_at for the refresh token
	db.DB.Exec("UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE token_hash = ?", tokenHash)

	// Set the new Access Token cookie (the refresh token remains the same)
	utils.SetTokenCookies(w, accessToken, cookie.Value)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Token refreshed successfully",
	})
}
