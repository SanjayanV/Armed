package routes

import (
	"fmt"
	"net/http"

	"armed/db"
	"armed/utils"
)

func LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cookie, err := r.Cookie(utils.RefreshTokenCookieName)
	if err == nil && cookie.Value != "" {
		tokenHash := utils.HashToken(cookie.Value)
		// Revoke in DB
		db.DB.Exec("UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ?", tokenHash)
	}

	utils.ClearTokenCookies(w)
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "Logout successful")
}
