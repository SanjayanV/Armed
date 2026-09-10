package middleware

import (
	"context"
	"net/http"

	"armed/db"
	"armed/utils"
)

type contextKey string

const UserIDKey contextKey = "userID"

// RequireAuth is a middleware that ensures the user has a valid, unexpired, and unrevoked session
func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(utils.SessionCookieName)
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
			// Token is invalid, expired, or revoked
			utils.ClearSessionCookie(w)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// Update last_used_at
		db.DB.Exec("UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE token_hash = ?", tokenHash)

		// Inject user ID into context
		ctx := context.WithValue(r.Context(), UserIDKey, userID)
		next(w, r.WithContext(ctx))
	}
}
