package middleware

import (
	"armed/utils"
	"context"
	"net/http"
)

type contextKey string

const UserIDKey contextKey = "userID"

// RequireAuth is a middleware that ensures the user has a valid access token
func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(utils.AccessTokenCookieName)
		if err != nil || cookie.Value == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		userID, err := utils.VerifyAccessToken(cookie.Value)
		if err != nil {
			// Token is invalid or expired
			utils.ClearTokenCookies(w)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// Inject user ID into context
		ctx := context.WithValue(r.Context(), UserIDKey, userID)
		next(w, r.WithContext(ctx))
	}
}
