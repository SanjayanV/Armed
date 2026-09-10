package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"

	"armed/db"
)

const SessionCookieName = "__Host-armed_session"

// GenerateSessionToken creates a new 32-byte opaque random token
func GenerateSessionToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	// Use URLEncoding to ensure it's safe for cookies and URLs
	return base64.URLEncoding.EncodeToString(bytes), nil
}

// HashToken hashes the session token using SHA-256 for secure DB storage
func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return base64.URLEncoding.EncodeToString(hash[:])
}

// CreateSession generates a token, hashes it, stores it in the DB, and returns the raw token
func CreateSession(userID int, ipAddress string, userAgent string) (string, error) {
	token, err := GenerateSessionToken()
	if err != nil {
		return "", err
	}

	tokenHash := HashToken(token)
	expiresAt := time.Now().Add(30 * time.Minute)

	_, err = db.DB.Exec(
		`INSERT INTO sessions (user_id, token_hash, expires_at, ip_address, user_agent) 
		 VALUES (?, ?, ?, ?, ?)`,
		userID, tokenHash, expiresAt, ipAddress, userAgent,
	)

	if err != nil {
		return "", err
	}

	return token, nil
}

// SetSessionCookie sets the secure __Host- session cookie
func SetSessionCookie(w http.ResponseWriter, token string) {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   1800, // 30 minutes in seconds
		HttpOnly: true,
		Secure:   true,           // Required for __Host- prefix
		SameSite: http.SameSiteLaxMode, // Lax is usually good for most logins, Strict if cross-site navigation isn't needed
	}
	http.SetCookie(w, cookie)
}

// ClearSessionCookie removes the session cookie
func ClearSessionCookie(w http.ResponseWriter) {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}
