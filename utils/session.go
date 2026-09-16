package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"time"

	"armed/db"

	"github.com/golang-jwt/jwt/v5"
)

const (
	AccessTokenCookieName  = "__Host-access_token"
	RefreshTokenCookieName = "__Host-refresh_token"
)

var jwtSecret = []byte(getEnvOrDefault("JWT_SECRET", "super-secret-default-key-change-me"))

func getEnvOrDefault(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// GenerateRefreshToken creates a new 32-byte opaque random token
func GenerateRefreshToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}

// HashToken hashes the refresh token using SHA-256 for secure DB storage
func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return base64.URLEncoding.EncodeToString(hash[:])
}

// GenerateAccessToken generates a short-lived JWT for API access
func GenerateAccessToken(userID int) (string, error) {
	claims := jwt.MapClaims{
		"user_id": userID,
		"exp":     time.Now().Add(15 * time.Minute).Unix(),
		"iat":     time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

// VerifyAccessToken parses and validates a JWT access token, returning the user ID
func VerifyAccessToken(tokenString string) (int, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
	})

	if err != nil {
		return 0, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		if userIDFloat, ok := claims["user_id"].(float64); ok {
			return int(userIDFloat), nil
		}
	}
	return 0, errors.New("invalid access token")
}

// CreateTokens generates an access token and a refresh token, stores the refresh token in the DB, and returns them
func CreateTokens(userID int, ipAddress string, userAgent string) (string, string, error) {
	accessToken, err := GenerateAccessToken(userID)
	if err != nil {
		return "", "", err
	}

	refreshToken, err := GenerateRefreshToken()
	if err != nil {
		return "", "", err
	}

	tokenHash := HashToken(refreshToken)
	expiresAt := time.Now().Add(7 * 24 * time.Hour) // 7 days

	_, err = db.DB.Exec(
		`INSERT INTO sessions (user_id, token_hash, expires_at, ip_address, user_agent) 
		 VALUES (?, ?, ?, ?, ?)`,
		userID, tokenHash, expiresAt, ipAddress, userAgent,
	)

	if err != nil {
		return "", "", err
	}

	return accessToken, refreshToken, nil
}

// SetTokenCookies sets the secure cookies for both tokens
func SetTokenCookies(w http.ResponseWriter, accessToken string, refreshToken string) {
	// Access Token Cookie (15 mins)
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    accessToken,
		Path:     "/",
		MaxAge:   900, // 15 mins
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

	// Refresh Token Cookie (7 days)
	// Path is set to "/" so that /logout can also access it to revoke it
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    refreshToken,
		Path:     "/",
		MaxAge:   7 * 24 * 3600, // 7 days
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// ClearTokenCookies removes both cookies
func ClearTokenCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}
