package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"armed/db"

	"github.com/golang-jwt/jwt/v5"
)

const (
	AccessTokenCookieName  = "__Host-access_token"
	RefreshTokenCookieName = "__Host-refresh_token"
)

var jwtSecret = initJWTSecret()

func initJWTSecret() []byte {
	if value, ok := os.LookupEnv("JWT_SECRET"); ok && value != "" {
		return []byte(value)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("failed to generate random JWT secret: %v", err)
	}
	log.Println("WARNING: JWT_SECRET not set; generated ephemeral random secret for this process")
	return b
}

func isTrustedProxy(remoteIP string) bool {
	trusted := os.Getenv("TRUSTED_PROXIES")
	if trusted == "" {
		return false
	}
	for _, entry := range strings.Split(trusted, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil {
				if ip := net.ParseIP(remoteIP); ip != nil && cidr.Contains(ip) {
					return true
				}
			}
		} else if entry == remoteIP {
			return true
		}
	}
	return false
}

// GetClientIP extracts the client IP address without port.
// Forwarded headers are only trusted when RemoteAddr is in TRUSTED_PROXIES.
func GetClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}

	if isTrustedProxy(remoteHost) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) > 0 {
				ip := strings.TrimSpace(parts[0])
				if ip != "" {
					return ip
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}

	return remoteHost
}

// ComputeFingerprint creates a deterministic SHA-256 hash of client device headers
func ComputeFingerprint(r *http.Request) string {
	ua := r.UserAgent()
	lang := r.Header.Get("Accept-Language")
	platform := r.Header.Get("Sec-CH-UA-Platform")
	raw := ua + "|" + lang + "|" + platform
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// SameSubnet checks if two IPs are identical or in the same /24 IPv4 subnet
func SameSubnet(ip1, ip2 string) bool {
	if ip1 == ip2 {
		return true
	}
	p1 := net.ParseIP(ip1)
	p2 := net.ParseIP(ip2)
	if p1 == nil || p2 == nil {
		return false
	}
	v1 := p1.To4()
	v2 := p2.To4()
	if v1 != nil && v2 != nil {
		return v1[0] == v2[0] && v1[1] == v2[1] && v1[2] == v2[2]
	}
	return p1.Equal(p2)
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

// GenerateAccessToken generates a short-lived JWT bound to a specific session ID
func GenerateAccessToken(userID int, sessionID int64) (string, error) {
	claims := jwt.MapClaims{
		"user_id": userID,
		"sid":     sessionID,
		"exp":     time.Now().Add(15 * time.Minute).Unix(),
		"iat":     time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

// VerifyAccessToken parses and validates a JWT access token, returning (userID, sessionID, error)
func VerifyAccessToken(tokenString string) (int, int64, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return jwtSecret, nil
	})

	if err != nil {
		return 0, 0, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		userIDFloat, okUID := claims["user_id"].(float64)
		sidFloat, okSID := claims["sid"].(float64)
		if okUID && okSID {
			return int(userIDFloat), int64(sidFloat), nil
		}
	}
	return 0, 0, errors.New("invalid access token")
}

// CreateTokens creates a DB session bound to IP & device fingerprint, then generates access & refresh tokens
func CreateTokens(userID int, r *http.Request) (string, string, error) {
	refreshToken, err := GenerateRefreshToken()
	if err != nil {
		return "", "", err
	}

	tokenHash := HashToken(refreshToken)
	expiresAt := time.Now().Add(7 * 24 * time.Hour) // 7 days
	clientIP := GetClientIP(r)
	userAgent := r.UserAgent()
	fingerprint := ComputeFingerprint(r)

	res, err := db.DB.Exec(
		`INSERT INTO sessions (user_id, token_hash, expires_at, ip_address, last_ip, user_agent, fingerprint_hash, trust_score) 
		 VALUES (?, ?, ?, ?, ?, ?, ?, 100)`,
		userID, tokenHash, expiresAt, clientIP, clientIP, userAgent, fingerprint,
	)
	if err != nil {
		return "", "", err
	}

	sessionID, err := res.LastInsertId()
	if err != nil {
		return "", "", err
	}

	accessToken, err := GenerateAccessToken(userID, sessionID)
	if err != nil {
		return "", "", err
	}

	return accessToken, refreshToken, nil
}

// RevokeSession marks a session as revoked in the database
func RevokeSession(sessionID int64) {
	db.DB.Exec("UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP, trust_score = 0 WHERE id = ?", sessionID)
}

// LogSecurityEvent records a post-authentication anomaly or hijack attempt
func LogSecurityEvent(userID int, sessionID int64, eventType, severity, description, expectedIP, observedIP, expectedUA, observedUA, actionTaken string) {
	db.DB.Exec(
		`INSERT INTO security_events (user_id, session_id, event_type, severity, description, expected_ip, observed_ip, expected_ua, observed_ua, action_taken)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, sessionID, eventType, severity, description, expectedIP, observedIP, expectedUA, observedUA, actionTaken,
	)
}

// SetTokenCookies sets the secure cookies for both tokens
func SetTokenCookies(w http.ResponseWriter, accessToken string, refreshToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    accessToken,
		Path:     "/",
		MaxAge:   900, // 15 mins
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})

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
