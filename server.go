package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"armed/db"
	"armed/middleware"
	"armed/routes"

	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, relying on environment variables")
	}

	db.InitDB()
	defer db.DB.Close()

	// Protected user profile endpoint
	http.HandleFunc("/api/me", middleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		user, ok := r.Context().Value(middleware.UserContextKey).(middleware.AuthUser)
		if !ok {
			userID := r.Context().Value(middleware.UserIDKey).(int)
			user = middleware.AuthUser{ID: userID}
		}

		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": fmt.Sprintf("Welcome to the protected API! Your user ID is: %d", user.ID),
			"user_id": user.ID,
			"user":    user,
		})
	}))

	// Security Intel API routes (post-auth tracking & hijack telemetry)
	http.HandleFunc("/api/security/metrics", middleware.RequireRole("security", routes.SecurityMetricsHandler))
	http.HandleFunc("/api/security/threats", middleware.RequireRole("security", routes.SecurityThreatsHandler))
	http.HandleFunc("/api/security/action", middleware.RequireRole("security", routes.SecurityActionHandler))

	// Admin API routes
	http.HandleFunc("/api/admin/users", middleware.RequireAdmin(routes.AdminGetUsersHandler))
	http.HandleFunc("/api/admin/stats", middleware.RequireAdmin(routes.AdminGetStatsHandler))
	http.HandleFunc("/api/admin/approve", middleware.RequireAdmin(routes.AdminApproveUserHandler))
	http.HandleFunc("/api/admin/reject", middleware.RequireAdmin(routes.AdminRejectUserHandler))
	http.HandleFunc("/api/admin/role", middleware.RequireAdmin(routes.AdminChangeRoleHandler))
	http.HandleFunc("/api/admin/delete", middleware.RequireAdmin(routes.AdminDeleteUserHandler))

	// Rate limiter for auth endpoints (15 requests/minute per IP)
	authLimiter := middleware.NewRateLimiter(15, time.Minute)

	// Public IAM Auth routes
	http.HandleFunc("/signup", authLimiter.Limit(routes.SignupHandler))
	http.HandleFunc("/login", authLimiter.Limit(routes.LoginHandler))
	http.HandleFunc("/logout", routes.LogoutHandler)
	http.HandleFunc("/refresh", routes.RefreshHandler)

	addr := os.Getenv("PORT")
	if addr == "" {
		addr = ":8080"
	}

	log.Printf("Armed IAM API listening on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
