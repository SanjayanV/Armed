package routes

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"armed/db"
	"armed/utils"
)

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func LoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req LoginRequest

	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}
	} else {
		req.Username = r.FormValue("username")
		req.Password = r.FormValue("password")
	}

	req.Username = strings.TrimSpace(req.Username)

	if req.Username == "" || req.Password == "" {
		http.Error(w, "Username and password are required", http.StatusBadRequest)
		return
	}

	var id int
	var hashedPassword string
	var role string
	var status string
	var isAdmin bool

	err := db.DB.QueryRow(
		"SELECT id, password, role, status, is_admin FROM users WHERE username = ?",
		req.Username,
	).Scan(&id, &hashedPassword, &role, &status, &isAdmin)

	if err != nil {
		if err == sql.ErrNoRows {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "User not found. Please submit a sign up request.",
			})
			return
		}
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Verify the password against the stored hash
	match, err := utils.VerifyPassword(req.Password, hashedPassword)
	if err != nil {
		http.Error(w, "Internal server error during verification", http.StatusInternalServerError)
		return
	}

	if !match {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Invalid username or password.",
		})
		return
	}

	// Check user approval status (admins bypass approval)
	if !isAdmin && role != "admin" {
		if status == "pending" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "Your account is pending administrator approval. Please wait for an admin to review and approve your registration.",
				"status":  "pending",
				"role":    role,
			})
			return
		}

		if status == "rejected" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "Your registration request was rejected by an administrator. Please contact system admin.",
				"status":  "rejected",
			})
			return
		}

		if status != "approved" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("Account status '%s' is not authorized to log in.", status),
				"status":  status,
			})
			return
		}
	}

	// Login successful - generate tokens bound to IP & device fingerprint
	accessToken, refreshToken, err := utils.CreateTokens(id, r)
	if err != nil {
		http.Error(w, "Failed to create session", http.StatusInternalServerError)
		return
	}
	utils.SetTokenCookies(w, accessToken, refreshToken)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":  true,
		"message":  fmt.Sprintf("Login successful! Welcome back, %s", req.Username),
		"role":     role,
		"is_admin": isAdmin,
		"user": map[string]interface{}{
			"id":       id,
			"username": req.Username,
			"role":     role,
			"is_admin": isAdmin,
			"status":   status,
		},
	})
}
