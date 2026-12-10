package routes

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"armed/db"
	"armed/utils"
)

type SignupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func SignupHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SignupRequest

	// Try parsing as JSON first, fallback to FormValue
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}
	} else {
		req.Username = r.FormValue("username")
		req.Password = r.FormValue("password")
		req.Role = r.FormValue("role")
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))

	if req.Username == "" || req.Password == "" {
		http.Error(w, "Username and password are required", http.StatusBadRequest)
		return
	}

	// Validate role
	if req.Role != "security" && req.Role != "devops" && req.Role != "cloud" {
		http.Error(w, "Role is required and must be one of: security, devops, cloud", http.StatusBadRequest)
		return
	}

	// Password strength validation
	if err := validatePassword(req.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Check if user already exists in DB
	var existingId int
	err := db.DB.QueryRow("SELECT id FROM users WHERE username = ?", req.Username).Scan(&existingId)
	if err == nil {
		// User already exists
		http.Error(w, "Username already exists", http.StatusConflict)
		return
	} else if err != sql.ErrNoRows {
		// Some other DB error occurred
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Hash password using Argon2id
	hashedPassword, err := utils.HashPassword(req.Password)
	if err != nil {
		http.Error(w, "Failed to process password", http.StatusInternalServerError)
		return
	}

	// Insert new user into DB with pending status and assigned role
	_, err = db.DB.Exec(
		"INSERT INTO users (username, password, role, status, is_admin) VALUES (?, ?, ?, 'pending', FALSE)",
		req.Username, hashedPassword, req.Role,
	)
	if err != nil {
		http.Error(w, "Failed to create user signup request", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Signup request for '%s' submitted successfully. Your account is pending administrator approval before you can access the %s dashboard.", req.Username, req.Role),
		"role":    req.Role,
		"status":  "pending",
	})
}

func validatePassword(password string) error {
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters long")
	}

	var hasUpper, hasLower, hasNumber, hasSpecial bool

	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			hasUpper = true
		case unicode.IsLower(char):
			hasLower = true
		case unicode.IsNumber(char):
			hasNumber = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			hasSpecial = true
		}
	}

	if !hasUpper {
		return fmt.Errorf("password must contain at least one uppercase letter")
	}
	if !hasLower {
		return fmt.Errorf("password must contain at least one lowercase letter")
	}
	if !hasNumber {
		return fmt.Errorf("password must contain at least one number")
	}
	if !hasSpecial {
		return fmt.Errorf("password must contain at least one special character")
	}

	return nil
}
