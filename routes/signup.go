package routes

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"unicode"

	"armed/db"
	"armed/utils"
)

type SignupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func SignupHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SignupRequest

	// Try parsing as JSON first, fallback to FormValue
	if r.Header.Get("Content-Type") == "application/json" {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request body", http.StatusBadRequest)
			return
		}
	} else {
		req.Username = r.FormValue("username")
		req.Password = r.FormValue("password")
	}

	if req.Username == "" || req.Password == "" {
		http.Error(w, "Username and password are required", http.StatusBadRequest)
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

	// Insert new user into DB
	result, err := db.DB.Exec("INSERT INTO users (username, password) VALUES (?, ?)", req.Username, hashedPassword)
	if err != nil {
		http.Error(w, "Failed to create user", http.StatusInternalServerError)
		return
	}

	userId, err := result.LastInsertId()
	if err == nil {
		// Create session
		accessToken, refreshToken, err := utils.CreateTokens(int(userId), r.RemoteAddr, r.UserAgent())
		if err == nil {
			utils.SetTokenCookies(w, accessToken, refreshToken)
		}
	}
	
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, "Signup successful for user: %s", req.Username)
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
