package routes

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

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

	var id int
	var hashedPassword string
	err := db.DB.QueryRow("SELECT id, password FROM users WHERE username = ?", req.Username).Scan(&id, &hashedPassword)
	if err != nil {
		if err == sql.ErrNoRows {
			// User not found in DB
			http.Error(w, "User not found, please sign up", http.StatusNotFound)
			return
		}
		// Some other DB error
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
		// Wrong password
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	// Login successful
	accessToken, refreshToken, err := utils.CreateTokens(id, r.RemoteAddr, r.UserAgent())
	if err == nil {
		utils.SetTokenCookies(w, accessToken, refreshToken)
	}

	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "Login successful! Welcome back, %s", req.Username)
}
