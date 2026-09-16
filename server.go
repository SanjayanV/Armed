package main

import (
	"armed/db"
	"armed/middleware"
	"armed/routes"
	"fmt"
	"log"
	"net/http"

	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, relying on environment variables")
	}

	fmt.Println("Hello")

	db.InitDB()
	defer db.DB.Close()

	// Protected route
	http.HandleFunc("/api/me", middleware.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		userID := r.Context().Value(middleware.UserIDKey).(int)
		fmt.Fprintf(w, `{"success": true, "message": "Welcome to the protected API! Your user ID is: %d"}`+"\n", userID)
	}))

	// Public routes
	http.HandleFunc("/signup", routes.SignupHandler)
	http.HandleFunc("/login", routes.LoginHandler)
	http.HandleFunc("/logout", routes.LogoutHandler)
	http.HandleFunc("/refresh", routes.RefreshHandler)

	fs := http.FileServer(http.Dir("public"))
	http.Handle("/", fs)

	log.Println("Server listening on :8080")
	if err := http.ListenAndServe("localhost:8080", nil); err != nil {
		log.Fatal(err)
	}
}
