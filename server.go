package main

import (
	"armed/db"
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
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	db.InitDB()
	defer db.DB.Close()

	http.HandleFunc("/signup", routes.SignupHandler)
	http.HandleFunc("/login", routes.LoginHandler)

	http.ListenAndServe("localhost:8080", nil)
}
