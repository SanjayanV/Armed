package routes

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"armed/db"
	"armed/middleware"
)

type AdminUserView struct {
	ID         int     `json:"id"`
	Username   string  `json:"username"`
	Role       string  `json:"role"`
	Status     string  `json:"status"`
	IsAdmin    bool    `json:"is_admin"`
	CreatedAt  string  `json:"created_at"`
	ReviewedAt *string `json:"reviewed_at,omitempty"`
	ReviewedBy *string `json:"reviewed_by,omitempty"`
}

type AdminActionRequest struct {
	UserID int    `json:"user_id"`
	Role   string `json:"role,omitempty"`
}

// AdminGetUsersHandler lists users with optional filtering
func AdminGetUsersHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	roleFilter := strings.TrimSpace(r.URL.Query().Get("role"))

	query := "SELECT id, username, role, status, is_admin, DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(reviewed_at, '%Y-%m-%d %H:%i:%s'), reviewed_by FROM users WHERE 1=1"
	var args []interface{}

	if statusFilter != "" && statusFilter != "all" {
		query += " AND status = ?"
		args = append(args, statusFilter)
	}

	if roleFilter != "" && roleFilter != "all" {
		query += " AND role = ?"
		args = append(args, roleFilter)
	}

	query += " ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC"

	rows, err := db.DB.Query(query, args...)
	if err != nil {
		http.Error(w, "Failed to query users: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	users := make([]AdminUserView, 0)
	for rows.Next() {
		var u AdminUserView
		var createdAt sql.NullString
		var reviewedAt sql.NullString
		var reviewedBy sql.NullString

		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Status, &u.IsAdmin, &createdAt, &reviewedAt, &reviewedBy); err != nil {
			http.Error(w, "Failed to parse users", http.StatusInternalServerError)
			return
		}

		if createdAt.Valid {
			u.CreatedAt = createdAt.String
		}
		if reviewedAt.Valid {
			str := reviewedAt.String
			u.ReviewedAt = &str
		}
		if reviewedBy.Valid {
			str := reviewedBy.String
			u.ReviewedBy = &str
		}

		users = append(users, u)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"users":   users,
		"count":   len(users),
	})
}

// AdminGetStatsHandler returns counts of users by status and role
func AdminGetStatsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var total, pending, approved, rejected int
	var security, devops, cloud int

	err := db.DB.QueryRow(`
		SELECT 
			COUNT(*),
			COALESCE(SUM(status = 'pending'), 0),
			COALESCE(SUM(status = 'approved'), 0),
			COALESCE(SUM(status = 'rejected'), 0),
			COALESCE(SUM(role = 'security'), 0),
			COALESCE(SUM(role = 'devops'), 0),
			COALESCE(SUM(role = 'cloud'), 0)
		FROM users
	`).Scan(&total, &pending, &approved, &rejected, &security, &devops, &cloud)

	if err != nil {
		http.Error(w, "Failed to retrieve stats", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":        true,
		"total_users":    total,
		"pending_count":  pending,
		"approved_count": approved,
		"rejected_count": rejected,
		"role_counts": map[string]int{
			"security": security,
			"devops":   devops,
			"cloud":    cloud,
		},
	})
}

// AdminApproveUserHandler approves a pending user signup request
func AdminApproveUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req AdminActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID <= 0 {
		http.Error(w, "Invalid user ID", http.StatusBadRequest)
		return
	}

	adminUser, _ := r.Context().Value(middleware.UserContextKey).(middleware.AuthUser)
	if adminUser.ID == req.UserID {
		http.Error(w, "Cannot reject your own admin account", http.StatusBadRequest)
		return
	}
	reviewer := adminUser.Username
	if reviewer == "" {
		reviewer = "admin"
	}

	res, err := db.DB.Exec(
		"UPDATE users SET status = 'approved', reviewed_at = CURRENT_TIMESTAMP, reviewed_by = ? WHERE id = ?",
		reviewer, req.UserID,
	)
	if err != nil {
		http.Error(w, "Database update error", http.StatusInternalServerError)
		return
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("User #%d approved successfully by %s", req.UserID, reviewer),
	})
}

// AdminRejectUserHandler rejects a user signup request and revokes sessions
func AdminRejectUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req AdminActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID <= 0 {
		http.Error(w, "Invalid user ID", http.StatusBadRequest)
		return
	}

	adminUser, _ := r.Context().Value(middleware.UserContextKey).(middleware.AuthUser)
	if adminUser.ID == req.UserID {
		http.Error(w, "Cannot reject your own admin account", http.StatusBadRequest)
		return
	}
	reviewer := adminUser.Username
	if reviewer == "" {
		reviewer = "admin"
	}

	res, err := db.DB.Exec(
		"UPDATE users SET status = 'rejected', reviewed_at = CURRENT_TIMESTAMP, reviewed_by = ? WHERE id = ?",
		reviewer, req.UserID,
	)
	if err != nil {
		http.Error(w, "Database update error", http.StatusInternalServerError)
		return
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	// Invalidate active sessions
	db.DB.Exec("UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE user_id = ?", req.UserID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("User #%d rejected by %s", req.UserID, reviewer),
	})
}

// AdminChangeRoleHandler updates an approved user's role
func AdminChangeRoleHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req AdminActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID <= 0 {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	adminUser, _ := r.Context().Value(middleware.UserContextKey).(middleware.AuthUser)
	if adminUser.ID == req.UserID {
		http.Error(w, "Cannot change your own admin role", http.StatusBadRequest)
		return
	}

	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.Role != "security" && req.Role != "devops" && req.Role != "cloud" && req.Role != "admin" {
		http.Error(w, "Invalid role. Must be security, devops, cloud, or admin", http.StatusBadRequest)
		return
	}

	res, err := db.DB.Exec("UPDATE users SET role = ? WHERE id = ?", req.Role, req.UserID)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("User #%d role updated to %s", req.UserID, req.Role),
	})
}

// AdminDeleteUserHandler removes a user and their sessions
func AdminDeleteUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req AdminActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID <= 0 {
		http.Error(w, "Invalid user ID", http.StatusBadRequest)
		return
	}

	adminUser, _ := r.Context().Value(middleware.UserContextKey).(middleware.AuthUser)
	if adminUser.ID == req.UserID {
		http.Error(w, "Cannot delete your own admin account", http.StatusBadRequest)
		return
	}

	db.DB.Exec("DELETE FROM sessions WHERE user_id = ?", req.UserID)
	res, err := db.DB.Exec("DELETE FROM users WHERE id = ?", req.UserID)
	if err != nil {
		http.Error(w, "Failed to delete user", http.StatusInternalServerError)
		return
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("User #%d deleted successfully", req.UserID),
	})
}
