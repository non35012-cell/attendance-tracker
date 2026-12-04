package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAttendanceAPIWithPostgres(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run PostgreSQL integration tests")
	}

	ctx := context.Background()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	username := "integration-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	password := "integration-password"
	hash, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	err = db.QueryRow(ctx, `INSERT INTO users(username,password_hash,full_name,role) VALUES($1,$2,'Integration Student','student') RETURNING id::text`, username, hash).Scan(&userID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = db.Exec(ctx, `DELETE FROM attendance_sessions WHERE user_id=$1`, userID)
		_, _ = db.Exec(ctx, `DELETE FROM users WHERE id=$1`, userID)
	}()

	application := &app{cfg: config{jwtSecret: "integration-secret-at-least-32-characters", networkRestricted: false}, db: db, logger: slogDiscard(), loginAttempts: make(map[string][]time.Time)}
	server := httptest.NewServer(application.routes())
	defer server.Close()
	client := server.Client()

	requestJSON := func(method, path string, body any) (*http.Response, []byte) {
		t.Helper()
		encoded, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, server.URL+path, bytes.NewReader(encoded))
		req.Header.Set("Content-Type", "application/json")
		resp, requestErr := client.Do(req)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		data := make([]byte, 0)
		if resp.Body != nil {
			defer resp.Body.Close()
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(resp.Body)
			data = buf.Bytes()
		}
		return resp, data
	}

	if response, _ := requestJSON(http.MethodGet, "/api/v1/admin/dashboard", nil); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin call: got %d", response.StatusCode)
	}
	if response, _ := requestJSON(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": username, "password": "wrong"}); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid login: got %d", response.StatusCode)
	}
	login, _ := requestJSON(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": username, "password": password})
	if login.StatusCode != http.StatusOK {
		t.Fatalf("valid login: got %d", login.StatusCode)
	}
	// Follow-up calls use a cookie jar to retain the secure, HttpOnly session cookie.
	jar, _ := cookiejar.New(nil)
	authClient := &http.Client{Jar: jar}
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	req.Header.Set("Content-Type", "application/json")
	response, err := authClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	csrfCookie := ""
	for _, cookie := range jar.Cookies(req.URL) {
		if cookie.Name == "attendance_csrf" {
			csrfCookie = cookie.Value
		}
	}
	if csrfCookie == "" {
		t.Fatal("login did not set a CSRF cookie")
	}
	for _, path := range []string{"/api/v1/student/dashboard", "/api/v1/student/statistics"} {
		req, _ := http.NewRequest(http.MethodGet, server.URL+path, nil)
		resp, err := authClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: got %d", path, resp.StatusCode)
		}
	}
	post := func(path string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfCookie)
		resp, err := authClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status := post("/api/v1/student/attendance/check-in"); status != http.StatusCreated {
		t.Fatalf("check-in: got %d", status)
	}
	if status := post("/api/v1/student/attendance/check-in"); status != http.StatusConflict {
		t.Fatalf("duplicate check-in: got %d", status)
	}
	if status := post("/api/v1/student/attendance/check-out"); status != http.StatusOK {
		t.Fatalf("check-out: got %d", status)
	}
	if status := post("/api/v1/student/attendance/check-out"); status != http.StatusConflict {
		t.Fatalf("check-out without check-in: got %d", status)
	}
	var completedID string
	if err := db.QueryRow(ctx, `SELECT id::text FROM attendance_sessions WHERE user_id=$1 AND check_out_at IS NOT NULL ORDER BY check_in_at DESC LIMIT 1`, userID).Scan(&completedID); err != nil {
		t.Fatal(err)
	}
	var sessionCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM attendance_sessions WHERE user_id=$1`, userID).Scan(&sessionCount); err != nil || sessionCount != 1 {
		t.Fatalf("multiple sessions in one day: count=%d, err=%v", sessionCount, err)
	}
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/dashboard", nil)
	response, err = authClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("student role access to admin: got %d", response.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/students/export", nil)
	response, err = authClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("student role access to student export: got %d", response.StatusCode)
	}

	adminUsername := "integration-admin-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	adminHash, err := hashPassword("integration-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	var adminID string
	if err := db.QueryRow(ctx, `INSERT INTO users(username,password_hash,full_name,role) VALUES($1,$2,'Integration Admin','admin') RETURNING id::text`, adminUsername, adminHash).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = db.Exec(ctx, `DELETE FROM audit_logs WHERE admin_user_id=$1`, adminID)
		_, _ = db.Exec(ctx, `DELETE FROM users WHERE id=$1`, adminID)
	}()
	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar}
	adminLogin, _ := json.Marshal(map[string]string{"username": adminUsername, "password": "integration-admin-password"})
	req, _ = http.NewRequest(http.MethodPost, server.URL+"/api/v1/auth/login", bytes.NewReader(adminLogin))
	req.Header.Set("Content-Type", "application/json")
	response, err = adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin login: got %d", response.StatusCode)
	}
	profileDate := time.Now().In(almaty()).Format("2006-01-02")
	dailyReq, _ := http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/students/"+userID+"/attendance/daily?date="+profileDate, nil)
	dailyResponse, err := adminClient.Do(dailyReq)
	if err != nil {
		t.Fatal(err)
	}
	dailyBody, err := io.ReadAll(dailyResponse.Body)
	dailyResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if dailyResponse.StatusCode != http.StatusOK {
		t.Fatalf("student daily attendance: got %d: %s", dailyResponse.StatusCode, dailyBody)
	}
	var dailyResult struct {
		Items []struct {
			Date            string `json:"date"`
			DurationSeconds int64  `json:"duration_seconds"`
			SessionCount    int64  `json:"session_count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(dailyBody, &dailyResult); err != nil {
		t.Fatal(err)
	}
	if len(dailyResult.Items) != 1 || dailyResult.Items[0].Date != profileDate || dailyResult.Items[0].SessionCount != 1 {
		t.Fatalf("unexpected daily attendance result: %s", dailyBody)
	}
	overnightCheckIn := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, `INSERT INTO attendance_sessions(id,user_id,check_in_at,check_out_at) VALUES($1,$2,$3,$4)`, uuid.NewString(), userID, overnightCheckIn, overnightCheckIn.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		date            string
		durationSeconds int64
	}{
		{date: "2026-01-01", durationSeconds: 3600},
		{date: "2026-01-02", durationSeconds: 3600},
	} {
		dailyReq, _ = http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/students/"+userID+"/attendance/daily?date="+expected.date, nil)
		dailyResponse, err = adminClient.Do(dailyReq)
		if err != nil {
			t.Fatal(err)
		}
		dailyBody, err = io.ReadAll(dailyResponse.Body)
		dailyResponse.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if dailyResponse.StatusCode != http.StatusOK {
			t.Fatalf("student daily attendance for %s: got %d: %s", expected.date, dailyResponse.StatusCode, dailyBody)
		}
		if err := json.Unmarshal(dailyBody, &dailyResult); err != nil {
			t.Fatal(err)
		}
		if len(dailyResult.Items) != 1 || dailyResult.Items[0].Date != expected.date || dailyResult.Items[0].DurationSeconds != expected.durationSeconds {
			t.Fatalf("unexpected daily attendance for %s: %s", expected.date, dailyBody)
		}
	}
	invalidDailyReq, _ := http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/students/"+userID+"/attendance/daily?date=not-a-date", nil)
	invalidDailyResponse, err := adminClient.Do(invalidDailyReq)
	if err != nil {
		t.Fatal(err)
	}
	invalidDailyResponse.Body.Close()
	if invalidDailyResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid daily attendance date: got %d; want 400", invalidDailyResponse.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, server.URL+"/api/v1/admin/dashboard", nil)
	response, err = adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin dashboard: got %d", response.StatusCode)
	}
	adminCSRF := ""
	for _, cookie := range adminJar.Cookies(req.URL) {
		if cookie.Name == "attendance_csrf" {
			adminCSRF = cookie.Value
		}
	}
	getAdminCSV := func(path string) string {
		t.Helper()
		csvReq, requestErr := http.NewRequest(http.MethodGet, server.URL+path, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		csvResponse, requestErr := adminClient.Do(csvReq)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		defer csvResponse.Body.Close()
		if csvResponse.StatusCode != http.StatusOK {
			t.Fatalf("%s: got status %d", path, csvResponse.StatusCode)
		}
		if contentType := csvResponse.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "text/csv") {
			t.Fatalf("%s: got content type %q", path, contentType)
		}
		body, readErr := io.ReadAll(csvResponse.Body)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(body)
	}
	studentCSV := getAdminCSV("/api/v1/admin/students/export?limit=1&offset=999999")
	if !strings.Contains(studentCSV, "Student ID,Username,Full name,Group,Status") || !strings.Contains(studentCSV, username) {
		t.Fatalf("student export is missing expected data: %q", studentCSV)
	}
	attendanceCSV := getAdminCSV("/api/v1/admin/reports/export")
	if !strings.Contains(attendanceCSV, "Attendance ID,Student ID,Student,Username") || !strings.Contains(attendanceCSV, username) {
		t.Fatalf("attendance export is missing expected data: %q", attendanceCSV)
	}
	updatedCheckIn := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano)
	correction, _ := json.Marshal(map[string]any{"check_in_at": updatedCheckIn, "reason": "integration correction"})
	req, _ = http.NewRequest(http.MethodPatch, server.URL+"/api/v1/admin/attendance/"+completedID, bytes.NewReader(correction))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", adminCSRF)
	response, err = adminClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin correction: got %d", response.StatusCode)
	}
	var auditCount int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE admin_user_id=$1 AND target_user_id=$2 AND action='attendance.corrected'`, adminID, userID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit log count=%d, err=%v", auditCount, err)
	}
	auditCSV := getAdminCSV("/api/v1/admin/audit-logs/export")
	if !strings.Contains(auditCSV, "Audit ID,Administrator ID") || !strings.Contains(auditCSV, "attendance.corrected") || !strings.Contains(auditCSV, adminUsername) {
		t.Fatalf("audit export is missing expected data: %q", auditCSV)
	}

	// Concurrent check-ins still resolve to exactly one active session (database partial unique index).
	var successes atomic.Int32
	var wait sync.WaitGroup
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if post("/api/v1/student/attendance/check-in") == http.StatusCreated {
				successes.Add(1)
			}
		}()
	}
	wait.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent check-ins created %d active sessions; want exactly one", successes.Load())
	}
}

func TestPublicRegistrationCreatesStudentOnly(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	application := &app{cfg: config{jwtSecret: "registration-test-secret-at-least-32-characters"}, db: db, logger: slogDiscard(), loginAttempts: make(map[string][]time.Time)}
	server := httptest.NewServer(application.routes())
	defer server.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	csrfURL := server.URL + "/api/v1/auth/csrf"
	req, _ := http.NewRequest(http.MethodGet, csrfURL, nil)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("CSRF token endpoint: got %d", response.StatusCode)
	}

	username := "self-register-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	payload := map[string]string{"username": username, "full_name": "Self Registered Student", "group_name": "Test group", "password": "registration-password"}
	body, _ := json.Marshal(payload)
	registerURL := server.URL + "/api/v1/auth/register"
	req, _ = http.NewRequest(http.MethodPost, registerURL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	response, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("registration without CSRF header: got %d; want 403", response.StatusCode)
	}

	csrfToken := ""
	for _, cookie := range jar.Cookies(req.URL) {
		if cookie.Name == "attendance_csrf" {
			csrfToken = cookie.Value
		}
	}
	if csrfToken == "" {
		t.Fatal("CSRF endpoint did not set a cookie")
	}
	register := func(payload []byte) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, registerURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrfToken)
		response, requestErr := client.Do(req)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if status := register(body); status != http.StatusCreated {
		t.Fatalf("valid registration: got %d; want 201", status)
	}
	defer func() { _, _ = db.Exec(ctx, `DELETE FROM users WHERE username=$1`, username) }()
	var role string
	if err := db.QueryRow(ctx, `SELECT role FROM users WHERE username=$1`, username).Scan(&role); err != nil {
		t.Fatal(err)
	}
	if role != "student" {
		t.Fatalf("public registration assigned role %q; want student", role)
	}
	if status := register(body); status != http.StatusConflict {
		t.Fatalf("duplicate username: got %d; want 409", status)
	}
	administratorPayload, _ := json.Marshal(map[string]string{"username": username + "-admin", "full_name": "Not an Admin", "password": "registration-password", "role": "admin"})
	if status := register(administratorPayload); status != http.StatusBadRequest {
		t.Fatalf("registration with client-supplied role: got %d; want 400", status)
	}
}
