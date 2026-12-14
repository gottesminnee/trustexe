package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type User struct {
	ID        string    `json:"id"`
	FirstName string    `json:"firstName"`
	LastName  string    `json:"lastName"`
	Email     string    `json:"email"`
	Avatar    string    `json:"avatar"`
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	CreatedAt time.Time `json:"createdAt"`
	History   []Check   `json:"history"`
}

type Check struct {
	ID        string    `json:"id"`
	Text      string    `json:"text"`
	Score     int       `json:"score"`
	Level     string    `json:"level"`
	Signals   []Signal  `json:"signals"`
	CreatedAt time.Time `json:"createdAt"`
}

type Signal struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

type Store struct {
	Users map[string]*User `json:"users"`
}

type App struct {
	mu       sync.Mutex
	store    Store
	sessions map[string]string
	file     string
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hmacSHA256(key, value []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(value)
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func derive(password, salt string) string {
	key := []byte(password)
	s, _ := hex.DecodeString(salt)
	var block [4]byte
	block[3] = 1
	input := append(append([]byte{}, s...), block[:]...)
	u := hmacSHA256(key, input)
	out := u
	for i := 1; i < 180000; i++ {
		u = hmacSHA256(key, u[:])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return base64.RawStdEncoding.EncodeToString(out[:])
}

func (a *App) load() {
	a.store.Users = map[string]*User{}
	data, err := os.ReadFile(a.file)
	if err == nil {
		_ = json.Unmarshal(data, &a.store)
	}
	if a.store.Users == nil {
		a.store.Users = map[string]*User{}
	}
}

func (a *App) save() error {
	data, err := json.MarshalIndent(a.store, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.file), 0700); err != nil {
		return err
	}
	tmp := a.file + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, a.file)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func readJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 7<<20)).Decode(dst)
}

func (a *App) current(w http.ResponseWriter, r *http.Request) (*User, bool) {
	c, err := r.Cookie("trustexe_session")
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Войдите в аккаунт."})
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.sessions[c.Value]
	u := a.store.Users[id]
	if !ok || u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Сессия завершена. Войдите снова."})
		return nil, false
	}
	return u, true
}

func publicUser(u *User) map[string]any {
	return map[string]any{
		"id": u.ID, "firstName": u.FirstName, "lastName": u.LastName,
		"email": u.Email, "avatar": u.Avatar, "createdAt": u.CreatedAt,
	}
}

func (a *App) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
		Email     string `json:"email"`
		Password  string `json:"password"`
		Avatar    string `json:"avatar"`
	}
	if readJSON(r, &in) != nil {
		writeJSON(w, 400, map[string]string{"error": "Не удалось прочитать данные."})
		return
	}
	in.FirstName, in.LastName = strings.TrimSpace(in.FirstName), strings.TrimSpace(in.LastName)
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if in.FirstName == "" || in.LastName == "" || !strings.Contains(in.Email, "@") || len(in.Password) < 8 {
		writeJSON(w, 400, map[string]string{"error": "Проверьте имя, фамилию, почту и пароль (не менее 8 символов)."})
		return
	}
	if len(in.Avatar) > 6<<20 {
		writeJSON(w, 400, map[string]string{"error": "Изображение слишком большое."})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range a.store.Users {
		if u.Email == in.Email {
			if u.Salt == "" || u.Hash == "" {
				u.FirstName = in.FirstName
				u.LastName = in.LastName
				if in.Avatar != "" {
					u.Avatar = in.Avatar
				}
				u.Salt = randomToken(16)
				u.Hash = derive(in.Password, u.Salt)
				if err := a.save(); err != nil {
					writeJSON(w, 500, map[string]string{"error": "Не удалось восстановить старый аккаунт."})
					return
				}
				a.createSession(w, u.ID)
				writeJSON(w, 200, map[string]any{"user": publicUser(u), "recovered": true})
				return
			}
			writeJSON(w, 409, map[string]string{"error": "Аккаунт с такой почтой уже существует."})
			return
		}
	}
	salt := randomToken(16)
	u := &User{ID: randomToken(12), FirstName: in.FirstName, LastName: in.LastName, Email: in.Email, Avatar: in.Avatar, Salt: salt, Hash: derive(in.Password, salt), CreatedAt: time.Now(), History: []Check{}}
	a.store.Users[u.ID] = u
	if err := a.save(); err != nil {
		delete(a.store.Users, u.ID)
		writeJSON(w, 500, map[string]string{"error": "Не удалось сохранить аккаунт."})
		return
	}
	a.createSession(w, u.ID)
	writeJSON(w, 201, map[string]any{"user": publicUser(u)})
}

func (a *App) createSession(w http.ResponseWriter, id string) {
	token := randomToken(32)
	a.sessions[token] = id
	http.SetCookie(w, &http.Cookie{Name: "trustexe_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 60 * 60})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if readJSON(r, &in) != nil {
		writeJSON(w, 400, map[string]string{"error": "Проверьте данные."})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	email := strings.ToLower(strings.TrimSpace(in.Email))
	for _, u := range a.store.Users {
		if u.Email == email && hmac.Equal([]byte(derive(in.Password, u.Salt)), []byte(u.Hash)) {
			a.createSession(w, u.ID)
			writeJSON(w, 200, map[string]any{"user": publicUser(u)})
			return
		}
	}
	writeJSON(w, 401, map[string]string{"error": "Неверная почта или пароль."})
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("trustexe_session"); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "trustexe_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) me(w http.ResponseWriter, r *http.Request) {
	u, ok := a.current(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"user": publicUser(u)})
		return
	}
	var in struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
		Avatar    string `json:"avatar"`
	}
	if readJSON(r, &in) != nil {
		writeJSON(w, 400, map[string]string{"error": "Проверьте данные."})
		return
	}
	in.FirstName, in.LastName = strings.TrimSpace(in.FirstName), strings.TrimSpace(in.LastName)
	if in.FirstName == "" || in.LastName == "" || len(in.Avatar) > 6<<20 {
		writeJSON(w, 400, map[string]string{"error": "Укажите имя и фамилию. Размер фото должен быть до 4 МБ."})
		return
	}
	a.mu.Lock()
	u.FirstName, u.LastName = in.FirstName, in.LastName
	if in.Avatar != "" {
		u.Avatar = in.Avatar
	}
	err := a.save()
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Не удалось сохранить профиль."})
		return
	}
	writeJSON(w, 200, map[string]any{"user": publicUser(u)})
}

func (a *App) deleteAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if readJSON(r, &in) != nil || in.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Введите пароль для подтверждения удаления аккаунта."})
		return
	}
	c, err := r.Cookie("trustexe_session")
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Войдите в аккаунт."})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.sessions[c.Value]
	u := a.store.Users[id]
	if !ok || u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Сессия завершена. Войдите снова."})
		return
	}
	if !hmac.Equal([]byte(derive(in.Password, u.Salt)), []byte(u.Hash)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Неверный пароль."})
		return
	}
	delete(a.store.Users, id)
	removedSessions := make(map[string]string)
	for token, userID := range a.sessions {
		if userID == id {
			removedSessions[token] = userID
			delete(a.sessions, token)
		}
	}
	if err := a.save(); err != nil {
		a.store.Users[id] = u
		for token, userID := range removedSessions {
			a.sessions[token] = userID
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Не удалось удалить аккаунт. Данные не изменены."})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "trustexe_session", Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := a.current(w, r)
	if !ok {
		return
	}
	var in struct {
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
	}
	if readJSON(r, &in) != nil || len(in.New) < 8 {
		writeJSON(w, 400, map[string]string{"error": "Новый пароль должен содержать минимум 8 символов."})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !hmac.Equal([]byte(derive(in.Current, u.Salt)), []byte(u.Hash)) {
		writeJSON(w, 400, map[string]string{"error": "Текущий пароль указан неверно."})
		return
	}
	u.Salt = randomToken(16)
	u.Hash = derive(in.New, u.Salt)
	if err := a.save(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "Не удалось обновить пароль."})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) history(w http.ResponseWriter, r *http.Request) {
	u, ok := a.current(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		a.mu.Lock()
		items := append([]Check{}, u.History...)
		a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"history": items})
		return
	}
	var item Check
	if readJSON(r, &item) != nil || len(item.Text) == 0 || len(item.Text) > 5000 {
		writeJSON(w, 400, map[string]string{"error": "Некорректный результат проверки."})
		return
	}
	item.ID, item.CreatedAt = randomToken(8), time.Now()
	a.mu.Lock()
	u.History = append([]Check{item}, u.History...)
	if len(u.History) > 50 {
		u.History = u.History[:50]
	}
	err := a.save()
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Не удалось сохранить историю."})
		return
	}
	writeJSON(w, 201, map[string]bool{"ok": true})
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/register", a.register)
	mux.HandleFunc("POST /api/auth/login", a.login)
	mux.HandleFunc("POST /api/auth/logout", a.logout)
	mux.HandleFunc("GET /api/me", a.me)
	mux.HandleFunc("PATCH /api/me", a.me)
	mux.HandleFunc("DELETE /api/me", a.deleteAccount)
	mux.HandleFunc("PUT /api/me/password", a.changePassword)
	mux.HandleFunc("GET /api/history", a.history)
	mux.HandleFunc("POST /api/history", a.history)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, 404, map[string]string{"error": "Маршрут не найден."})
			return
		}
		cleanPath := filepath.Clean("/" + r.URL.Path)
		if cleanPath == "/" {
			cleanPath = "/index.html"
		}
		if strings.HasPrefix(cleanPath, "/data/") || strings.HasPrefix(cleanPath, "/cmd/") || strings.HasPrefix(cleanPath, "/.") || cleanPath == "/go.mod" || cleanPath == "/README.txt" {
			http.NotFound(w, r)
			return
		}
		ext := strings.ToLower(filepath.Ext(cleanPath))
		if ext != ".html" && ext != ".css" && ext != ".js" && ext != ".otf" && ext != ".woff" && ext != ".woff2" && ext != ".ico" && ext != ".png" && ext != ".jpg" && ext != ".webp" && ext != ".svg" {
			http.NotFound(w, r)
			return
		}
		http.FileServer(http.Dir(".")).ServeHTTP(w, r)
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	for _, name := range []string{"index.html", "account.html", "style.css", "app.js", "account.js", "assets"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			log.Fatalf("Не найден %s. Запустите сервер trustexe", name)
		}
	}
	app := &App{sessions: map[string]string{}, file: filepath.Join(root, "data", "trustexe.json")}
	app.load()
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{Addr: addr, Handler: app.routes(), ReadHeaderTimeout: 5 * time.Second}
	log.Println("trustexe открыт: http://localhost:8080")
	log.Fatal(server.ListenAndServe())
}
