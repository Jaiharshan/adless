package main

// auth.go is Adless's authentication: a single admin account whose password is
// stored as a PBKDF2-HMAC-SHA256 hash (standard library only, so the zero-
// dependency promise holds), plus in-memory sessions and login rate-limiting.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pbkdfIter     = 600000 // for new passwords; a stored hash keeps its own count
	sessionCookie = "adless_session"
	sessionTTL    = 7 * 24 * time.Hour
	minPassLen    = 8
	maxLoginFails = 5
	failMemory    = 24 * time.Hour // how long failed logins count against an address
)

var b64 = base64.RawStdEncoding

// ---- password hashing (PBKDF2-HMAC-SHA256, RFC 2898) ----

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, blocks*hLen)
	for b := 1; b <= blocks; b++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(b >> 24), byte(b >> 16), byte(b >> 8), byte(b)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	h := pbkdf2SHA256([]byte(pw), salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdfIter, b64.EncodeToString(salt), b64.EncodeToString(h))
}

func verifyPassword(pw, cred string) bool {
	parts := strings.Split(cred, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	salt, e1 := b64.DecodeString(parts[2])
	want, e2 := b64.DecodeString(parts[3])
	if err != nil || e1 != nil || e2 != nil || iter < 1 || len(salt) == 0 || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(pw), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---- config helpers ----

func (c *Config) authConfigured() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AuthCred != ""
}

// setFirstAuth creates the admin account. It reports false if one already
// exists, checked under the lock so two setups at once cannot both succeed.
func (c *Config) setFirstAuth(user, pw string) bool {
	cred := hashPassword(pw)
	c.mu.Lock()
	if c.AuthCred != "" {
		c.mu.Unlock()
		return false
	}
	c.AuthUser = strings.TrimSpace(user)
	c.AuthCred = cred
	c.mu.Unlock()
	_ = c.Save()
	return true
}

// checkLogin verifies a username+password. It always runs the KDF (even for a
// wrong user) so timing can't reveal whether the username exists.
func (c *Config) checkLogin(user, pw string) bool {
	c.mu.RLock()
	wantUser, cred := c.AuthUser, c.AuthCred
	c.mu.RUnlock()
	if cred == "" {
		return false
	}
	passOK := verifyPassword(pw, cred)
	userOK := subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(strings.TrimSpace(user))),
		[]byte(strings.ToLower(wantUser)),
	) == 1
	return userOK && passOK
}

// ---- sessions + rate limiting ----

type Auth struct {
	loginMu  sync.Mutex // one password check at a time, so parallel guesses cannot outrun the lockout
	mu       sync.Mutex
	sessions map[string]time.Time // token -> expiry
	fails    map[string]*failInfo // client ip -> recent failures
}

type failInfo struct {
	n     int
	until time.Time
	last  time.Time
}

func NewAuth() *Auth {
	a := &Auth{sessions: map[string]time.Time{}, fails: map[string]*failInfo{}}
	go a.gc()
	return a
}

func (a *Auth) gc() {
	for {
		time.Sleep(time.Hour)
		now := time.Now()
		a.mu.Lock()
		for t, exp := range a.sessions {
			if now.After(exp) {
				delete(a.sessions, t)
			}
		}
		for ip, f := range a.fails {
			if now.After(f.until) && now.Sub(f.last) > failMemory {
				delete(a.fails, ip)
			}
		}
		a.mu.Unlock()
	}
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *Auth) issue(w http.ResponseWriter, secure bool) {
	tok := randToken()
	a.mu.Lock()
	a.sessions[tok] = time.Now().Add(sessionTTL)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL / time.Second),
	})
}

func (a *Auth) valid(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		if ok {
			delete(a.sessions, c.Value)
		}
		return false
	}
	a.sessions[c.Value] = time.Now().Add(sessionTTL) // sliding expiry
	return true
}

func (a *Auth) revoke(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
}

// locked reports whether an IP is currently locked out, and for how long.
func (a *Auth) locked(ip string) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fails[ip]
	if f == nil {
		return false, 0
	}
	if d := time.Until(f.until); d > 0 {
		return true, d
	}
	return false, 0
}

func (a *Auth) recordFail(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.fails[ip]
	if f == nil {
		f = &failInfo{}
		a.fails[ip] = f
	}
	f.n++
	f.last = time.Now()
	if f.n >= maxLoginFails { // grow the lockout window with each extra failure
		mins := time.Duration(f.n-maxLoginFails+1) * time.Minute
		if mins > 15*time.Minute {
			mins = 15 * time.Minute
		}
		f.until = time.Now().Add(mins)
	}
}

func (a *Auth) recordSuccess(ip string) {
	a.mu.Lock()
	delete(a.fails, ip)
	a.mu.Unlock()
}
