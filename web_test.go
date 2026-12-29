package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestWeb(t *testing.T) *Web {
	t.Helper()
	cfg, err := LoadConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f, s := NewFilter(cfg), NewStats(10)
	return NewWeb(cfg, f, s, NewServer(cfg, f, s), NewAuth(), false)
}

func post(w *Web, path, host, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.RemoteAddr, r.Host = "192.168.0.9:5000", host
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, r)
	return rec
}

const creds = `{"user":"admin","pass":"correct horse"}`

func TestHomeHost(t *testing.T) {
	for host, want := range map[string]bool{
		"192.168.0.40:3000": true, "[fe80::1]:3000": true, "localhost:3000": true,
		"adless": true, "adless.local:3000": true, "box.home.arpa": true,
		"evil.example": false, "evil.example:3000": false, "local.evil.example": false, "": false,
	} {
		if got := homeHost(host); got != want {
			t.Errorf("homeHost(%q)=%v want %v", host, got, want)
		}
	}
}

func TestSetupRefusesRebindingAndRunsOnce(t *testing.T) {
	w := newTestWeb(t)
	if c := post(w, "/api/auth/setup", "evil.example", creds).Code; c != http.StatusForbidden {
		t.Fatalf("setup through a foreign domain: %d", c)
	}
	var wg sync.WaitGroup
	codes := make(chan int, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- post(w, "/api/auth/setup", "192.168.0.40:3000", creds).Code
		}()
	}
	wg.Wait()
	close(codes)
	created := 0
	for c := range codes {
		if c == http.StatusOK {
			created++
		} else if c != http.StatusConflict {
			t.Errorf("unexpected status %d", c)
		}
	}
	if created != 1 {
		t.Fatalf("%d accounts created, want 1", created)
	}
}

func TestParallelGuessesHitTheLockout(t *testing.T) {
	w := newTestWeb(t)
	w.cfg.AuthUser = "admin"
	w.cfg.AuthCred = "pbkdf2$1$" + b64.EncodeToString([]byte("salt")) + "$" +
		b64.EncodeToString(pbkdf2SHA256([]byte("correct horse"), []byte("salt"), 1, 32))
	var wg sync.WaitGroup
	codes := make(chan int, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes <- post(w, "/api/auth/login", "adless", `{"user":"admin","pass":"guess`+strconv.Itoa(i)+`"}`).Code
		}(i)
	}
	wg.Wait()
	close(codes)
	checked := 0
	for c := range codes {
		if c == http.StatusUnauthorized {
			checked++
		}
	}
	if checked != maxLoginFails {
		t.Fatalf("%d guesses were checked, want %d", checked, maxLoginFails)
	}
}

func TestOldPasswordHashStillWorks(t *testing.T) {
	old := "pbkdf2$210000$" + b64.EncodeToString([]byte("salt")) + "$" +
		b64.EncodeToString(pbkdf2SHA256([]byte("secret123"), []byte("salt"), 210000, 32))
	if !verifyPassword("secret123", old) || verifyPassword("secret124", old) {
		t.Fatal("a hash saved by an earlier version must keep working")
	}
}

func TestLargeBodyIsRefused(t *testing.T) {
	w := newTestWeb(t)
	w.auth.sessions["tok"] = time.Now().Add(time.Hour)
	r := httptest.NewRequest(http.MethodPost, "/api/rules",
		strings.NewReader(`{"action":"add","kind":"block","domain":"`+strings.Repeat("a", maxBody)+`"}`))
	r.RemoteAddr = "127.0.0.1:5000"
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "tok"})
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestKnownNamesKeepCountingWhenFull(t *testing.T) {
	m := map[string]int64{"known": 1}
	for i := 0; len(m) < maxCounted; i++ {
		m[strconv.Itoa(i)] = 1
	}
	countUpTo(m, "known")
	countUpTo(m, "new")
	if m["known"] != 2 || len(m) != maxCounted {
		t.Fatalf("known=%d size=%d", m["known"], len(m))
	}
}

func TestIdleTCPConnectionsDoNotUseUDPSlots(t *testing.T) {
	w := newTestWeb(t)
	ln, err := w.srv.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for i := 0; i < 5; i++ {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	for i := 0; i < 100 && len(w.srv.tcpSem) < 5; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if len(w.srv.tcpSem) != 5 || len(w.srv.sem) != 0 {
		t.Fatalf("tcp slots %d, udp slots %d", len(w.srv.tcpSem), len(w.srv.sem))
	}
}
