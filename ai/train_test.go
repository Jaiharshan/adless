package ai

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adblockList(tag string, n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "||%s-ads%d.example.top^\n", tag, i)
	}
	return b.Bytes()
}

func trancoZip(n int) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("top-1m.csv")
	for i := 0; i < n; i++ {
		fmt.Fprintf(w, "%d,site%d.com\n", i+1, i)
	}
	z.Close()
	return b.Bytes()
}

func TestDatasetRefresh(t *testing.T) {
	body, status, hits := adblockList("old", 2000), 200, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(status)
		w.Write(body)
	}))
	defer srv.Close()
	src := Source{"Test list", srv.URL, "list.txt"}
	opt := TrainOptions{RawDir: t.TempDir(), Client: srv.Client()}

	check := func(step, want string, wantStale bool, wantHits int) {
		t.Helper()
		path, stale, err := opt.dataset(src)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		got, _ := os.ReadFile(path)
		if !strings.HasPrefix(string(got), "||"+want) || stale != wantStale || hits != wantHits {
			t.Fatalf("%s: file starts %.12q, stale %v, downloads %d; want %q, %v, %d", step, got, stale, hits, want, wantStale, wantHits)
		}
		if left, _ := filepath.Glob(filepath.Join(opt.RawDir, "*.new*")); len(left) > 0 {
			t.Fatalf("%s: left behind %v", step, left)
		}
	}

	check("first run downloads", "old", false, 1)
	body = adblockList("new", 2000)
	check("without refresh the saved copy is used", "old", false, 1)
	opt.Refresh = true
	check("refresh gets the new list", "new", false, 2)
	status = 500
	check("a server error keeps the saved copy", "new", true, 3)
	status, body = 200, []byte("<html>try again later</html>")
	check("an error page keeps the saved copy", "new", true, 4)

	opt.RawDir = t.TempDir()
	if _, _, err := opt.dataset(src); err == nil {
		t.Fatal("a bad file with no saved copy must be an error")
	}
}

func TestTrainReportsStaleSources(t *testing.T) {
	ok := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/good":
			w.Write(trancoZip(3000))
		case ok:
			w.Write(adblockList("bad", 3000))
		default:
			http.Error(w, "down", http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	oldGood, oldBad := BenignSource, PositiveSources
	defer func() { BenignSource, PositiveSources = oldGood, oldBad }()
	BenignSource = Source{"Good", srv.URL + "/good", "good.zip"}
	PositiveSources = []Source{{"Bad", srv.URL + "/bad", "bad.txt"}}

	opt := TrainOptions{RawDir: t.TempDir(), Refresh: true, Client: srv.Client(), Epochs: 1, BenignN: 100}
	res, err := Train(opt)
	if err != nil || len(res.Stale) != 0 {
		t.Fatalf("first run: stale %v, err %v", res, err)
	}
	ok = false
	if res, err = Train(opt); err != nil || len(res.Stale) != 1 || res.Stale[0] != "Bad" {
		t.Fatalf("offline list: result %+v, err %v", res, err)
	}
}
