package gh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 2500 runs in one window: more than one query can return.
func TestRunsSplitsBusyWindows(t *testing.T) {
	base := time.Date(2025, 3, 14, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lo, hi, _ := strings.Cut(r.URL.Query().Get("created"), "..")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		var all []Run
		for i := 0; i < 2500; i++ {
			at := base.Add(time.Duration(i) * 7 * time.Second)
			if s := at.Format(time.RFC3339); s >= lo && s <= hi {
				all = append(all, Run{ID: int64(i), CreatedAt: at})
			}
		}
		from, to := min((page-1)*100, len(all), 1000), min(page*100, len(all), 1000)
		json.NewEncoder(w).Encode(map[string]any{"total_count": len(all), "workflow_runs": all[from:to]})
	}))
	defer srv.Close()
	runs, err := New(srv.URL, "t").Runs(context.Background(), "o/r", base, base.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, r := range runs {
		seen[r.ID] = true
	}
	if len(runs) != 2500 || len(seen) != 2500 {
		t.Errorf("%d runs, %d distinct, want 2500", len(runs), len(seen))
	}
}

func TestRateLimitAndErrors(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		switch {
		case r.URL.Path == "/repos/o/denied/actions/jobs/1/logs":
			w.WriteHeader(403)
			w.Write([]byte(`{"message":"Must have admin rights"}`))
		case n == 1:
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(20*time.Second).Unix(), 10))
			w.WriteHeader(403)
		case n == 2:
			w.WriteHeader(502)
		default:
			w.Write([]byte("log"))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "t")
	var waits []time.Duration
	c.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	b, err := c.JobLog(context.Background(), "o/r", 1)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if len(waits) != 2 || waits[0] < 15*time.Second || waits[0] > 25*time.Second {
		t.Errorf("waits %v", waits)
	}
	n = 0
	if _, err := c.JobLog(context.Background(), "o/denied", 1); err == nil || n != 1 || !strings.Contains(err.Error(), "admin rights") {
		t.Errorf("a permission error must fail at once: %v after %d tries", err, n)
	}
}
