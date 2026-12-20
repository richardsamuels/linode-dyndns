package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	zones   = `{"data":[{"id":1,"domain":"example.org"},{"id":2,"domain":"sub.example.org"}],"pages":1}`
	empty   = `{"data":[],"pages":1}`
	list    = "GET /v4/domains"
	records = "GET /v4/domains/1/records"
	create  = "POST /v4/domains/1/records"
)

type step struct {
	call    string
	payload string
	status  int
	reply   string
}

func serve(t *testing.T, provider http.Handler, logs io.Writer) *httptest.Server {
	t.Helper()
	api := httptest.NewServer(provider)
	t.Cleanup(api.Close)
	t.Setenv("LINODE_URL", api.URL)
	t.Setenv("LINODE_API_VERSION", "v4")
	cfg := config{Username: "test-user", Password: "secret-pass", APIToken: "secret-token"}
	s := httptest.NewServer(newHandler(cfg, newClient(cfg.APIToken), slog.New(slog.NewJSONHandler(logs, nil))))
	s.Client().Timeout = 5 * time.Second
	t.Cleanup(s.Close)
	return s
}

// Consume one expected call per HTTP request, including reads and any replays.
func scripted(t *testing.T, steps ...step) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var logs bytes.Buffer
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if len(steps) > 0 {
			t.Errorf("missing provider calls: %v", steps)
		}
		for _, secret := range []string{"secret-token", "secret-pass", "test-user", "Basic ", "Bearer "} {
			if strings.Contains(logs.String(), secret) {
				t.Error("credential in logs")
			}
		}
	})
	return serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		call := r.Method + " " + r.URL.Path
		if len(steps) == 0 || steps[0].call != call {
			t.Errorf("unexpected %s, remaining %v", call, steps)
			w.WriteHeader(500)
			return
		}
		want := steps[0]
		steps = steps[1:]
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Error("wrong provider auth")
		}
		body, _ := io.ReadAll(r.Body)
		if want.payload != "" || len(body) > 0 {
			var got, expected map[string]any
			if json.Unmarshal(body, &got) != nil || json.Unmarshal([]byte(want.payload), &expected) != nil || !reflect.DeepEqual(got, expected) {
				t.Errorf("%s body %s want %s", call, body, want.payload)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if want.status == 307 {
			w.Header().Set("Location", "/replayed")
		}
		w.WriteHeader(want.status)
		io.WriteString(w, want.reply)
	}), &logs)
}

func check(t *testing.T, s *httptest.Server, method, query string, status int, body string) {
	t.Helper()
	req, err := http.NewRequest(method, s.URL+"/nic/update?"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != 401 {
		req.SetBasicAuth("test-user", "secret-pass")
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.99")
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status || string(data) != body || resp.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("%s got %d %q err %v, want %d %q", query, resp.StatusCode, data, err, status, body)
	}
	if status == 401 && resp.Header.Get("WWW-Authenticate") != `Basic realm="dyndns"` {
		t.Error("missing challenge")
	}
}

func TestValidation(t *testing.T) {
	s := scripted(t)
	check(t, s, "GET", "hostname=%zz", 401, "badauth")
	for _, q := range []string{"", "bare", ".example.org", "a..example.org", "example.org,", "example.org,.example.org", "example.org&myip=%zz", "example.org&bad=%", "example.org&myip=x", "example.org;ignored"} {
		check(t, s, "GET", "hostname="+q, 400, "notfqdn")
	}
}

func TestDuplicateAndSelection(t *testing.T) {
	s := scripted(t, step{list, "", 200, zones}, step{records, "", 200, empty},
		step{create, `{"type":"A","name":"","target":"192.0.2.1"}`, 200, `{"id":7}`},
		step{records, "", 200, `{"data":[{"id":7,"type":"A","name":"","target":"192.0.2.1"}]}`},
		step{"GET /v4/domains/2/records", "", 200, `{"data":[{"id":9,"type":"A","name":"A","target":"192.0.2.2","ttl_sec":300}]}`},
		step{"PUT /v4/domains/2/records/9", `{"target":"192.0.2.1"}`, 200, `{"id":9}`})
	check(t, s, "POST", "hostname=example.org,%20example.org,a.SUB.example.org&hostname=bad&myip=::ffff:192.0.2.1&myip=bad", 200, "good 192.0.2.1\nnochg 192.0.2.1\ngood 192.0.2.1")
}

func TestMembership(t *testing.T) {
	const data = `{"data":[{"type":"AAAA","target":"2001:db8::2"},{"type":"AAAA","target":"2001:0db8:0:0:0:0:0:1"}]}`
	s := scripted(t, step{list, "", 200, zones}, step{records, "", 200, data}, step{list, "", 200, zones}, step{records, "", 200, data})
	check(t, s, "GET", "hostname=example.org&myip=2001:db8::1", 200, "nochg 2001:db8::1")
	check(t, s, "GET", "hostname=example.org&myip=2001:db8::3", 500, "dnserr")
}

func TestProviderFailure(t *testing.T) {
	t.Run("mixed case stale duplicate", func(t *testing.T) {
		s := scripted(t, step{list, "", 200, zones}, step{records, "", 200, empty},
			step{create, `{"type":"A","name":"x","target":"127.0.0.1"}`, 503, `{"errors":[]}`},
			step{records, "", 200, empty})
		check(t, s, "GET", "hostname=x.example.org,X.example.org", 500, "dnserr\ndnserr")
	})
	for _, code := range []int{401, 403, 503, 307, 400} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			reply := `{"errors":[{"reason":"secret-pass secret-token"}]}`
			if code == 400 {
				reply = `{"errors":[]}`
			}
			s := scripted(t, step{list, "", 200, zones}, step{records, "", 200, empty},
				step{create, `{"type":"A","name":"x","target":"127.0.0.1"}`, code, reply},
				// Even if the POST committed, this read may still report no records.
				step{records, "", 200, empty}, step{records, "", 200, empty},
				step{create, `{"type":"A","name":"y","target":"127.0.0.1"}`, 200, `{"id":3}`},
				step{list, "", 200, zones}, step{records, "", 200, empty},
				step{create, `{"type":"AAAA","name":"z","target":"2001:db8::1"}`, 200, `{"id":4}`})
			check(t, s, "GET", "hostname=x.example.org,x.example.org,example.org.,y.example.org&myip=", 500, "dnserr\ndnserr\nnohost\ngood 127.0.0.1")
			check(t, s, "GET", "hostname=z.example.org&myip=2001:db8::1", 200, "good 2001:db8::1")
		})
	}
}

func TestFirstError(t *testing.T) {
	s := scripted(t, step{list, "", 200, zones}, step{records, "", 400, `{"errors":[]}`},
		step{list, "", 200, zones}, step{records, "", 200, empty}, step{create, `{"name":"","type":"A","target":"127.0.0.1"}`, 200, `{"id":1}`})
	check(t, s, "GET", "hostname=example.org.,example.org", 404, "nohost\ndnserr")
	check(t, s, "HEAD", "hostname=example.org", 200, "")
}

func TestCancellation(t *testing.T) {
	var calls atomic.Int32
	started, stopped := make(chan struct{}), make(chan struct{})
	s := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v4/domains" {
			t.Error("unexpected call")
			return
		}
		if calls.Add(1) > 1 {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, zones)
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-time.After(3 * time.Second):
			t.Error("provider not canceled")
		}
	}), io.Discard)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", s.URL+"/nic/update?hostname=example.org,example.org", nil)
	req.SetBasicAuth("test-user", "secret-pass")
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := s.Client().Do(req); err == nil {
			resp.Body.Close()
			t.Error("request completed before cancellation")
		}
	}()
	select {
	case <-started:
		// Another request must progress while the first is stalled.
		check(t, s, "GET", "hostname=unknown.org", 404, "nohost")
		cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("provider never called")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("provider still active")
	}
	<-done
	if calls.Load() != 2 {
		t.Error("extra provider call after cancellation")
	}
}

func TestBatchOverTwentyHosts(t *testing.T) {
	s := scripted(t, step{list, "", 200, zones})
	hosts := strings.Repeat("missing.test,", 20) + "missing.test"
	check(t, s, "GET", "hostname="+hosts, 404, strings.Repeat("nohost\n", 20)+"nohost")
}
