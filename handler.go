package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/linode/linodego"
)

const (
	maxHosts     = 20
	batchTimeout = 30 * time.Second
)

// UpdateRecord holds validated update parameters.
type UpdateRecord struct {
	Hostname string // FQDN, e.g. "sub.example.com"
	IP       net.IP
}

// parseUpdateRequest validates raw query params and returns UpdateRecord or a DynDNS error string.
func parseUpdateRequest(hostname, myip, remoteAddr string) (UpdateRecord, string) {
	if !strings.Contains(hostname, ".") || strings.HasPrefix(hostname, ".") || strings.Contains(hostname, "..") {
		return UpdateRecord{}, "notfqdn"
	}
	if myip == "" {
		host, _, err := net.SplitHostPort(remoteAddr)
		if err != nil {
			host = remoteAddr
		}
		myip = host
	}
	ip := net.ParseIP(myip)
	if ip == nil {
		return UpdateRecord{}, "notfqdn"
	}
	return UpdateRecord{Hostname: hostname, IP: ip}, ""
}

// parseUpdateRequests splits a comma-separated hostname string and validates each entry.
// Returns a slice of UpdateRecords or a DynDNS error string on the first invalid entry.
func parseUpdateRequests(hostname, myip, remoteAddr string) ([]UpdateRecord, string) {
	if strings.Count(hostname, ",") >= maxHosts {
		return nil, "notfqdn"
	}
	hostnames := strings.Split(hostname, ",")
	records := make([]UpdateRecord, 0, len(hostnames))
	for _, h := range hostnames {
		rec, errStr := parseUpdateRequest(strings.TrimSpace(h), myip, remoteAddr)
		if errStr != "" {
			return nil, errStr
		}
		records = append(records, rec)
	}
	return records, ""
}

func newHandler(cfg config, client *linodego.Client, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/nic/update", func(w http.ResponseWriter, r *http.Request) {
		log := logger.With("trace_id", uuid.NewString())
		w.Header().Set("Content-Type", "text/plain")
		u, p, ok := r.BasicAuth()
		if !ok || u != cfg.Username || p != cfg.Password {
			w.Header().Set("WWW-Authenticate", `Basic realm="dyndns"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "badauth")
			log.Warn("authentication failed")
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		records, invalid := parseUpdateRequests(q.Get("hostname"), q.Get("myip"), r.RemoteAddr)
		if err != nil || invalid != "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "notfqdn")
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), batchTimeout)
		defer cancel()
		ctx = context.WithValue(ctx, loggerKey{}, log)
		batch := updateBatch{client: client, attempted: make(map[recordKey]bool)}
		status := http.StatusOK
		var lines []string
		for _, rec := range records {
			line, code := batch.update(ctx, rec)
			if status == http.StatusOK {
				status = code
			}
			lines = append(lines, line)
		}
		log.Info("update complete", "status", status, "count", len(lines))
		w.WriteHeader(status)
		fmt.Fprint(w, strings.Join(lines, "\n"))
	})
	return mux
}
