package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/linode/linodego"
	"golang.org/x/oauth2"
)

// DNS case equivalence applies only to ASCII letters.
func dnsName(name string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}, name)
}

// Prefer the longest zone on a label boundary. The apex has an empty name.
func findDomain(hostname string, domains []linodego.Domain) (name string, domainID int, found bool) {
	hostname = dnsName(hostname)
	longest := 0
	for _, d := range domains {
		if len(d.Domain) <= longest {
			continue
		}
		zone := dnsName(d.Domain)
		prefix, subdomain := strings.CutSuffix(hostname, "."+zone)
		if hostname == zone {
			prefix = ""
		} else if !subdomain {
			continue
		}
		name, domainID, found = prefix, d.ID, true
		longest = len(d.Domain)
	}
	return
}

type loggerKey struct{}
type checkedTransport struct{ http.RoundTripper }

// Reject redirects before net/http can replay a write. linodego can also
// treat a 4xx with an empty errors array as a successful list or write.
func (t checkedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	resp.Body.Close()
	log, ok := r.Context().Value(loggerKey{}).(*slog.Logger)
	if !ok {
		log = slog.Default()
	}
	log.Error("provider request failed", "method", r.Method, "status", resp.StatusCode)
	return nil, errors.New("unexpected provider status")
}

func newClient(token string) *linodego.Client {
	hc := oauth2.NewClient(context.Background(), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token}))
	hc.Timeout = 10 * time.Second
	hc.Transport = checkedTransport{hc.Transport}
	client := linodego.NewClient(hc)
	return client.SetRetryCount(0).SetDebug(false)
}

type recordKey struct {
	domainID int
	name     string
	kind     linodego.DomainRecordType
}

type updateBatch struct {
	client    *linodego.Client
	domains   []linodego.Domain
	attempted map[recordKey]bool
}

func (b *updateBatch) update(ctx context.Context, req UpdateRecord) (string, int) {
	if ctx.Err() != nil {
		return "dnserr", http.StatusInternalServerError
	}
	if b.domains == nil {
		domains, err := b.client.ListDomains(ctx, nil)
		if err != nil {
			return "dnserr", http.StatusInternalServerError
		}
		b.domains = domains
	}
	name, id, found := findDomain(req.Hostname, b.domains)
	if !found {
		return "nohost", http.StatusNotFound
	}
	kind := linodego.RecordTypeA
	if req.IP.To4() == nil {
		kind = linodego.RecordTypeAAAA
	}
	records, err := b.client.ListDomainRecords(ctx, id, nil)
	if err != nil {
		return "dnserr", http.StatusInternalServerError
	}
	target := req.IP.String()
	var matches, recordID int
	for _, r := range records {
		if r.Type != kind || dnsName(r.Name) != name {
			continue
		}
		if req.IP.Equal(net.ParseIP(r.Target)) {
			return "nochg " + target, http.StatusOK
		}
		matches++
		recordID = r.ID
	}

	// A lost response and stale list must not cause a duplicate write.
	// Always allow the read above so a visible change still reports nochg.
	key := recordKey{id, name, kind}
	if matches > 1 || b.attempted[key] {
		return "dnserr", http.StatusInternalServerError
	}
	b.attempted[key] = true
	if matches == 0 {
		_, err = b.client.CreateDomainRecord(ctx, id, linodego.DomainRecordCreateOptions{Type: kind, Name: name, Target: target})
	} else {
		_, err = b.client.UpdateDomainRecord(ctx, id, recordID, linodego.DomainRecordUpdateOptions{Target: target})
	}
	if err != nil {
		return "dnserr", http.StatusInternalServerError
	}
	return "good " + target, http.StatusOK
}
