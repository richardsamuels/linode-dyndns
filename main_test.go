package main

import (
	"net"
	"strings"
	"testing"

	"github.com/linode/linodego"
)

func TestLoadConfig_Valid(t *testing.T) {
	env := map[string]string{
		"DYNDNS_FOR_LINODE_API_TOKEN": "testtoken",
		"DYNDNS_FOR_LINODE_USERNAME":  "user",
		"DYNDNS_FOR_LINODE_PASSWORD":  "pass",
	}
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.APIToken != "testtoken" || cfg.Username != "user" || cfg.Password != "pass" || cfg.Host != "" || cfg.Port != "8080" {
		t.Errorf("unexpected config: %+v", cfg)
	}
}

func TestLoadConfig_CustomPort(t *testing.T) {
	env := map[string]string{
		"DYNDNS_FOR_LINODE_API_TOKEN": "testtoken",
		"DYNDNS_FOR_LINODE_USERNAME":  "user",
		"DYNDNS_FOR_LINODE_PASSWORD":  "pass",
		"DYNDNS_FOR_LINODE_PORT":      "0",
	}
	cfg, err := loadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != "0" {
		t.Errorf("port = %q, want %q", cfg.Port, "0")
	}
}

func TestLoadConfig_AllMissing(t *testing.T) {
	env := map[string]string{
		"DYNDNS_FOR_LINODE_API_TOKEN": "",
		"DYNDNS_FOR_LINODE_USERNAME":  "",
		"DYNDNS_FOR_LINODE_PASSWORD":  "",
	}
	_, err := loadConfig(func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	msg := err.Error()
	for _, want := range []string{"API_TOKEN", "USERNAME", "PASSWORD"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing mention of %s", msg, want)
		}
	}
}

func TestLoadConfig_InvalidPort(t *testing.T) {
	env := map[string]string{
		"DYNDNS_FOR_LINODE_API_TOKEN": "testtoken",
		"DYNDNS_FOR_LINODE_USERNAME":  "user",
		"DYNDNS_FOR_LINODE_PASSWORD":  "pass",
		"DYNDNS_FOR_LINODE_PORT":      "99999",
	}
	_, err := loadConfig(func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "PORT") {
		t.Errorf("error %q missing mention of PORT", err.Error())
	}
}

func TestParseUpdateRequest_Valid(t *testing.T) {
	rec, errStr := parseUpdateRequest("sub.example.com", "1.2.3.4", "")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if rec.Hostname != "sub.example.com" {
		t.Errorf("hostname = %q, want %q", rec.Hostname, "sub.example.com")
	}
	if !rec.IP.Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("ip = %v, want 1.2.3.4", rec.IP)
	}
}

func TestParseUpdateRequest_MissingHostname(t *testing.T) {
	_, errStr := parseUpdateRequest("", "1.2.3.4", "")
	if errStr != "notfqdn" {
		t.Errorf("error = %q, want %q", errStr, "notfqdn")
	}
}

func TestParseUpdateRequest_InvalidIP(t *testing.T) {
	_, errStr := parseUpdateRequest("sub.example.com", "notanip", "")
	if errStr != "notfqdn" {
		t.Errorf("error = %q, want %q", errStr, "notfqdn")
	}
}

func TestParseUpdateRequest_MissingIPUsesRemoteAddr(t *testing.T) {
	rec, errStr := parseUpdateRequest("sub.example.com", "", "10.0.0.1:12345")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if !rec.IP.Equal(net.ParseIP("10.0.0.1")) {
		t.Errorf("ip = %v, want 10.0.0.1", rec.IP)
	}
}

func TestParseUpdateRequest_BareDomain(t *testing.T) {
	rec, errStr := parseUpdateRequest("example.com", "1.2.3.4", "")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if rec.Hostname != "example.com" {
		t.Errorf("hostname = %q, want %q", rec.Hostname, "example.com")
	}
}

func TestParseUpdateRequest_NoDot(t *testing.T) {
	_, errStr := parseUpdateRequest("localhost", "1.2.3.4", "")
	if errStr != "notfqdn" {
		t.Errorf("error = %q, want %q", errStr, "notfqdn")
	}
}

func TestParseUpdateRequest_IPv6(t *testing.T) {
	rec, errStr := parseUpdateRequest("sub.example.com", "2001:db8::1", "")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if !rec.IP.Equal(net.ParseIP("2001:db8::1")) {
		t.Errorf("ip = %v, want 2001:db8::1", rec.IP)
	}
}

func TestFindDomain(t *testing.T) {
	domains := []linodego.Domain{
		{ID: 1, Domain: "example.com"},
		{ID: 2, Domain: "samuels.xyz"},
		{ID: 3, Domain: "sub.example.com"},
	}

	tests := []struct {
		hostname     string
		wantName     string
		wantDomainID int
		wantFound    bool
	}{
		{"sub.example.com", "", 3, true},            // exact match on sub.example.com domain
		{"example.com", "", 1, true},                // bare domain
		{"foo.example.com", "foo", 1, true},         // subdomain of example.com
		{"dvr.33m.samuels.xyz", "dvr.33m", 2, true}, // multi-level subdomain
		{"unknown.org", "", 0, false},               // no match
		{"deep.sub.example.com", "deep", 3, true},   // prefers longer domain match
	}
	for _, tt := range tests {
		name, domainID, found := findDomain(tt.hostname, domains)
		if found != tt.wantFound || domainID != tt.wantDomainID || name != tt.wantName {
			t.Errorf("findDomain(%q) = (%q, %d, %v), want (%q, %d, %v)",
				tt.hostname, name, domainID, found, tt.wantName, tt.wantDomainID, tt.wantFound)
		}
	}
}

func TestParseUpdateRequests_Single(t *testing.T) {
	recs, errStr := parseUpdateRequests("sub.example.com", "1.2.3.4", "")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if recs[0].Hostname != "sub.example.com" {
		t.Errorf("hostname = %q, want %q", recs[0].Hostname, "sub.example.com")
	}
}

func TestParseUpdateRequests_CommaSeparated(t *testing.T) {
	recs, errStr := parseUpdateRequests("a.example.com,b.example.com", "1.2.3.4", "")
	if errStr != "" {
		t.Fatalf("unexpected error: %s", errStr)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	if recs[0].Hostname != "a.example.com" {
		t.Errorf("recs[0].Hostname = %q, want %q", recs[0].Hostname, "a.example.com")
	}
	if recs[1].Hostname != "b.example.com" {
		t.Errorf("recs[1].Hostname = %q, want %q", recs[1].Hostname, "b.example.com")
	}
}

func TestParseUpdateRequests_InvalidInList(t *testing.T) {
	_, errStr := parseUpdateRequests("a.example.com,localhost", "1.2.3.4", "")
	if errStr != "notfqdn" {
		t.Errorf("error = %q, want %q", errStr, "notfqdn")
	}
}
