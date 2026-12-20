package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// config holds validated environment configuration.
type config struct {
	APIToken string
	Username string
	Password string
	Host     string
	Port     string
}

// loadConfig reads and validates all env vars, returning collected errors.
func loadConfig(getenv func(string) string) (config, error) {
	var errs []string
	var cfg config

	cfg.APIToken = getenv("DYNDNS_FOR_LINODE_API_TOKEN")
	if cfg.APIToken == "" {
		errs = append(errs, "DYNDNS_FOR_LINODE_API_TOKEN is required")
	}
	cfg.Username = getenv("DYNDNS_FOR_LINODE_USERNAME")
	if cfg.Username == "" {
		errs = append(errs, "DYNDNS_FOR_LINODE_USERNAME is required")
	}
	cfg.Password = getenv("DYNDNS_FOR_LINODE_PASSWORD")
	if cfg.Password == "" {
		errs = append(errs, "DYNDNS_FOR_LINODE_PASSWORD is required")
	}

	cfg.Host = ""
	if h := getenv("DYNDNS_FOR_LINODE_BIND_ADDRESS"); h != "" {
		if net.ParseIP(h) == nil {
			errs = append(errs, fmt.Sprintf("DYNDNS_FOR_LINODE_BIND_ADDRESS must be a valid IP address, got %q", h))
		} else {
			cfg.Host = h
		}
	}

	cfg.Port = "8080"
	if p := getenv("DYNDNS_FOR_LINODE_PORT"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 {
			errs = append(errs, fmt.Sprintf("DYNDNS_FOR_LINODE_PORT must be a valid port number (0-65535), got %q", p))
		} else {
			cfg.Port = p
		}
	}

	if len(errs) > 0 {
		return config{}, errors.New(strings.Join(errs, "; "))
	}
	return cfg, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("configuration error", "details", err)
		os.Exit(1)
	}

	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
	logger.Info("server listening", "port", ln.Addr().(*net.TCPAddr).Port)
	server := http.Server{
		Handler:           newHandler(cfg, newClient(cfg.APIToken), logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      batchTimeout + 5*time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := server.Serve(ln); err != nil {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}
