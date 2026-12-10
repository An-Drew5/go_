// Package main starts the pkgvuln HTTP service.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/An-Drew5/go_/internal/cache"
	"github.com/An-Drew5/go_/internal/server"
	"github.com/An-Drew5/go_/internal/vuln"
)

// main loads configuration, constructs the service, and waits for shutdown.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	config, err := server.LoadConfig()
	if err != nil {
		return err
	}
	level := new(slog.LevelVar)
	switch config.LogLevel {
	case "debug":
		level.Set(slog.LevelDebug)
	case "warn":
		level.Set(slog.LevelWarn)
	case "error":
		level.Set(slog.LevelError)
	default:
		level.Set(slog.LevelInfo)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	httpClient := &http.Client{Timeout: config.UpstreamTimeout}
	osvSource, err := vuln.NewOSVSource(config.OSVBaseURL, httpClient)
	if err != nil {
		return fmt.Errorf("create OSV source: %w", err)
	}
	retryingSource := vuln.NewRetryingSource(osvSource, 3, 100*time.Millisecond, 30*time.Second, nil)
	cachedSource := cache.NewSource(retryingSource, config.CacheTTL, config.CacheMaxEntries, config.RequestTimeout, nil)
	apiHandler := server.NewHandler(cachedSource, logger, config.RequestTimeout)

	httpServer := &http.Server{
		Addr:              net.JoinHostPort("", strconv.Itoa(config.Port)),
		Handler:           apiHandler,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      config.WriteTimeout,
		IdleTimeout:       60 * time.Second,
	}

	shutdownContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("starting server", "address", httpServer.Addr)
		serverErrors <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if err != nil && !errorsIsServerClosed(err) {
			return fmt.Errorf("HTTP server failed: %w", err)
		}
	case <-shutdownContext.Done():
		logger.Info("shutdown started")
		drainBeforeShutdown(apiHandler, stop, config.ShutdownDelay, time.Sleep)
		ctx, cancel := context.WithTimeout(context.Background(), config.ShutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
	}
	return nil
}

// drainBeforeShutdown marks the service unready before waiting for traffic to drain.
func drainBeforeShutdown(apiHandler *server.Handler, stop func(), delay time.Duration, wait func(time.Duration)) {
	apiHandler.BeginShutdown()
	// Unregister the first signal so another interrupt uses the process default and exits.
	stop()
	wait(delay)
}

func errorsIsServerClosed(err error) bool {
	return err == http.ErrServerClosed
}
