package server

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

const defaultRequestTimeout = 30 * time.Second
const writeTimeoutGracePeriod = 5 * time.Second

// Config contains validated environment configuration.
type Config struct {
	Port            int
	OSVBaseURL      string
	UpstreamTimeout time.Duration
	RequestTimeout  time.Duration
	WriteTimeout    time.Duration
	CacheTTL        time.Duration
	CacheMaxEntries int
	LogLevel        string
	ShutdownDelay   time.Duration
	ShutdownTimeout time.Duration
}

// LoadConfig reads configuration only from environment variables.
func LoadConfig() (Config, error) {
	config := Config{
		Port:            8080,
		OSVBaseURL:      "https://api.osv.dev",
		UpstreamTimeout: 10 * time.Second,
		RequestTimeout:  defaultRequestTimeout,
		CacheTTL:        5 * time.Minute,
		CacheMaxEntries: 1000,
		LogLevel:        "info",
		ShutdownDelay:   5 * time.Second,
		ShutdownTimeout: 30 * time.Second,
	}

	if err := readInt("PORT", &config.Port, 1, 65535); err != nil {
		return Config{}, err
	}
	if value := os.Getenv("OSV_BASE_URL"); value != "" {
		config.OSVBaseURL = value
	}
	if err := readDuration("UPSTREAM_TIMEOUT", &config.UpstreamTimeout, time.Second, time.Hour); err != nil {
		return Config{}, err
	}
	if err := readDuration("REQUEST_TIMEOUT", &config.RequestTimeout, time.Second, time.Hour); err != nil {
		return Config{}, err
	}
	if err := readDuration("CACHE_TTL", &config.CacheTTL, time.Second, 24*time.Hour); err != nil {
		return Config{}, err
	}
	if err := readInt("CACHE_MAX_ENTRIES", &config.CacheMaxEntries, 1, 1000000); err != nil {
		return Config{}, err
	}
	if value := os.Getenv("LOG_LEVEL"); value != "" {
		switch value {
		case "debug", "info", "warn", "error":
			config.LogLevel = value
		default:
			return Config{}, fmt.Errorf("LOG_LEVEL must be one of debug, info, warn, error")
		}
	}
	if err := readDuration("SHUTDOWN_DELAY", &config.ShutdownDelay, time.Second, time.Hour); err != nil {
		return Config{}, err
	}
	if err := readDuration("SHUTDOWN_TIMEOUT", &config.ShutdownTimeout, time.Second, time.Hour); err != nil {
		return Config{}, err
	}
	// Leave time for the response to be encoded and flushed after lookup expires.
	config.WriteTimeout = config.RequestTimeout + writeTimeoutGracePeriod
	return config, nil
}

func readInt(name string, target *int, minimum, maximum int) error {
	value := os.Getenv(name)
	if value == "" {
		return nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return fmt.Errorf("%s must be an integer between %d and %d", name, minimum, maximum)
	}
	*target = parsed
	return nil
}

func readDuration(name string, target *time.Duration, minimum, maximum time.Duration) error {
	value := os.Getenv(name)
	if value == "" {
		return nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return fmt.Errorf("%s must be a duration between %s and %s", name, minimum, maximum)
	}
	*target = parsed
	return nil
}
