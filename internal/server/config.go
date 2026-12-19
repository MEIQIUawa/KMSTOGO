package server

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"kmstogo/internal/kms"
)

// Config holds the runtime configuration for the KMS server and web UI.
type Config struct {
	// Listen is the KMS service listen address (host:port).
	Listen string `json:"listen"`
	// WebListen is the web management listen address (host:port).
	WebListen string `json:"web_listen"`
	// RandomizationLevel: 0 = fixed ePID, 1 = random at startup, 2 = random per request.
	RandomizationLevel int `json:"randomization_level"`
	// LCID is the language id used in generated ePIDs (0 = random).
	LCID int `json:"lcid"`
	// HostBuild is the Windows build used in generated ePIDs (0 = random).
	HostBuild int `json:"host_build"`
	// WhitelistingLevel: 0 = off, 1 = refuse unknown, 2 = also refuse retail/beta.
	WhitelistingLevel int `json:"whitelisting_level"`
	// CheckClientTime rejects clients whose clock differs by more than 4 hours.
	CheckClientTime bool `json:"check_client_time"`
	// VLActivationInterval is the activation interval in minutes.
	VLActivationInterval uint32 `json:"vl_activation_interval"`
	// VLRenewalInterval is the renewal interval in minutes.
	VLRenewalInterval uint32 `json:"vl_renewal_interval"`
	// HWID is the hex-encoded 8-byte hardware id emitted in v6 responses.
	HWID string `json:"hwid"`
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	return Config{
		Listen:               ":1688",
		WebListen:            ":8080",
		RandomizationLevel:   1,
		LCID:                 0,
		HostBuild:            0,
		WhitelistingLevel:    0,
		CheckClientTime:      false,
		VLActivationInterval: 120,   // 2 hours
		VLRenewalInterval:    10080, // 7 days
		HWID:                 "3a1c049600b60076",
	}
}

// LoadConfig reads a JSON config file, falling back to defaults if missing.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	cfg.sanitize()
	return cfg, nil
}

// SaveConfig writes the config as JSON to path.
func (c Config) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func (c *Config) sanitize() {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = ":1688"
	}
	if strings.TrimSpace(c.WebListen) == "" {
		c.WebListen = ":8080"
	}
	if c.RandomizationLevel < 0 || c.RandomizationLevel > 2 {
		c.RandomizationLevel = 1
	}
	if c.VLActivationInterval == 0 {
		c.VLActivationInterval = 120
	}
	if c.VLRenewalInterval == 0 {
		c.VLRenewalInterval = 10080
	}
	if c.HWID == "" {
		c.HWID = "3a1c049600b60076"
	}
}

// hwid parses the configured HWID into a fixed 8-byte array.
func (c Config) hwid() [8]byte {
	var out [8]byte
	raw := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.HWID)), "0x")
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 8 {
		return kms.DefaultHwID
	}
	copy(out[:], b)
	return out
}

// kmsOptions converts the config into KMS options.
func (c Config) kmsOptions() kms.Options {
	return kms.Options{
		RandomizationLevel:   c.RandomizationLevel,
		LCID:                 uint16(c.LCID),
		HostBuild:            uint16(c.HostBuild),
		WhitelistingLevel:    uint32(c.WhitelistingLevel),
		CheckClientTime:      c.CheckClientTime,
		VLActivationInterval: c.VLActivationInterval,
		VLRenewalInterval:    c.VLRenewalInterval,
		HWID:                 c.hwid(),
	}
}
