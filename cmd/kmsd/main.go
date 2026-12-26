// Command kmsd is a KMS activation server with a web management UI, ported to
// Go from the vlmcsd project.
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"strconv"

	"kmstogo/internal/kms"
	"kmstogo/internal/server"
)

const Version = "v1.0.2"

// overrideWebPort replaces the port part of a listen address, keeping its host.
func overrideWebPort(addr string, port int) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func main() {
	configPath := flag.String("config", "kmsd.json", "path to the JSON configuration file")
	webDir := flag.String("web", "", "serve web assets from this directory instead of the embedded copy (for development)")
	webPort := flag.Int("p", 8081, "web management port (default 8081)")
	flag.Parse()

	logger := log.New(os.Stdout, "[kmsd] ", log.LstdFlags)

	if *webPort < 1 || *webPort > 65535 {
		logger.Fatalf("invalid web port: %d (must be between 1 and 65535)", *webPort)
	}

	cfg, err := server.LoadConfig(*configPath)
	if err != nil {
		logger.Fatalf("failed to load config: %v", err)
	}
	cfg.WebListen = overrideWebPort(cfg.WebListen, *webPort)

	data, err := kms.LoadData(kms.DefaultData())
	if err != nil {
		logger.Fatalf("failed to load KMS product data: %v", err)
	}
	logger.Printf("loaded KMS data: %d apps, %d kms, %d sku, %d builds",
		len(data.AppItems), len(data.KmsItems), len(data.SkuItems), len(data.HostBuilds))

	app, err := server.New(data, cfg, *configPath, *webDir, logger)
	if err != nil {
		logger.Fatalf("failed to initialize server: %v", err)
	}
	if err := app.Run(); err != nil {
		logger.Fatalf("server error: %v", err)
	}
}
