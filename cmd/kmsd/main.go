// Command kmsd is a KMS activation server with a web management UI, ported to
// Go from the vlmcsd project.
package main

import (
	"flag"
	"log"
	"os"

	"kmstogo/internal/kms"
	"kmstogo/internal/server"
)

const Version = "v1.0.0"

func main() {
	configPath := flag.String("config", "kmsd.json", "path to the JSON configuration file")
	webDir := flag.String("web", "", "serve web assets from this directory instead of the embedded copy (for development)")
	flag.Parse()

	logger := log.New(os.Stdout, "[kmsd] ", log.LstdFlags)

	cfg, err := server.LoadConfig(*configPath)
	if err != nil {
		logger.Fatalf("failed to load config: %v", err)
	}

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
