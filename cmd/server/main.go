// Package main starts the GophKeeper HTTP server.
//
//	@title			GophKeeper API
//	@version		1.0
//	@description	Private data manager: storage, encryption, and synchronisation of secrets between clients.
//
//	@contact.name	GophKeeper
//	@contact.url	https://github.com/FopQer/GophKeeper
//
//	@host		localhost:8080
//	@BasePath	/api/v1
//
//	@securityDefinitions.apikey	BearerAuth
//	@in							header
//	@name						Authorization
//	@description				JWT token in the format: Bearer <token>
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/FopQer/GophKeeper/internal/app"
	"github.com/FopQer/GophKeeper/internal/config"
	"github.com/FopQer/GophKeeper/internal/store"
	_ "github.com/FopQer/GophKeeper/docs"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx := context.Background()

	db, err := store.New(ctx, cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("store: %v", err)
	}

	a := app.New(cfg, db)

	go func() {
		if err := a.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server: %v", err)
		}
	}()

	log.Printf("server started on %s", cfg.Addr)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := a.Shutdown(shutCtx); err != nil {
		log.Fatalf("shutdown: %v", err)
	}
	log.Println("server stopped")
}
