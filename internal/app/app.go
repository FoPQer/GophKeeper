// Package app initialises and starts the GophKeeper HTTP server.
package app

import (
	"context"

	"github.com/FopQer/GophKeeper/internal/config"
	"github.com/FopQer/GophKeeper/internal/handler"
	"github.com/FopQer/GophKeeper/internal/service/auth"
	"github.com/FopQer/GophKeeper/internal/service/secret"
	"github.com/FopQer/GophKeeper/internal/store"
	"github.com/FopQer/GophKeeper/internal/store/postgres"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	echoSwagger "github.com/swaggo/echo-swagger"
)

// App combines the HTTP server and application dependencies.
type App struct {
	echo *echo.Echo
	cfg  *config.Config
	db   *store.DB
}

// New creates an App: initialises stores, services, handlers, and routes.
func New(cfg *config.Config, db *store.DB) *App {
	e := echo.New()
	e.HideBanner = true

	e.Use(middleware.RequestLogger())
	e.Use(middleware.Recover())

	userStore := postgres.NewUserStore(db.Pool)
	secretStore := postgres.NewSecretStore(db.Pool)

	authSvc := auth.New(userStore, cfg.JWTSecret)
	secretSvc := secret.New(secretStore, cfg.MasterKey)

	h := handler.New(authSvc, secretSvc, cfg.JWTSecret)

	e.GET("/swagger/*", echoSwagger.WrapHandler)

	api := e.Group("/api/v1")

	api.POST("/auth/register", h.Register)
	api.POST("/auth/login", h.Login)

	secured := api.Group("", h.RequireAuth)
	secured.GET("/secrets", h.ListSecrets)
	secured.POST("/secrets", h.CreateSecret)
	secured.GET("/secrets/:id", h.GetSecret)
	secured.PUT("/secrets/:id", h.UpdateSecret)
	secured.DELETE("/secrets/:id", h.DeleteSecret)

	return &App{echo: e, cfg: cfg, db: db}
}

// Start launches the HTTP server on the address from the config.
func (a *App) Start() error {
	return a.echo.Start(a.cfg.Addr)
}

// Shutdown performs a graceful shutdown of the server and closes the database pool.
func (a *App) Shutdown(ctx context.Context) error {
	err := a.echo.Shutdown(ctx)
	a.db.Close()
	return err
}
