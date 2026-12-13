package main

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Health check of a local sidecar: a URL built from configuration, not a SQL query.
func health(port string) (*http.Response, error) {
	return http.Get("http://127.0.0.1:" + port + "/health")
}

func status(c *http.Client, port string) (*http.Response, error) {
	return c.Get("http://127.0.0.1:" + port + "/status")
}

// Identifier escaped by pgx: not an injection.
func createSchema(ctx context.Context, conn *pgx.Conn, name string) error {
	_, err := conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+pgx.Identifier{name}.Sanitize())
	return err
}
