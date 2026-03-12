package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/prompt-general/PathPrivilege/backend/internal/graph"
	"go.uber.org/zap"
)

func main() {
	logger, _ := zap.NewDevelopment()
	defer logger.Sync()
	log := logger.Sugar()

	// Neo4j connection
	neo4jURI := envOrDefault("NEO4J_URI", "bolt://localhost:7687")
	neo4jUser := envOrDefault("NEO4J_USER", "neo4j")
	neo4jPass := envOrDefault("NEO4J_PASSWORD", "pathprivilege")

	db, err := graph.NewNeo4jClient(neo4jURI, neo4jUser, neo4jPass)
	if err != nil {
		log.Fatalf("Failed to connect to Neo4j: %v", err)
	}
	defer db.Close()

	// Initialize schema constraints and indexes
	if err := db.InitSchema(context.Background()); err != nil {
		log.Fatalf("Failed to initialize Neo4j schema: %v", err)
	}
	log.Info("Neo4j schema initialized")

	// Gin router
	r := gin.Default()
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		AllowCredentials: true,
	}))

	// Health check
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "pathprivilege-api"})
	})

	// GraphQL endpoint
	r.POST("/graphql", graphqlHandler(db, log))
	r.GET("/graphql", graphqlPlaygroundHandler())

	// REST endpoints for collectors
	r.POST("/api/v1/graph/ingest", ingestHandler(db, log))

	// Node/edge query endpoints
	r.GET("/api/v1/graph/node/:id", getNodeHandler(db, log))
	r.GET("/api/v1/graph/neighbors/:id", getNeighborsHandler(db, log))
	r.GET("/api/v1/graph/paths", getPathsHandler(db, log))
	r.GET("/api/v1/graph/stats", getStatsHandler(db, log))

	port := envOrDefault("PORT", "8080")
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%s", port),
		Handler: r,
	}

	// Graceful shutdown
	go func() {
		log.Infof("PathPrivilege API starting on port %s", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Info("Shutting down server...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced shutdown: %v", err)
	}
	log.Info("Server stopped")
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
