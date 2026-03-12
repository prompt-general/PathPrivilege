package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/prompt-general/PathPrivilege/backend/internal/graph"
	"go.uber.org/zap"
)

func graphqlHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		// TODO: Wire up gqlgen resolver
		c.JSON(http.StatusOK, gin.H{"data": nil, "errors": []string{"GraphQL not yet wired"}})
	}
}

func graphqlPlaygroundHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Content-Type", "text/html")
		c.String(http.StatusOK, `<!DOCTYPE html>
<html><head><title>PathPrivilege GraphQL</title>
<link rel="stylesheet" href="https://unpkg.com/graphiql/graphiql.min.css" />
</head><body style="margin:0">
<div id="graphiql" style="height:100vh"></div>
<script crossorigin src="https://unpkg.com/react/umd/react.production.min.js"></script>
<script crossorigin src="https://unpkg.com/react-dom/umd/react-dom.production.min.js"></script>
<script crossorigin src="https://unpkg.com/graphiql/graphiql.min.js"></script>
<script>
  const fetcher = GraphiQL.createFetcher({ url: '/graphql' });
  ReactDOM.render(React.createElement(GraphiQL, { fetcher }), document.getElementById('graphiql'));
</script>
</body></html>`)
	}
}

func ingestHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		var payload graph.IngestPayload
		if err := c.ShouldBindJSON(&payload); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		result, err := db.IngestData(c.Request.Context(), &payload)
		if err != nil {
			log.Errorf("Ingest error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "ingest failed"})
			return
		}

		c.JSON(http.StatusOK, gin.H{"status": "ok", "result": result})
	}
}

func getNodeHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		node, err := db.GetNode(c.Request.Context(), id)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "node not found"})
			return
		}
		c.JSON(http.StatusOK, node)
	}
}

func getNeighborsHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		depth := c.DefaultQuery("depth", "1")
		limit := c.DefaultQuery("limit", "200")

		neighbors, err := db.GetNeighbors(c.Request.Context(), id, depth, limit)
		if err != nil {
			log.Errorf("GetNeighbors error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "query failed"})
			return
		}
		c.JSON(http.StatusOK, neighbors)
	}
}

func getPathsHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		from := c.Query("from")
		to := c.Query("to")
		maxDepth := c.DefaultQuery("max_depth", "6")

		if from == "" || to == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "from and to query params required"})
			return
		}

		paths, err := db.FindPaths(c.Request.Context(), from, to, maxDepth)
		if err != nil {
			log.Errorf("FindPaths error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "path query failed"})
			return
		}
		c.JSON(http.StatusOK, paths)
	}
}

func getStatsHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		stats, err := db.GetStats(c.Request.Context())
		if err != nil {
			log.Errorf("GetStats error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "stats query failed"})
			return
		}
		c.JSON(http.StatusOK, stats)
	}
}
