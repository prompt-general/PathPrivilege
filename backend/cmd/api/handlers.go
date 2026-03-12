package main

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/prompt-general/PathPrivilege/backend/internal/graph"
	"github.com/prompt-general/PathPrivilege/backend/internal/pathengine"
	"github.com/prompt-general/PathPrivilege/backend/internal/techniques"
	"go.uber.org/zap"
)

func graphqlHandler(db *graph.Neo4jClient, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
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

// === Phase 2: Attack Path Discovery & Objective Planning ===

func escalationPathsHandler(engine *pathengine.Engine, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		startID := c.Query("start_id")
		if startID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "start_id query param required"})
			return
		}
		maxDepth, _ := strconv.Atoi(c.DefaultQuery("max_depth", "6"))
		minRisk, _ := strconv.ParseFloat(c.DefaultQuery("min_risk", "0"), 64)
		limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))

		query := pathengine.PathQuery{
			StartID:      startID,
			MaxDepth:     maxDepth,
			MinRiskScore: minRisk,
			Limit:        limit,
		}

		paths, err := engine.FindEscalationPaths(c.Request.Context(), query)
		if err != nil {
			log.Errorf("EscalationPaths error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "path discovery failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"paths": paths, "count": len(paths)})
	}
}

func objectivePathsHandler(engine *pathengine.Engine, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req struct {
			StartID   string             `json:"start_id" binding:"required"`
			Objective pathengine.Objective `json:"objective" binding:"required"`
			MaxDepth  int                `json:"max_depth"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if req.MaxDepth == 0 {
			req.MaxDepth = 6
		}

		paths, err := engine.FindPathsToObjective(c.Request.Context(), req.StartID, req.Objective, req.MaxDepth)
		if err != nil {
			log.Errorf("ObjectivePaths error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "objective path discovery failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"paths": paths, "count": len(paths), "objective": req.Objective})
	}
}

func pathBetweenHandler(engine *pathengine.Engine, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		from := c.Query("from")
		to := c.Query("to")
		if from == "" || to == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "from and to query params required"})
			return
		}
		maxDepth, _ := strconv.Atoi(c.DefaultQuery("max_depth", "6"))

		paths, err := engine.FindPathBetween(c.Request.Context(), from, to, maxDepth)
		if err != nil {
			log.Errorf("PathBetween error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "path query failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"paths": paths, "count": len(paths)})
	}
}

func generateDerivedEdgesHandler(engine *pathengine.Engine, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		count, err := engine.GenerateDerivedEdges(c.Request.Context())
		if err != nil {
			log.Errorf("DerivedEdges error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "derived edge generation failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"edges_created": count})
	}
}

// === Technique Knowledge Base ===

func listTechniquesHandler(registry *techniques.Registry) gin.HandlerFunc {
	return func(c *gin.Context) {
		provider := c.Query("provider")
		var techs []*techniques.Technique
		if provider != "" {
			techs = registry.GetByProvider(provider)
		} else {
			techs = registry.All()
		}
		c.JSON(http.StatusOK, gin.H{"techniques": techs, "count": len(techs)})
	}
}

func getTechniqueHandler(registry *techniques.Registry) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		tech, ok := registry.Get(id)
		if !ok {
			c.JSON(http.StatusNotFound, gin.H{"error": "technique not found"})
			return
		}
		c.JSON(http.StatusOK, tech)
	}
}

func evaluateTechniquesHandler(evaluator *techniques.Evaluator, log *zap.SugaredLogger) gin.HandlerFunc {
	return func(c *gin.Context) {
		provider := c.Query("provider")
		var results []techniques.EvaluationResult
		var err error

		if provider != "" {
			results, err = evaluator.EvaluateByProvider(c.Request.Context(), provider)
		} else {
			results, err = evaluator.EvaluateAll(c.Request.Context())
		}

		if err != nil {
			log.Errorf("Technique evaluation error: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "evaluation failed"})
			return
		}

		totalEdges := 0
		for _, r := range results {
			totalEdges += r.EdgesCreated
		}
		c.JSON(http.StatusOK, gin.H{"results": results, "total_edges_created": totalEdges})
	}
}

func objectivesListHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		objectives := []map[string]string{
			{"type": "admin_access", "name": "Gain Administrative Access", "description": "Find paths to admin roles or high-privilege identities"},
			{"type": "sensitive_data", "name": "Access Sensitive Data", "description": "Find paths to PII, secrets, credentials, or intellectual property"},
			{"type": "secret_store", "name": "Access Secret Stores", "description": "Find paths to secret managers, key vaults, or KMS"},
			{"type": "cross_cloud", "name": "Cross-Cloud Identity Control", "description": "Find paths to identities in different cloud providers"},
			{"type": "deploy_access", "name": "Gain Deployment Access", "description": "Find paths to compute, functions, or container resources"},
		}
		c.JSON(http.StatusOK, gin.H{"objectives": objectives})
	}
}
