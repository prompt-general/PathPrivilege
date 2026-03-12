package pathengine

import (
	"context"
	"fmt"
	"strconv"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Engine performs attack path discovery against the Neo4j graph.
type Engine struct {
	driver neo4j.DriverWithContext
}

// NewEngine creates a new path analysis engine.
func NewEngine(driver neo4j.DriverWithContext) *Engine {
	return &Engine{driver: driver}
}

// Objective defines a target for attack path discovery.
type Objective struct {
	Type        string `json:"type"`        // admin_access | sensitive_data | secret_store | cross_cloud
	TargetLabel string `json:"target_label"`
	TargetProps map[string]any `json:"target_props,omitempty"`
}

// DiscoveredPath represents a single escalation path with scoring.
type DiscoveredPath struct {
	Nodes     []map[string]any `json:"nodes"`
	Edges     []map[string]any `json:"edges"`
	Length    int              `json:"length"`
	RiskScore float64          `json:"risk_score"`
}

// FindEscalationPaths discovers privilege escalation paths from a starting identity.
func (e *Engine) FindEscalationPaths(ctx context.Context, startID string, maxDepth int) ([]DiscoveredPath, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}

	// Find paths from starting identity to any node with high risk_score or admin capability
	query := fmt.Sprintf(`
		MATCH path = (start:CloudIdentity {id: $startId})-[*1..%d]->(target)
		WHERE target.risk_score >= 8 OR target:CloudResource
		WITH path,
			 length(path) AS pathLen,
			 [n IN nodes(path) | {id: n.id, labels: labels(n), properties: properties(n)}] AS pathNodes,
			 [r IN relationships(path) | {type: type(r), source: startNode(r).id, target: endNode(r).id}] AS pathEdges
		RETURN pathNodes, pathEdges, pathLen
		ORDER BY pathLen ASC
		LIMIT 50
	`, maxDepth)

	res, err := session.Run(ctx, query, map[string]any{"startId": startID})
	if err != nil {
		return nil, fmt.Errorf("escalation path query failed: %w", err)
	}

	var paths []DiscoveredPath
	for res.Next(ctx) {
		record := res.Record()
		nodesVal, _ := record.Get("pathNodes")
		edgesVal, _ := record.Get("pathEdges")
		lenVal, _ := record.Get("pathLen")

		pathLen, _ := lenVal.(int64)

		path := DiscoveredPath{
			Length:    int(pathLen),
			RiskScore: scorePath(int(pathLen)),
		}

		if nodes, ok := nodesVal.([]any); ok {
			for _, n := range nodes {
				if m, ok := n.(map[string]any); ok {
					path.Nodes = append(path.Nodes, m)
				}
			}
		}
		if edges, ok := edgesVal.([]any); ok {
			for _, e := range edges {
				if m, ok := e.(map[string]any); ok {
					path.Edges = append(path.Edges, m)
				}
			}
		}

		paths = append(paths, path)
	}

	return paths, nil
}

// FindPathsToObjective discovers paths toward a specific objective.
func (e *Engine) FindPathsToObjective(ctx context.Context, startID string, obj Objective, maxDepth int) ([]DiscoveredPath, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}

	var targetFilter string
	switch obj.Type {
	case "admin_access":
		targetFilter = "target.type = 'role' AND target.name CONTAINS 'Admin'"
	case "sensitive_data":
		targetFilter = "target:DataAsset AND target.classification IN ['pii', 'secrets', 'credentials']"
	case "secret_store":
		targetFilter = "target:CloudResource AND target.resource_type = 'secret_store'"
	case "cross_cloud":
		targetFilter = "target:CloudIdentity AND target.provider <> start.provider"
	default:
		targetFilter = "true"
	}

	query := fmt.Sprintf(`
		MATCH path = shortestPath((start:CloudIdentity {id: $startId})-[*1..%d]->(target))
		WHERE %s
		WITH path,
			 length(path) AS pathLen,
			 [n IN nodes(path) | {id: n.id, labels: labels(n), properties: properties(n)}] AS pathNodes,
			 [r IN relationships(path) | {type: type(r), source: startNode(r).id, target: endNode(r).id}] AS pathEdges
		RETURN pathNodes, pathEdges, pathLen
		ORDER BY pathLen ASC
		LIMIT 20
	`, maxDepth, targetFilter)

	res, err := session.Run(ctx, query, map[string]any{"startId": startID})
	if err != nil {
		return nil, fmt.Errorf("objective path query failed: %w", err)
	}

	var paths []DiscoveredPath
	for res.Next(ctx) {
		record := res.Record()
		nodesVal, _ := record.Get("pathNodes")
		edgesVal, _ := record.Get("pathEdges")
		lenVal, _ := record.Get("pathLen")

		pathLen, _ := lenVal.(int64)

		path := DiscoveredPath{
			Length:    int(pathLen),
			RiskScore: scorePath(int(pathLen)),
		}

		if nodes, ok := nodesVal.([]any); ok {
			for _, n := range nodes {
				if m, ok := n.(map[string]any); ok {
					path.Nodes = append(path.Nodes, m)
				}
			}
		}
		if edges, ok := edgesVal.([]any); ok {
			for _, e := range edges {
				if m, ok := e.(map[string]any); ok {
					path.Edges = append(path.Edges, m)
				}
			}
		}

		paths = append(paths, path)
	}

	return paths, nil
}

// GenerateDerivedEdges creates precomputed CAN_ESCALATE_TO edges.
func (e *Engine) GenerateDerivedEdges(ctx context.Context) (int, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)

	query := `
		MATCH (a:CloudIdentity)-[:HAS_POLICY]->(p:Policy)-[:ALLOWS_ACTION]->(r:CloudResource)
		WHERE p.policy_document CONTAINS 'iam:' OR p.policy_document CONTAINS 'sts:AssumeRole'
		MATCH (b:CloudIdentity)-[:ASSUMES_ROLE|MEMBER_OF*0..2]->(target:CloudIdentity)
		WHERE a <> target
		MERGE (a)-[d:CAN_ESCALATE_TO]->(target)
		SET d.derived = true, d.updated_at = timestamp()
		RETURN count(d) AS created
	`

	res, err := session.Run(ctx, query, nil)
	if err != nil {
		return 0, fmt.Errorf("derived edge generation failed: %w", err)
	}

	if res.Next(ctx) {
		val, _ := res.Record().Get("created")
		count, _ := val.(int64)
		return int(count), nil
	}

	return 0, nil
}

// scorePath computes a simple risk score based on path length.
// Shorter paths = higher risk (easier to exploit).
func scorePath(length int) float64 {
	if length <= 0 {
		return 0
	}
	// Base score: 10 for direct access, decreasing with length
	score := 10.0 / float64(length)
	if score > 10 {
		score = 10
	}
	return score
}

// unused but required by the import
var _ = strconv.Itoa
