package pathengine

import (
	"context"
	"fmt"
	"math"
	"sort"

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
	Type        string         `json:"type"`
	TargetLabel string         `json:"target_label,omitempty"`
	TargetProps map[string]any `json:"target_props,omitempty"`
}

// DiscoveredPath represents a single escalation path with scoring.
type DiscoveredPath struct {
	ID          string           `json:"id"`
	Nodes       []map[string]any `json:"nodes"`
	Edges       []map[string]any `json:"edges"`
	Length      int              `json:"length"`
	RiskScore   float64          `json:"risk_score"`
	Scoring     PathScoring      `json:"scoring"`
	TechniqueID string           `json:"technique_id,omitempty"`
}

// PathScoring holds multi-factor scoring for an attack path.
type PathScoring struct {
	StepScore        float64 `json:"step_score"`
	PrivilegeScore   float64 `json:"privilege_score"`
	SensitivityScore float64 `json:"sensitivity_score"`
	TechniqueScore   float64 `json:"technique_score"`
	CompositeScore   float64 `json:"composite_score"`
}

// PathQuery configures path discovery behavior.
type PathQuery struct {
	StartID        string  `json:"start_id"`
	MaxDepth       int     `json:"max_depth"`
	MinRiskScore   float64 `json:"min_risk_score"`
	Limit          int     `json:"limit"`
	IncludeDerived bool    `json:"include_derived"`
}

// Objective type constants.
const (
	ObjectiveAdminAccess   = "admin_access"
	ObjectiveSensitiveData = "sensitive_data"
	ObjectiveSecretStore   = "secret_store"
	ObjectiveCrossCloud    = "cross_cloud"
	ObjectiveDeployAccess  = "deploy_access"
)

// FindEscalationPaths discovers all privilege escalation paths from a starting identity.
func (e *Engine) FindEscalationPaths(ctx context.Context, query PathQuery) ([]DiscoveredPath, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if query.MaxDepth < 1 || query.MaxDepth > 10 {
		query.MaxDepth = 6
	}
	if query.Limit < 1 || query.Limit > 200 {
		query.Limit = 50
	}

	cypher := fmt.Sprintf(`
		MATCH path = allShortestPaths((start:CloudIdentity {id: $startId})-[*1..%d]->(target))
		WHERE (target:CloudIdentity AND target.risk_score >= 7)
		   OR (target:CloudResource AND target.sensitivity_score >= 7)
		   OR (target:DataAsset AND target.value_score >= 7)
		WITH path,
			 length(path) AS pathLen,
			 [n IN nodes(path) | {
				id: n.id,
				labels: labels(n),
				properties: properties(n)
			 }] AS pathNodes,
			 [r IN relationships(path) | {
				type: type(r),
				source: startNode(r).id,
				target: endNode(r).id,
				properties: properties(r)
			 }] AS pathEdges,
			 last(nodes(path)) AS target
		RETURN pathNodes, pathEdges, pathLen,
			   coalesce(target.risk_score, 0) AS targetRisk,
			   coalesce(target.sensitivity_score, 0) AS targetSensitivity,
			   coalesce(target.value_score, 0) AS targetValue
		ORDER BY pathLen ASC
		LIMIT %d
	`, query.MaxDepth, query.Limit)

	res, err := session.Run(ctx, cypher, map[string]any{"startId": query.StartID})
	if err != nil {
		return nil, fmt.Errorf("escalation path query failed: %w", err)
	}

	paths := e.parsePaths(ctx, res)

	// Filter by minimum risk score
	if query.MinRiskScore > 0 {
		filtered := make([]DiscoveredPath, 0)
		for _, p := range paths {
			if p.RiskScore >= query.MinRiskScore {
				filtered = append(filtered, p)
			}
		}
		paths = filtered
	}

	// Sort by composite risk score descending
	sort.Slice(paths, func(i, j int) bool {
		return paths[i].RiskScore > paths[j].RiskScore
	})

	return paths, nil
}

// FindPathsToObjective discovers paths toward a specific objective.
func (e *Engine) FindPathsToObjective(ctx context.Context, startID string, obj Objective, maxDepth int) ([]DiscoveredPath, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}

	targetFilter, targetReturn := objectiveToFilter(obj)

	cypher := fmt.Sprintf(`
		MATCH path = allShortestPaths((start:CloudIdentity {id: $startId})-[*1..%d]->(target))
		WHERE %s
		WITH path,
			 length(path) AS pathLen,
			 [n IN nodes(path) | {
				id: n.id,
				labels: labels(n),
				properties: properties(n)
			 }] AS pathNodes,
			 [r IN relationships(path) | {
				type: type(r),
				source: startNode(r).id,
				target: endNode(r).id,
				properties: properties(r)
			 }] AS pathEdges,
			 %s
		RETURN pathNodes, pathEdges, pathLen, targetRisk, targetSensitivity, targetValue
		ORDER BY pathLen ASC
		LIMIT 30
	`, maxDepth, targetFilter, targetReturn)

	res, err := session.Run(ctx, cypher, map[string]any{"startId": startID})
	if err != nil {
		return nil, fmt.Errorf("objective path query failed: %w", err)
	}

	paths := e.parsePaths(ctx, res)

	sort.Slice(paths, func(i, j int) bool {
		return paths[i].RiskScore > paths[j].RiskScore
	})

	return paths, nil
}

// FindPathBetween discovers paths between two specific nodes.
func (e *Engine) FindPathBetween(ctx context.Context, fromID, toID string, maxDepth int) ([]DiscoveredPath, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}

	cypher := fmt.Sprintf(`
		MATCH path = allShortestPaths((a {id: $from})-[*1..%d]->(b {id: $to}))
		WITH path,
			 length(path) AS pathLen,
			 [n IN nodes(path) | {
				id: n.id,
				labels: labels(n),
				properties: properties(n)
			 }] AS pathNodes,
			 [r IN relationships(path) | {
				type: type(r),
				source: startNode(r).id,
				target: endNode(r).id,
				properties: properties(r)
			 }] AS pathEdges,
			 last(nodes(path)) AS target
		RETURN pathNodes, pathEdges, pathLen,
			   coalesce(target.risk_score, 0) AS targetRisk,
			   coalesce(target.sensitivity_score, 0) AS targetSensitivity,
			   coalesce(target.value_score, 0) AS targetValue
		ORDER BY pathLen ASC
		LIMIT 10
	`, maxDepth)

	res, err := session.Run(ctx, cypher, map[string]any{"from": fromID, "to": toID})
	if err != nil {
		return nil, fmt.Errorf("path between query failed: %w", err)
	}

	return e.parsePaths(ctx, res), nil
}

// GenerateDerivedEdges creates precomputed CAN_ESCALATE_TO edges based on IAM permissions.
func (e *Engine) GenerateDerivedEdges(ctx context.Context) (int, error) {
	session := e.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)

	query := `
		MATCH (source:CloudIdentity)-[:HAS_POLICY|ASSUMES_ROLE*1..2]->(p:Policy)
		WHERE p.policy_document CONTAINS 'iam:AttachRolePolicy'
		   OR p.policy_document CONTAINS 'iam:PutRolePolicy'
		   OR p.policy_document CONTAINS 'iam:AttachUserPolicy'
		   OR p.policy_document CONTAINS 'iam:PutUserPolicy'
		   OR p.policy_document CONTAINS 'iam:CreatePolicyVersion'
		   OR p.policy_document CONTAINS '"Action":"*"'
		   OR p.policy_document CONTAINS '"Action": "*"'
		WITH DISTINCT source
		MATCH (target:CloudIdentity)
		WHERE target.risk_score >= 7 AND source <> target
		MERGE (source)-[d:CAN_ESCALATE_TO]->(target)
		SET d.derived = true,
		    d.reason = 'IAM policy modification capability',
		    d.updated_at = timestamp()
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

// parsePaths extracts DiscoveredPath structs from Neo4j query results.
func (e *Engine) parsePaths(ctx context.Context, res neo4j.ResultWithContext) []DiscoveredPath {
	var paths []DiscoveredPath
	pathIndex := 0

	for res.Next(ctx) {
		record := res.Record()
		nodesVal, _ := record.Get("pathNodes")
		edgesVal, _ := record.Get("pathEdges")
		lenVal, _ := record.Get("pathLen")
		riskVal, _ := record.Get("targetRisk")
		sensitivityVal, _ := record.Get("targetSensitivity")
		valueVal, _ := record.Get("targetValue")

		pathLen := toInt(lenVal)
		targetRisk := toFloat(riskVal)
		targetSensitivity := toFloat(sensitivityVal)
		targetValue := toFloat(valueVal)

		path := DiscoveredPath{
			ID:     fmt.Sprintf("path-%d", pathIndex),
			Length: pathLen,
		}
		pathIndex++

		if nodes, ok := nodesVal.([]any); ok {
			for _, n := range nodes {
				if m, ok := n.(map[string]any); ok {
					path.Nodes = append(path.Nodes, m)
				}
			}
		}
		if edges, ok := edgesVal.([]any); ok {
			for _, edge := range edges {
				if m, ok := edge.(map[string]any); ok {
					path.Edges = append(path.Edges, m)
					if props, ok := m["properties"].(map[string]any); ok {
						if tid, ok := props["technique_id"].(string); ok && path.TechniqueID == "" {
							path.TechniqueID = tid
						}
					}
				}
			}
		}

		path.Scoring = computeScore(pathLen, targetRisk, targetSensitivity, targetValue)
		path.RiskScore = path.Scoring.CompositeScore

		paths = append(paths, path)
	}

	return paths
}

// computeScore calculates a multi-factor risk score for a path.
func computeScore(length int, targetRisk, targetSensitivity, targetValue float64) PathScoring {
	stepScore := 10.0 * math.Exp(-0.3*float64(length-1))
	privilegeScore := targetRisk
	sensitivityScore := math.Max(targetSensitivity, targetValue)
	techniqueScore := 5.0

	composite := stepScore*0.25 + privilegeScore*0.30 + sensitivityScore*0.30 + techniqueScore*0.15
	composite = math.Min(10, math.Max(0, composite))

	return PathScoring{
		StepScore:        math.Round(stepScore*100) / 100,
		PrivilegeScore:   math.Round(privilegeScore*100) / 100,
		SensitivityScore: math.Round(sensitivityScore*100) / 100,
		TechniqueScore:   math.Round(techniqueScore*100) / 100,
		CompositeScore:   math.Round(composite*100) / 100,
	}
}

func objectiveToFilter(obj Objective) (string, string) {
	defaultReturn := `coalesce(target.risk_score, 0) AS targetRisk,
			   coalesce(target.sensitivity_score, 0) AS targetSensitivity,
			   coalesce(target.value_score, 0) AS targetValue`

	switch obj.Type {
	case ObjectiveAdminAccess:
		return `(target:CloudIdentity AND (
			target.name CONTAINS 'Admin' OR target.name CONTAINS 'admin' OR target.risk_score >= 9
		))`, defaultReturn
	case ObjectiveSensitiveData:
		return `(target:DataAsset AND target.classification IN ['pii', 'secrets', 'credentials', 'intellectual_property'])`,
			`coalesce(target.risk_score, 0) AS targetRisk,
			   0 AS targetSensitivity,
			   target.value_score AS targetValue`
	case ObjectiveSecretStore:
		return `(target:CloudResource AND target.resource_type = 'secret_store')`,
			`coalesce(target.risk_score, 0) AS targetRisk,
			   target.sensitivity_score AS targetSensitivity,
			   0 AS targetValue`
	case ObjectiveCrossCloud:
		return `(target:CloudIdentity AND target.provider <> start.provider)`, defaultReturn
	case ObjectiveDeployAccess:
		return `(target:CloudResource AND target.resource_type IN ['compute', 'function', 'container'])`,
			`coalesce(target.risk_score, 0) AS targetRisk,
			   target.sensitivity_score AS targetSensitivity,
			   0 AS targetValue`
	default:
		return "true", defaultReturn
	}
}

func toInt(v any) int {
	switch val := v.(type) {
	case int64:
		return int(val)
	case int:
		return val
	case float64:
		return int(val)
	default:
		return 0
	}
}

func toFloat(v any) float64 {
	switch val := v.(type) {
	case float64:
		return val
	case int64:
		return float64(val)
	case int:
		return float64(val)
	default:
		return 0
	}
}
