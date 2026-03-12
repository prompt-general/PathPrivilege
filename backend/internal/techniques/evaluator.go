package techniques

import (
	"context"
	"fmt"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Evaluator checks technique conditions against the graph and generates derived edges.
type Evaluator struct {
	driver   neo4j.DriverWithContext
	registry *Registry
}

// NewEvaluator creates a technique evaluator.
func NewEvaluator(driver neo4j.DriverWithContext, registry *Registry) *Evaluator {
	return &Evaluator{driver: driver, registry: registry}
}

// EvaluationResult holds the result of evaluating techniques against the graph.
type EvaluationResult struct {
	TechniqueID  string `json:"technique_id"`
	EdgesCreated int    `json:"edges_created"`
	Error        string `json:"error,omitempty"`
}

// EvaluateAll runs all registered techniques against the graph and creates derived edges.
func (ev *Evaluator) EvaluateAll(ctx context.Context) ([]EvaluationResult, error) {
	var results []EvaluationResult

	for _, technique := range ev.registry.All() {
		result := ev.evaluateTechnique(ctx, technique)
		results = append(results, result)
	}

	return results, nil
}

// EvaluateByProvider runs techniques for a specific provider.
func (ev *Evaluator) EvaluateByProvider(ctx context.Context, provider string) ([]EvaluationResult, error) {
	techniques := ev.registry.GetByProvider(provider)
	var results []EvaluationResult

	for _, technique := range techniques {
		result := ev.evaluateTechnique(ctx, technique)
		results = append(results, result)
	}

	return results, nil
}

// EvaluateOne runs a single technique by ID.
func (ev *Evaluator) EvaluateOne(ctx context.Context, techniqueID string) (EvaluationResult, error) {
	technique, ok := ev.registry.Get(techniqueID)
	if !ok {
		return EvaluationResult{TechniqueID: techniqueID, Error: "technique not found"}, fmt.Errorf("technique %s not found", techniqueID)
	}

	return ev.evaluateTechnique(ctx, technique), nil
}

func (ev *Evaluator) evaluateTechnique(ctx context.Context, t *Technique) EvaluationResult {
	result := EvaluationResult{TechniqueID: t.ID}

	session := ev.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)

	// Build technique-specific Cypher query
	query := ev.buildEvaluationQuery(t)

	res, err := session.Run(ctx, query, map[string]any{
		"technique_id":   t.ID,
		"technique_name": t.Name,
		"risk_score":     t.Scoring.RiskScore,
	})
	if err != nil {
		result.Error = err.Error()
		return result
	}

	if res.Next(ctx) {
		val, _ := res.Record().Get("created")
		if count, ok := val.(int64); ok {
			result.EdgesCreated = int(count)
		}
	}

	return result
}

func (ev *Evaluator) buildEvaluationQuery(t *Technique) string {
	if len(t.GraphConditions) == 0 {
		return "RETURN 0 AS created"
	}

	gc := t.GraphConditions[0]
	edgeType := t.ResultingEdge.Type

	// Build the match pattern based on the technique conditions
	var whereClause string

	if tc := gc.TargetConditions; tc != nil {
		if docContains, ok := tc["policy_document_contains"]; ok {
			if actions, ok := docContains.([]any); ok {
				var orClauses []string
				for _, action := range actions {
					if s, ok := action.(string); ok {
						orClauses = append(orClauses, fmt.Sprintf("target.policy_document CONTAINS '%s'", s))
					}
				}
				if len(orClauses) > 0 {
					whereClause = "WHERE (" + joinStrings(orClauses, " OR ") + ")"
				}
			}
		}
		if targetType, ok := tc["type"]; ok {
			if s, ok := targetType.(string); ok {
				if whereClause == "" {
					whereClause = fmt.Sprintf("WHERE target.type = '%s'", s)
				} else {
					whereClause += fmt.Sprintf(" AND target.type = '%s'", s)
				}
			}
		}
	}

	query := fmt.Sprintf(`
		MATCH (source:%s)-[:%s]->(target:%s)
		%s
		WITH source, target
		MATCH (source)-[:ASSUMES_ROLE|MEMBER_OF|HAS_POLICY*0..3]->(escalation_target:CloudIdentity)
		WHERE source <> escalation_target AND escalation_target.risk_score >= 5
		MERGE (source)-[d:%s]->(escalation_target)
		SET d.derived = true,
		    d.technique_id = $technique_id,
		    d.technique_name = $technique_name,
		    d.risk_score = $risk_score,
		    d.updated_at = timestamp()
		RETURN count(d) AS created
	`, gc.SourceLabel, gc.EdgeType, gc.TargetLabel, whereClause, edgeType)

	return query
}

func joinStrings(strs []string, sep string) string {
	if len(strs) == 0 {
		return ""
	}
	result := strs[0]
	for _, s := range strs[1:] {
		result += sep + s
	}
	return result
}
