package graph

import (
	"context"
	"fmt"
	"strconv"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Neo4jClient wraps the Neo4j driver for graph operations.
type Neo4jClient struct {
	driver neo4j.DriverWithContext
}

// IngestPayload is the request body for the /ingest endpoint.
type IngestPayload struct {
	Nodes []IngestNode `json:"nodes"`
	Edges []IngestEdge `json:"edges"`
}

// IngestNode represents a node to upsert into the graph.
type IngestNode struct {
	ID         string         `json:"id"`
	Label      string         `json:"label"`
	Properties map[string]any `json:"properties"`
}

// IngestEdge represents an edge to upsert into the graph.
type IngestEdge struct {
	SourceID   string         `json:"source_id"`
	TargetID   string         `json:"target_id"`
	Type       string         `json:"type"`
	Properties map[string]any `json:"properties,omitempty"`
}

// IngestResult summarizes the result of an ingest operation.
type IngestResult struct {
	NodesCreated int `json:"nodes_created"`
	EdgesCreated int `json:"edges_created"`
}

// NewNeo4jClient creates a new Neo4j driver connection.
func NewNeo4jClient(uri, username, password string) (*Neo4jClient, error) {
	driver, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(username, password, ""))
	if err != nil {
		return nil, fmt.Errorf("neo4j driver creation failed: %w", err)
	}

	ctx := context.Background()
	if err := driver.VerifyConnectivity(ctx); err != nil {
		return nil, fmt.Errorf("neo4j connectivity check failed: %w", err)
	}

	return &Neo4jClient{driver: driver}, nil
}

// Close shuts down the driver.
func (c *Neo4jClient) Close() {
	c.driver.Close(context.Background())
}

// Driver returns the underlying Neo4j driver for use by other components.
func (c *Neo4jClient) Driver() neo4j.DriverWithContext {
	return c.driver
}

// InitSchema creates constraints and indexes for the graph data model.
func (c *Neo4jClient) InitSchema(ctx context.Context) error {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)

	constraints := []string{
		"CREATE CONSTRAINT cloud_identity_id IF NOT EXISTS FOR (n:CloudIdentity) REQUIRE n.id IS UNIQUE",
		"CREATE CONSTRAINT cloud_resource_id IF NOT EXISTS FOR (n:CloudResource) REQUIRE n.id IS UNIQUE",
		"CREATE CONSTRAINT policy_id IF NOT EXISTS FOR (n:Policy) REQUIRE n.id IS UNIQUE",
		"CREATE CONSTRAINT cloud_scope_id IF NOT EXISTS FOR (n:CloudScope) REQUIRE n.id IS UNIQUE",
		"CREATE CONSTRAINT data_asset_id IF NOT EXISTS FOR (n:DataAsset) REQUIRE n.id IS UNIQUE",
	}

	indexes := []string{
		"CREATE INDEX cloud_identity_provider IF NOT EXISTS FOR (n:CloudIdentity) ON (n.provider)",
		"CREATE INDEX cloud_identity_account IF NOT EXISTS FOR (n:CloudIdentity) ON (n.account_id)",
		"CREATE INDEX cloud_resource_provider IF NOT EXISTS FOR (n:CloudResource) ON (n.provider)",
		"CREATE INDEX cloud_resource_account IF NOT EXISTS FOR (n:CloudResource) ON (n.account_id)",
		"CREATE INDEX cloud_resource_type IF NOT EXISTS FOR (n:CloudResource) ON (n.resource_type)",
		"CREATE INDEX policy_provider IF NOT EXISTS FOR (n:Policy) ON (n.provider)",
		"CREATE INDEX cloud_scope_provider IF NOT EXISTS FOR (n:CloudScope) ON (n.provider)",
	}

	for _, stmt := range append(constraints, indexes...) {
		_, err := session.Run(ctx, stmt, nil)
		if err != nil {
			return fmt.Errorf("schema init failed on %q: %w", stmt, err)
		}
	}

	return nil
}

// IngestData upserts nodes and edges into Neo4j.
func (c *Neo4jClient) IngestData(ctx context.Context, payload *IngestPayload) (*IngestResult, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer session.Close(ctx)

	result := &IngestResult{}

	// Upsert nodes
	for _, node := range payload.Nodes {
		query := fmt.Sprintf("MERGE (n:%s {id: $id}) SET n += $props", node.Label)
		props := node.Properties
		if props == nil {
			props = map[string]any{}
		}
		_, err := session.Run(ctx, query, map[string]any{
			"id":    node.ID,
			"props": props,
		})
		if err != nil {
			return nil, fmt.Errorf("node upsert failed for %s: %w", node.ID, err)
		}
		result.NodesCreated++
	}

	// Upsert edges
	for _, edge := range payload.Edges {
		query := fmt.Sprintf(
			"MATCH (a {id: $src}), (b {id: $tgt}) MERGE (a)-[r:%s]->(b) SET r += $props",
			edge.Type,
		)
		props := edge.Properties
		if props == nil {
			props = map[string]any{}
		}
		_, err := session.Run(ctx, query, map[string]any{
			"src":   edge.SourceID,
			"tgt":   edge.TargetID,
			"props": props,
		})
		if err != nil {
			return nil, fmt.Errorf("edge upsert failed for %s->%s: %w", edge.SourceID, edge.TargetID, err)
		}
		result.EdgesCreated++
	}

	return result, nil
}

// GetNode returns a single node by ID.
func (c *Neo4jClient) GetNode(ctx context.Context, id string) (map[string]any, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	res, err := session.Run(ctx,
		"MATCH (n {id: $id}) RETURN n, labels(n) AS labels",
		map[string]any{"id": id},
	)
	if err != nil {
		return nil, err
	}

	if res.Next(ctx) {
		record := res.Record()
		nodeVal, _ := record.Get("n")
		labelsVal, _ := record.Get("labels")
		node := nodeVal.(neo4j.Node)
		return map[string]any{
			"id":         id,
			"labels":     labelsVal,
			"properties": node.Props,
		}, nil
	}

	return nil, fmt.Errorf("node %s not found", id)
}

// GetNeighbors returns a subgraph of the specified node and its neighbors.
func (c *Neo4jClient) GetNeighbors(ctx context.Context, id, depthStr, limitStr string) (map[string]any, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	depth, _ := strconv.Atoi(depthStr)
	if depth < 1 || depth > 5 {
		depth = 1
	}
	limit, _ := strconv.Atoi(limitStr)
	if limit < 1 || limit > 500 {
		limit = 200
	}

	query := fmt.Sprintf(
		"MATCH (start {id: $id})-[r*1..%d]-(neighbor) RETURN start, r, neighbor LIMIT %d",
		depth, limit,
	)

	res, err := session.Run(ctx, query, map[string]any{"id": id})
	if err != nil {
		return nil, err
	}

	nodes := []map[string]any{}
	edges := []map[string]any{}
	seenNodes := map[string]bool{}

	for res.Next(ctx) {
		record := res.Record()

		neighborVal, _ := record.Get("neighbor")
		neighbor := neighborVal.(neo4j.Node)
		nid, _ := neighbor.Props["id"].(string)

		if !seenNodes[nid] {
			nodes = append(nodes, map[string]any{
				"id":         nid,
				"labels":     neighbor.Labels,
				"properties": neighbor.Props,
			})
			seenNodes[nid] = true
		}

		relsVal, _ := record.Get("r")
		if rels, ok := relsVal.([]any); ok {
			for _, relAny := range rels {
				if rel, ok := relAny.(neo4j.Relationship); ok {
					edges = append(edges, map[string]any{
						"type":       rel.Type,
						"source_id":  rel.StartElementId,
						"target_id":  rel.EndElementId,
						"properties": rel.Props,
					})
				}
			}
		}
	}

	return map[string]any{"nodes": nodes, "edges": edges}, nil
}

// FindPaths finds escalation paths between two nodes.
func (c *Neo4jClient) FindPaths(ctx context.Context, fromID, toID, maxDepthStr string) ([]map[string]any, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	maxDepth, _ := strconv.Atoi(maxDepthStr)
	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}

	query := fmt.Sprintf(
		`MATCH path = shortestPath((a {id: $from})-[*1..%d]->(b {id: $to}))
		 RETURN [n IN nodes(path) | {id: n.id, labels: labels(n), properties: properties(n)}] AS nodes,
		        [r IN relationships(path) | {type: type(r), source: startNode(r).id, target: endNode(r).id, properties: properties(r)}] AS edges`,
		maxDepth,
	)

	res, err := session.Run(ctx, query, map[string]any{"from": fromID, "to": toID})
	if err != nil {
		return nil, err
	}

	var paths []map[string]any
	for res.Next(ctx) {
		record := res.Record()
		nodesVal, _ := record.Get("nodes")
		edgesVal, _ := record.Get("edges")
		paths = append(paths, map[string]any{
			"nodes": nodesVal,
			"edges": edgesVal,
		})
	}

	return paths, nil
}

// GetStats returns node/edge counts for the graph.
func (c *Neo4jClient) GetStats(ctx context.Context) (map[string]any, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	stats := map[string]any{}

	labels := []string{"CloudIdentity", "CloudResource", "Policy", "CloudScope", "DataAsset"}
	for _, label := range labels {
		query := fmt.Sprintf("MATCH (n:%s) RETURN count(n) AS cnt", label)
		res, err := session.Run(ctx, query, nil)
		if err != nil {
			return nil, err
		}
		if res.Next(ctx) {
			val, _ := res.Record().Get("cnt")
			stats[label] = val
		}
	}

	// Total relationships
	res, err := session.Run(ctx, "MATCH ()-[r]->() RETURN count(r) AS cnt", nil)
	if err != nil {
		return nil, err
	}
	if res.Next(ctx) {
		val, _ := res.Record().Get("cnt")
		stats["total_relationships"] = val
	}

	return stats, nil
}
