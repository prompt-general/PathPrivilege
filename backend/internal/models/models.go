package models

// CloudIdentity represents a cloud IAM identity (user, role, service account, managed identity).
type CloudIdentity struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Provider  string  `json:"provider"`  // aws | azure | gcp
	Type      string  `json:"type"`      // user | role | service_account | managed_identity
	AccountID string  `json:"account_id"`
	RiskScore float64 `json:"risk_score"`
}

// CloudResource represents a cloud resource (compute, storage, database, etc.).
type CloudResource struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Provider         string  `json:"provider"`
	ResourceType     string  `json:"resource_type"` // compute | storage | database | secret_store | function | container
	AccountID        string  `json:"account_id"`
	SensitivityScore float64 `json:"sensitivity_score"`
}

// Policy represents an IAM policy, RBAC role, or IAM binding.
type Policy struct {
	ID             string `json:"id"`
	Provider       string `json:"provider"`
	PolicyType     string `json:"policy_type"` // iam_policy | rbac_role | iam_binding
	PolicyDocument string `json:"policy_document"`
}

// CloudScope represents an organizational boundary (account, project, subscription).
type CloudScope struct {
	ID        string `json:"id"`
	ScopeType string `json:"scope_type"` // account | project | subscription | organization
	Provider  string `json:"provider"`
}

// DataAsset represents a classified data asset.
type DataAsset struct {
	ID             string  `json:"id"`
	Classification string  `json:"classification"` // pii | secrets | intellectual_property | credentials
	ValueScore     float64 `json:"value_score"`
}

// Relationship represents a graph edge between two nodes.
type Relationship struct {
	SourceID string            `json:"source_id"`
	TargetID string            `json:"target_id"`
	Type     string            `json:"type"`
	Props    map[string]string `json:"properties,omitempty"`
}

// GraphNode is a generic wrapper for any node returned from Neo4j.
type GraphNode struct {
	ID         string            `json:"id"`
	Labels     []string          `json:"labels"`
	Properties map[string]any    `json:"properties"`
}

// GraphEdge is a generic wrapper for any relationship returned from Neo4j.
type GraphEdge struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	SourceID   string            `json:"source_id"`
	TargetID   string            `json:"target_id"`
	Properties map[string]any    `json:"properties,omitempty"`
}

// SubGraph represents a portion of the attack graph returned for visualization.
type SubGraph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// AttackPath represents a discovered privilege escalation path.
type AttackPath struct {
	ID        string      `json:"id"`
	Steps     []PathStep  `json:"steps"`
	RiskScore float64     `json:"risk_score"`
	Length    int         `json:"length"`
}

// PathStep represents a single step in an attack path.
type PathStep struct {
	FromNode    GraphNode `json:"from_node"`
	ToNode      GraphNode `json:"to_node"`
	Edge        GraphEdge `json:"edge"`
	TechniqueID string    `json:"technique_id,omitempty"`
	Description string    `json:"description"`
}
