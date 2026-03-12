package techniques

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Technique represents a privilege escalation technique definition.
type Technique struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name" json:"name"`
	Provider    string   `yaml:"provider" json:"provider"`
	Description string   `yaml:"description" json:"description"`

	GraphConditions []GraphCondition `yaml:"graph_conditions" json:"graph_conditions"`
	ResultingEdge   ResultingEdge    `yaml:"resulting_edge" json:"resulting_edge"`
	Scoring         Scoring          `yaml:"scoring" json:"scoring"`
}

// GraphCondition defines what graph pattern must exist for this technique to apply.
type GraphCondition struct {
	SourceLabel      string            `yaml:"source_label" json:"source_label"`
	EdgeType         string            `yaml:"edge_type" json:"edge_type"`
	TargetLabel      string            `yaml:"target_label" json:"target_label"`
	TargetConditions map[string]any    `yaml:"target_conditions" json:"target_conditions,omitempty"`
}

// ResultingEdge defines the derived edge created when a technique condition is met.
type ResultingEdge struct {
	Type       string            `yaml:"type" json:"type"`
	Properties map[string]string `yaml:"properties" json:"properties"`
}

// Scoring defines the risk profile for a technique.
type Scoring struct {
	RiskScore       int    `yaml:"risk_score" json:"risk_score"`
	PrivilegeGained string `yaml:"privilege_gained" json:"privilege_gained"`
	Description     string `yaml:"description" json:"description"`
}

// Registry holds all loaded techniques indexed by ID and provider.
type Registry struct {
	techniques    map[string]*Technique
	byProvider    map[string][]*Technique
}

// NewRegistry creates an empty technique registry.
func NewRegistry() *Registry {
	return &Registry{
		techniques: make(map[string]*Technique),
		byProvider: make(map[string][]*Technique),
	}
}

// LoadFromDirectory loads all technique YAML files from a directory tree.
func (r *Registry) LoadFromDirectory(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		technique, err := loadTechniqueFile(path)
		if err != nil {
			return fmt.Errorf("failed to load technique %s: %w", path, err)
		}

		r.Register(technique)
		return nil
	})
}

// Register adds a technique to the registry.
func (r *Registry) Register(t *Technique) {
	r.techniques[t.ID] = t
	r.byProvider[t.Provider] = append(r.byProvider[t.Provider], t)
}

// Get returns a technique by ID.
func (r *Registry) Get(id string) (*Technique, bool) {
	t, ok := r.techniques[id]
	return t, ok
}

// GetByProvider returns all techniques for a given cloud provider.
func (r *Registry) GetByProvider(provider string) []*Technique {
	return r.byProvider[provider]
}

// All returns all registered techniques.
func (r *Registry) All() []*Technique {
	result := make([]*Technique, 0, len(r.techniques))
	for _, t := range r.techniques {
		result = append(result, t)
	}
	return result
}

// Count returns the total number of registered techniques.
func (r *Registry) Count() int {
	return len(r.techniques)
}

// GenerateCypherCondition converts a technique's graph conditions into a Cypher WHERE clause.
func (t *Technique) GenerateCypherCondition() string {
	if len(t.GraphConditions) == 0 {
		return "true"
	}

	var conditions []string
	for _, gc := range t.GraphConditions {
		cond := fmt.Sprintf("(source:%s)-[:%s]->(target:%s)", gc.SourceLabel, gc.EdgeType, gc.TargetLabel)

		// Add target property conditions
		if tc := gc.TargetConditions; tc != nil {
			if docContains, ok := tc["policy_document_contains"]; ok {
				if actions, ok := docContains.([]any); ok {
					for _, action := range actions {
						if s, ok := action.(string); ok {
							conditions = append(conditions,
								fmt.Sprintf("EXISTS { %s WHERE target.policy_document CONTAINS '%s' }", cond, s))
						}
					}
				}
			} else {
				conditions = append(conditions, fmt.Sprintf("EXISTS { %s }", cond))
			}
		} else {
			conditions = append(conditions, fmt.Sprintf("EXISTS { %s }", cond))
		}
	}

	return strings.Join(conditions, " AND ")
}

func loadTechniqueFile(path string) (*Technique, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var t Technique
	if err := yaml.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("YAML parse error: %w", err)
	}

	if t.ID == "" {
		return nil, fmt.Errorf("technique missing 'id' field")
	}
	if t.Provider == "" {
		return nil, fmt.Errorf("technique %s missing 'provider' field", t.ID)
	}

	return &t, nil
}
