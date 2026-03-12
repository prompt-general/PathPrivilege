// PathPrivilege - Neo4j Schema Initialization
// This script runs on first container startup to create constraints, indexes,
// and seed the graph data model.

// ============================================
// Uniqueness Constraints
// ============================================
CREATE CONSTRAINT cloud_identity_id IF NOT EXISTS FOR (n:CloudIdentity) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT cloud_resource_id IF NOT EXISTS FOR (n:CloudResource) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT policy_id IF NOT EXISTS FOR (n:Policy) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT cloud_scope_id IF NOT EXISTS FOR (n:CloudScope) REQUIRE n.id IS UNIQUE;
CREATE CONSTRAINT data_asset_id IF NOT EXISTS FOR (n:DataAsset) REQUIRE n.id IS UNIQUE;

// ============================================
// Performance Indexes
// ============================================
CREATE INDEX cloud_identity_provider IF NOT EXISTS FOR (n:CloudIdentity) ON (n.provider);
CREATE INDEX cloud_identity_account IF NOT EXISTS FOR (n:CloudIdentity) ON (n.account_id);
CREATE INDEX cloud_identity_type IF NOT EXISTS FOR (n:CloudIdentity) ON (n.type);
CREATE INDEX cloud_resource_provider IF NOT EXISTS FOR (n:CloudResource) ON (n.provider);
CREATE INDEX cloud_resource_account IF NOT EXISTS FOR (n:CloudResource) ON (n.account_id);
CREATE INDEX cloud_resource_type IF NOT EXISTS FOR (n:CloudResource) ON (n.resource_type);
CREATE INDEX policy_provider IF NOT EXISTS FOR (n:Policy) ON (n.provider);
CREATE INDEX policy_type IF NOT EXISTS FOR (n:Policy) ON (n.policy_type);
CREATE INDEX cloud_scope_provider IF NOT EXISTS FOR (n:CloudScope) ON (n.provider);
CREATE INDEX cloud_scope_type IF NOT EXISTS FOR (n:CloudScope) ON (n.scope_type);
CREATE INDEX data_asset_classification IF NOT EXISTS FOR (n:DataAsset) ON (n.classification);
