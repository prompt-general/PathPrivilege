"""
PathPrivilege - Azure Identity & RBAC Collector.

Collects Entra ID users, service principals, managed identities,
role definitions, role assignments, and resource group permissions.
"""

import structlog
from azure.identity import DefaultAzureCredential
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.resource import ResourceManagementClient

from collectors.common.models import (
    BaseCollector,
    CollectorResult,
    GraphNode,
    GraphEdge,
    Provider,
    NodeLabel,
    IdentityType,
    RelationshipType,
)

logger = structlog.get_logger()


class AzureCollector(BaseCollector):
    """Collects Azure identity and RBAC data."""

    provider = Provider.AZURE

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.subscription_id = self.config.get("subscription_id", "")
        self.tenant_id = self.config.get("tenant_id", "")
        self.credential = DefaultAzureCredential()

    def collect(self) -> CollectorResult:
        result = CollectorResult(provider=self.provider.value)

        if not self.subscription_id:
            result.errors.append("subscription_id is required")
            return result

        logger.info("azure_collect_start", subscription_id=self.subscription_id)

        # Subscription scope node
        result.nodes.append(GraphNode(
            id=f"azure:subscription:{self.subscription_id}",
            label=NodeLabel.CLOUD_SCOPE.value,
            properties={
                "scope_type": "subscription",
                "provider": "azure",
                "subscription_id": self.subscription_id,
            },
        ))

        self._collect_role_assignments(result)
        self._collect_resource_groups(result)

        logger.info(
            "azure_collect_complete",
            nodes=len(result.nodes),
            edges=len(result.edges),
            errors=len(result.errors),
        )
        return result

    def _collect_role_assignments(self, result: CollectorResult):
        """Collect RBAC role assignments."""
        try:
            auth_client = AuthorizationManagementClient(
                self.credential, self.subscription_id
            )

            for assignment in auth_client.role_assignments.list_for_subscription():
                principal_id = assignment.principal_id
                principal_type = assignment.principal_type or "unknown"
                role_def_id = assignment.role_definition_id
                scope = assignment.scope

                # Identity node
                identity_type = self._map_principal_type(principal_type)
                identity_id = f"azure:identity:{self.subscription_id}:{principal_id}"
                result.nodes.append(GraphNode(
                    id=identity_id,
                    label=NodeLabel.CLOUD_IDENTITY.value,
                    properties={
                        "name": principal_id,
                        "provider": "azure",
                        "type": identity_type,
                        "account_id": self.subscription_id,
                        "principal_type": principal_type,
                        "risk_score": 0,
                    },
                ))

                # Role definition as policy node
                policy_id = f"azure:role:{role_def_id}"
                result.nodes.append(GraphNode(
                    id=policy_id,
                    label=NodeLabel.POLICY.value,
                    properties={
                        "provider": "azure",
                        "policy_type": "rbac_role",
                        "role_definition_id": role_def_id,
                        "scope": scope,
                    },
                ))

                result.edges.append(GraphEdge(
                    source_id=identity_id,
                    target_id=policy_id,
                    type=RelationshipType.HAS_POLICY.value,
                    properties={"scope": scope},
                ))

        except Exception as e:
            result.errors.append(f"Failed to collect role assignments: {e}")

    def _collect_resource_groups(self, result: CollectorResult):
        """Collect resource groups as CloudScope nodes."""
        try:
            resource_client = ResourceManagementClient(
                self.credential, self.subscription_id
            )
            for rg in resource_client.resource_groups.list():
                rg_id = f"azure:rg:{self.subscription_id}:{rg.name}"
                result.nodes.append(GraphNode(
                    id=rg_id,
                    label=NodeLabel.CLOUD_SCOPE.value,
                    properties={
                        "name": rg.name,
                        "scope_type": "resource_group",
                        "provider": "azure",
                        "location": rg.location,
                    },
                ))
        except Exception as e:
            result.errors.append(f"Failed to collect resource groups: {e}")

    @staticmethod
    def _map_principal_type(principal_type: str) -> str:
        mapping = {
            "User": IdentityType.USER.value,
            "ServicePrincipal": IdentityType.SERVICE_ACCOUNT.value,
            "Group": "group",
            "MSI": IdentityType.MANAGED_IDENTITY.value,
        }
        return mapping.get(principal_type, "unknown")
