"""
PathPrivilege - GCP IAM Collector.

Collects projects, IAM bindings, service accounts,
service account keys, and resource policies.
"""

import structlog
from googleapiclient import discovery
from google.oauth2 import service_account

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


class GCPCollector(BaseCollector):
    """Collects GCP IAM data and converts it to graph nodes/edges."""

    provider = Provider.GCP

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.project_id = self.config.get("project_id", "")
        self.credentials_file = self.config.get("credentials_file")

        if self.credentials_file:
            self.credentials = service_account.Credentials.from_service_account_file(
                self.credentials_file,
                scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"],
            )
        else:
            self.credentials = None

    def collect(self) -> CollectorResult:
        result = CollectorResult(provider=self.provider.value)

        if not self.project_id:
            result.errors.append("project_id is required")
            return result

        logger.info("gcp_collect_start", project_id=self.project_id)

        # Project scope node
        result.nodes.append(GraphNode(
            id=f"gcp:project:{self.project_id}",
            label=NodeLabel.CLOUD_SCOPE.value,
            properties={
                "scope_type": "project",
                "provider": "gcp",
                "project_id": self.project_id,
            },
        ))

        self._collect_iam_bindings(result)
        self._collect_service_accounts(result)

        logger.info(
            "gcp_collect_complete",
            nodes=len(result.nodes),
            edges=len(result.edges),
            errors=len(result.errors),
        )
        return result

    def _collect_iam_bindings(self, result: CollectorResult):
        """Collect project-level IAM bindings."""
        try:
            crm = discovery.build(
                "cloudresourcemanager", "v1", credentials=self.credentials
            )
            policy = crm.projects().getIamPolicy(
                resource=self.project_id, body={}
            ).execute()

            for binding in policy.get("bindings", []):
                role = binding["role"]

                # Role as policy node
                policy_id = f"gcp:role:{role}"
                result.nodes.append(GraphNode(
                    id=policy_id,
                    label=NodeLabel.POLICY.value,
                    properties={
                        "name": role,
                        "provider": "gcp",
                        "policy_type": "iam_binding",
                    },
                ))

                for member in binding.get("members", []):
                    member_type, member_name = self._parse_member(member)
                    member_id = f"gcp:identity:{self.project_id}:{member}"

                    result.nodes.append(GraphNode(
                        id=member_id,
                        label=NodeLabel.CLOUD_IDENTITY.value,
                        properties={
                            "name": member_name,
                            "provider": "gcp",
                            "type": member_type,
                            "account_id": self.project_id,
                            "member_string": member,
                            "risk_score": 0,
                        },
                    ))

                    result.edges.append(GraphEdge(
                        source_id=member_id,
                        target_id=policy_id,
                        type=RelationshipType.HAS_POLICY.value,
                    ))

        except Exception as e:
            result.errors.append(f"Failed to collect IAM bindings: {e}")

    def _collect_service_accounts(self, result: CollectorResult):
        """Collect service accounts and their keys."""
        try:
            iam = discovery.build("iam", "v1", credentials=self.credentials)
            sa_list = iam.projects().serviceAccounts().list(
                name=f"projects/{self.project_id}"
            ).execute()

            for sa in sa_list.get("accounts", []):
                sa_email = sa["email"]
                sa_id = f"gcp:sa:{self.project_id}:{sa_email}"

                result.nodes.append(GraphNode(
                    id=sa_id,
                    label=NodeLabel.CLOUD_IDENTITY.value,
                    properties={
                        "name": sa.get("displayName", sa_email),
                        "provider": "gcp",
                        "type": IdentityType.SERVICE_ACCOUNT.value,
                        "account_id": self.project_id,
                        "email": sa_email,
                        "unique_id": sa.get("uniqueId", ""),
                        "risk_score": 0,
                    },
                ))

                # Collect SA keys
                try:
                    keys = iam.projects().serviceAccounts().keys().list(
                        name=f"projects/{self.project_id}/serviceAccounts/{sa_email}"
                    ).execute()
                    key_count = len(keys.get("keys", []))
                    if key_count > 1:
                        # User-managed keys are a risk indicator
                        result.nodes[-1].properties["user_managed_keys"] = key_count - 1
                except Exception:
                    pass

        except Exception as e:
            result.errors.append(f"Failed to collect service accounts: {e}")

    @staticmethod
    def _parse_member(member: str) -> tuple[str, str]:
        """Parse a GCP member string like 'user:foo@bar.com'."""
        if ":" in member:
            prefix, name = member.split(":", 1)
            type_map = {
                "user": IdentityType.USER.value,
                "serviceAccount": IdentityType.SERVICE_ACCOUNT.value,
                "group": "group",
                "domain": "domain",
            }
            return type_map.get(prefix, "unknown"), name
        return "unknown", member
