"""
PathPrivilege - AWS IAM Collector.

Collects IAM users, roles, policies, trust relationships, instance profiles,
Lambda execution roles, S3 bucket policies, and KMS key policies.
"""

import json
import boto3
import structlog
from botocore.exceptions import ClientError

from collectors.common.models import (
    BaseCollector,
    CollectorResult,
    GraphNode,
    GraphEdge,
    Provider,
    NodeLabel,
    IdentityType,
    ResourceType,
    RelationshipType,
)

logger = structlog.get_logger()


class AWSCollector(BaseCollector):
    """Collects AWS IAM data and converts it to graph nodes/edges."""

    provider = Provider.AWS

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.session = boto3.Session(
            profile_name=self.config.get("profile"),
            region_name=self.config.get("region", "us-east-1"),
        )
        self.iam = self.session.client("iam")
        self.sts = self.session.client("sts")
        self.s3 = self.session.client("s3")
        self.account_id = None

    def collect(self) -> CollectorResult:
        result = CollectorResult(provider=self.provider.value)

        try:
            identity = self.sts.get_caller_identity()
            self.account_id = identity["Account"]
            logger.info("aws_collect_start", account_id=self.account_id)
        except ClientError as e:
            result.errors.append(f"Failed to get caller identity: {e}")
            return result

        # Create account scope node
        result.nodes.append(GraphNode(
            id=f"aws:account:{self.account_id}",
            label=NodeLabel.CLOUD_SCOPE.value,
            properties={
                "scope_type": "account",
                "provider": "aws",
                "account_id": self.account_id,
            },
        ))

        self._collect_users(result)
        self._collect_roles(result)
        self._collect_policies(result)
        self._collect_s3_buckets(result)

        logger.info(
            "aws_collect_complete",
            nodes=len(result.nodes),
            edges=len(result.edges),
            errors=len(result.errors),
        )
        return result

    def _collect_users(self, result: CollectorResult):
        """Collect IAM users and their attached policies."""
        try:
            paginator = self.iam.get_paginator("list_users")
            for page in paginator.paginate():
                for user in page["Users"]:
                    user_id = f"aws:user:{self.account_id}:{user['UserName']}"
                    result.nodes.append(GraphNode(
                        id=user_id,
                        label=NodeLabel.CLOUD_IDENTITY.value,
                        properties={
                            "name": user["UserName"],
                            "provider": "aws",
                            "type": IdentityType.USER.value,
                            "account_id": self.account_id,
                            "arn": user["Arn"],
                            "create_date": user["CreateDate"].isoformat(),
                            "risk_score": 0,
                        },
                    ))

                    # Attached policies
                    self._collect_user_policies(user["UserName"], user_id, result)

                    # Group memberships
                    self._collect_user_groups(user["UserName"], user_id, result)

        except ClientError as e:
            result.errors.append(f"Failed to list users: {e}")

    def _collect_user_policies(self, username: str, user_id: str, result: CollectorResult):
        """Collect policies attached to a user."""
        try:
            attached = self.iam.list_attached_user_policies(UserName=username)
            for pol in attached.get("AttachedPolicies", []):
                policy_id = f"aws:policy:{self.account_id}:{pol['PolicyArn']}"
                result.edges.append(GraphEdge(
                    source_id=user_id,
                    target_id=policy_id,
                    type=RelationshipType.HAS_POLICY.value,
                ))
        except ClientError as e:
            result.errors.append(f"Failed to list policies for user {username}: {e}")

    def _collect_user_groups(self, username: str, user_id: str, result: CollectorResult):
        """Collect group memberships for a user."""
        try:
            groups = self.iam.list_groups_for_user(UserName=username)
            for group in groups.get("Groups", []):
                group_id = f"aws:group:{self.account_id}:{group['GroupName']}"
                result.nodes.append(GraphNode(
                    id=group_id,
                    label=NodeLabel.CLOUD_IDENTITY.value,
                    properties={
                        "name": group["GroupName"],
                        "provider": "aws",
                        "type": "group",
                        "account_id": self.account_id,
                        "arn": group["Arn"],
                    },
                ))
                result.edges.append(GraphEdge(
                    source_id=user_id,
                    target_id=group_id,
                    type=RelationshipType.MEMBER_OF.value,
                ))
        except ClientError as e:
            result.errors.append(f"Failed to list groups for user {username}: {e}")

    def _collect_roles(self, result: CollectorResult):
        """Collect IAM roles and trust relationships."""
        try:
            paginator = self.iam.get_paginator("list_roles")
            for page in paginator.paginate():
                for role in page["Roles"]:
                    role_id = f"aws:role:{self.account_id}:{role['RoleName']}"
                    result.nodes.append(GraphNode(
                        id=role_id,
                        label=NodeLabel.CLOUD_IDENTITY.value,
                        properties={
                            "name": role["RoleName"],
                            "provider": "aws",
                            "type": IdentityType.ROLE.value,
                            "account_id": self.account_id,
                            "arn": role["Arn"],
                            "risk_score": 0,
                        },
                    ))

                    # Parse trust policy for ASSUMES_ROLE edges
                    self._parse_trust_policy(role, role_id, result)

                    # Attached policies
                    self._collect_role_policies(role["RoleName"], role_id, result)

        except ClientError as e:
            result.errors.append(f"Failed to list roles: {e}")

    def _parse_trust_policy(self, role: dict, role_id: str, result: CollectorResult):
        """Parse a role's trust policy to create ASSUMES_ROLE edges."""
        trust_doc = role.get("AssumeRolePolicyDocument", {})
        if isinstance(trust_doc, str):
            trust_doc = json.loads(trust_doc)

        for stmt in trust_doc.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal", {})

            # AWS principal ARNs
            aws_principals = principal.get("AWS", [])
            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]

            for arn in aws_principals:
                source_id = f"aws:principal:{arn}"
                result.edges.append(GraphEdge(
                    source_id=source_id,
                    target_id=role_id,
                    type=RelationshipType.ASSUMES_ROLE.value,
                    properties={"trust_policy": True},
                ))

            # Service principals
            services = principal.get("Service", [])
            if isinstance(services, str):
                services = [services]
            for svc in services:
                svc_id = f"aws:service:{svc}"
                result.nodes.append(GraphNode(
                    id=svc_id,
                    label=NodeLabel.CLOUD_IDENTITY.value,
                    properties={
                        "name": svc,
                        "provider": "aws",
                        "type": "service",
                        "account_id": self.account_id,
                    },
                ))
                result.edges.append(GraphEdge(
                    source_id=svc_id,
                    target_id=role_id,
                    type=RelationshipType.ASSUMES_ROLE.value,
                ))

            # Federated principals
            federated = principal.get("Federated", [])
            if isinstance(federated, str):
                federated = [federated]
            for fed in federated:
                fed_id = f"aws:federated:{fed}"
                result.nodes.append(GraphNode(
                    id=fed_id,
                    label=NodeLabel.CLOUD_IDENTITY.value,
                    properties={
                        "name": fed,
                        "provider": "aws",
                        "type": "federated",
                        "account_id": self.account_id,
                    },
                ))
                result.edges.append(GraphEdge(
                    source_id=fed_id,
                    target_id=role_id,
                    type=RelationshipType.FEDERATED_TO.value,
                ))

    def _collect_role_policies(self, role_name: str, role_id: str, result: CollectorResult):
        """Collect policies attached to a role."""
        try:
            attached = self.iam.list_attached_role_policies(RoleName=role_name)
            for pol in attached.get("AttachedPolicies", []):
                policy_id = f"aws:policy:{self.account_id}:{pol['PolicyArn']}"
                result.edges.append(GraphEdge(
                    source_id=role_id,
                    target_id=policy_id,
                    type=RelationshipType.HAS_POLICY.value,
                ))
        except ClientError as e:
            result.errors.append(f"Failed to list policies for role {role_name}: {e}")

    def _collect_policies(self, result: CollectorResult):
        """Collect IAM policy documents and their permission grants."""
        try:
            paginator = self.iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                for policy in page["Policies"]:
                    policy_id = f"aws:policy:{self.account_id}:{policy['Arn']}"

                    # Get policy document
                    doc = ""
                    try:
                        version = self.iam.get_policy_version(
                            PolicyArn=policy["Arn"],
                            VersionId=policy["DefaultVersionId"],
                        )
                        doc = json.dumps(version["PolicyVersion"]["Document"])
                    except ClientError:
                        pass

                    result.nodes.append(GraphNode(
                        id=policy_id,
                        label=NodeLabel.POLICY.value,
                        properties={
                            "name": policy["PolicyName"],
                            "provider": "aws",
                            "policy_type": "iam_policy",
                            "arn": policy["Arn"],
                            "policy_document": doc,
                        },
                    ))

                    # Parse actions to create ALLOWS_ACTION edges
                    if doc:
                        self._parse_policy_actions(policy_id, doc, result)

        except ClientError as e:
            result.errors.append(f"Failed to list policies: {e}")

    def _parse_policy_actions(self, policy_id: str, doc_str: str, result: CollectorResult):
        """Parse policy document to create ALLOWS_ACTION edges."""
        try:
            doc = json.loads(doc_str) if isinstance(doc_str, str) else doc_str
        except json.JSONDecodeError:
            return

        for stmt in doc.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue

            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]

            for resource_arn in resources:
                resource_id = f"aws:resource:{resource_arn}"
                result.nodes.append(GraphNode(
                    id=resource_id,
                    label=NodeLabel.CLOUD_RESOURCE.value,
                    properties={
                        "name": resource_arn,
                        "provider": "aws",
                        "resource_type": self._classify_resource(resource_arn),
                        "account_id": self.account_id,
                        "arn": resource_arn,
                    },
                ))
                for action in actions:
                    result.edges.append(GraphEdge(
                        source_id=policy_id,
                        target_id=resource_id,
                        type=RelationshipType.ALLOWS_ACTION.value,
                        properties={"action": action},
                    ))

    def _collect_s3_buckets(self, result: CollectorResult):
        """Collect S3 buckets as cloud resources."""
        try:
            buckets = self.s3.list_buckets()
            for bucket in buckets.get("Buckets", []):
                bucket_id = f"aws:s3:{self.account_id}:{bucket['Name']}"
                result.nodes.append(GraphNode(
                    id=bucket_id,
                    label=NodeLabel.CLOUD_RESOURCE.value,
                    properties={
                        "name": bucket["Name"],
                        "provider": "aws",
                        "resource_type": ResourceType.STORAGE.value,
                        "account_id": self.account_id,
                    },
                ))
        except ClientError as e:
            result.errors.append(f"Failed to list S3 buckets: {e}")

    @staticmethod
    def _classify_resource(arn: str) -> str:
        """Classify a resource ARN into a resource type."""
        if "s3" in arn:
            return ResourceType.STORAGE.value
        if "lambda" in arn:
            return ResourceType.FUNCTION.value
        if "ec2" in arn or "ecs" in arn:
            return ResourceType.COMPUTE.value
        if "rds" in arn or "dynamodb" in arn:
            return ResourceType.DATABASE.value
        if "secretsmanager" in arn or "kms" in arn or "ssm" in arn:
            return ResourceType.SECRET_STORE.value
        return "other"
