"""
PathPrivilege - Sample seed data for demo and development.

Generates a realistic AWS IAM graph without needing real credentials.
Run: python -m collectors.seed --backend-url http://localhost:8080
"""

import click
import structlog

from collectors.common.client import BackendClient
from collectors.common.models import (
    GraphNode,
    GraphEdge,
    NodeLabel,
    IdentityType,
    ResourceType,
    RelationshipType,
    CollectorResult,
)

logger = structlog.get_logger()

ACCOUNT_ID = "123456789012"


def generate_seed_data() -> CollectorResult:
    """Generate a sample AWS IAM graph for demo purposes."""
    result = CollectorResult(provider="aws")

    # === Account scope ===
    result.nodes.append(GraphNode(
        id=f"aws:account:{ACCOUNT_ID}",
        label=NodeLabel.CLOUD_SCOPE.value,
        properties={"scope_type": "account", "provider": "aws", "account_id": ACCOUNT_ID, "name": "prod-account"},
    ))

    # === Users ===
    users = [
        ("alice", 2),
        ("bob", 1),
        ("charlie", 3),
        ("dave", 1),
        ("eve", 5),
    ]
    for name, risk in users:
        result.nodes.append(GraphNode(
            id=f"aws:user:{ACCOUNT_ID}:{name}",
            label=NodeLabel.CLOUD_IDENTITY.value,
            properties={
                "name": name,
                "provider": "aws",
                "type": IdentityType.USER.value,
                "account_id": ACCOUNT_ID,
                "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}",
                "risk_score": risk,
            },
        ))

    # === Roles ===
    roles = [
        ("AdminRole", "role", 10),
        ("DeveloperRole", "role", 5),
        ("LambdaExecutionRole", "role", 3),
        ("DataEngineerRole", "role", 6),
        ("ReadOnlyRole", "role", 1),
        ("DeploymentRole", "role", 7),
        ("SecurityAuditRole", "role", 4),
    ]
    for name, rtype, risk in roles:
        result.nodes.append(GraphNode(
            id=f"aws:role:{ACCOUNT_ID}:{name}",
            label=NodeLabel.CLOUD_IDENTITY.value,
            properties={
                "name": name,
                "provider": "aws",
                "type": IdentityType.ROLE.value,
                "account_id": ACCOUNT_ID,
                "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}",
                "risk_score": risk,
            },
        ))

    # === Service principals ===
    services = ["lambda.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com"]
    for svc in services:
        result.nodes.append(GraphNode(
            id=f"aws:service:{svc}",
            label=NodeLabel.CLOUD_IDENTITY.value,
            properties={"name": svc, "provider": "aws", "type": "service", "account_id": ACCOUNT_ID},
        ))

    # === Policies ===
    policies = [
        ("AdministratorAccess", '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'),
        ("IAMFullAccess", '{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}'),
        ("S3ReadOnly", '{"Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":"*"}]}'),
        ("LambdaBasicExecution", '{"Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:PutLogEvents"],"Resource":"*"}]}'),
        ("SecretsManagerRead", '{"Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}'),
        ("IAMPolicyWrite", '{"Statement":[{"Effect":"Allow","Action":["iam:AttachRolePolicy","iam:PutRolePolicy"],"Resource":"*"}]}'),
        ("EC2FullAccess", '{"Statement":[{"Effect":"Allow","Action":"ec2:*","Resource":"*"}]}'),
        ("PassRolePolicy", '{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}'),
        ("STSAssumeRole", '{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}'),
    ]
    for name, doc in policies:
        result.nodes.append(GraphNode(
            id=f"aws:policy:{ACCOUNT_ID}:{name}",
            label=NodeLabel.POLICY.value,
            properties={
                "name": name,
                "provider": "aws",
                "policy_type": "iam_policy",
                "arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}",
                "policy_document": doc,
            },
        ))

    # === Resources ===
    resources = [
        ("customer-data-bucket", ResourceType.STORAGE.value, 9),
        ("application-logs-bucket", ResourceType.STORAGE.value, 3),
        ("terraform-state-bucket", ResourceType.STORAGE.value, 8),
        ("prod-database", ResourceType.DATABASE.value, 9),
        ("staging-database", ResourceType.DATABASE.value, 4),
        ("api-gateway-lambda", ResourceType.FUNCTION.value, 5),
        ("data-pipeline-lambda", ResourceType.FUNCTION.value, 6),
        ("prod-ec2-webserver", ResourceType.COMPUTE.value, 7),
        ("secrets-vault", ResourceType.SECRET_STORE.value, 10),
        ("kms-master-key", ResourceType.SECRET_STORE.value, 10),
    ]
    for name, rtype, sensitivity in resources:
        result.nodes.append(GraphNode(
            id=f"aws:resource:{ACCOUNT_ID}:{name}",
            label=NodeLabel.CLOUD_RESOURCE.value,
            properties={
                "name": name,
                "provider": "aws",
                "resource_type": rtype,
                "account_id": ACCOUNT_ID,
                "sensitivity_score": sensitivity,
            },
        ))

    # === Data Assets ===
    data_assets = [
        ("customer-pii", "pii", 9),
        ("api-keys", "credentials", 10),
        ("source-code", "intellectual_property", 7),
        ("database-credentials", "credentials", 10),
    ]
    for name, classification, value in data_assets:
        result.nodes.append(GraphNode(
            id=f"aws:data:{ACCOUNT_ID}:{name}",
            label=NodeLabel.DATA_ASSET.value,
            properties={"name": name, "classification": classification, "value_score": value},
        ))

    # === Relationships ===

    # User -> Role (ASSUMES_ROLE)
    assume_edges = [
        ("alice", "DeveloperRole"),
        ("alice", "ReadOnlyRole"),
        ("bob", "ReadOnlyRole"),
        ("charlie", "DataEngineerRole"),
        ("dave", "LambdaExecutionRole"),
        ("eve", "SecurityAuditRole"),
    ]
    for user, role in assume_edges:
        result.edges.append(GraphEdge(
            source_id=f"aws:user:{ACCOUNT_ID}:{user}",
            target_id=f"aws:role:{ACCOUNT_ID}:{role}",
            type=RelationshipType.ASSUMES_ROLE.value,
        ))

    # Service -> Role (ASSUMES_ROLE)
    result.edges.append(GraphEdge(
        source_id="aws:service:lambda.amazonaws.com",
        target_id=f"aws:role:{ACCOUNT_ID}:LambdaExecutionRole",
        type=RelationshipType.ASSUMES_ROLE.value,
    ))
    result.edges.append(GraphEdge(
        source_id="aws:service:ec2.amazonaws.com",
        target_id=f"aws:role:{ACCOUNT_ID}:DeploymentRole",
        type=RelationshipType.ASSUMES_ROLE.value,
    ))

    # Identity -> Policy (HAS_POLICY) — the privilege escalation chain
    policy_edges = [
        # Alice (developer) has IAM write — escalation risk!
        ("aws:role:{acct}:DeveloperRole", "IAMPolicyWrite"),
        ("aws:role:{acct}:DeveloperRole", "S3ReadOnly"),
        ("aws:role:{acct}:DeveloperRole", "STSAssumeRole"),
        # Admin role has full access
        ("aws:role:{acct}:AdminRole", "AdministratorAccess"),
        # DataEngineer has secrets access
        ("aws:role:{acct}:DataEngineerRole", "SecretsManagerRead"),
        ("aws:role:{acct}:DataEngineerRole", "S3ReadOnly"),
        # Lambda execution
        ("aws:role:{acct}:LambdaExecutionRole", "LambdaBasicExecution"),
        ("aws:role:{acct}:LambdaExecutionRole", "SecretsManagerRead"),
        # Deployment role — can pass roles and assume others
        ("aws:role:{acct}:DeploymentRole", "PassRolePolicy"),
        ("aws:role:{acct}:DeploymentRole", "EC2FullAccess"),
        ("aws:role:{acct}:DeploymentRole", "STSAssumeRole"),
        # Direct user policies
        ("aws:user:{acct}:eve", "IAMFullAccess"),
        ("aws:user:{acct}:bob", "S3ReadOnly"),
    ]
    for source_template, policy_name in policy_edges:
        source = source_template.replace("{acct}", ACCOUNT_ID)
        result.edges.append(GraphEdge(
            source_id=source,
            target_id=f"aws:policy:{ACCOUNT_ID}:{policy_name}",
            type=RelationshipType.HAS_POLICY.value,
        ))

    # Policy -> Resource (ALLOWS_ACTION)
    action_edges = [
        ("AdministratorAccess", "customer-data-bucket", "*"),
        ("AdministratorAccess", "secrets-vault", "*"),
        ("AdministratorAccess", "prod-database", "*"),
        ("S3ReadOnly", "customer-data-bucket", "s3:GetObject"),
        ("S3ReadOnly", "application-logs-bucket", "s3:GetObject"),
        ("S3ReadOnly", "terraform-state-bucket", "s3:GetObject"),
        ("SecretsManagerRead", "secrets-vault", "secretsmanager:GetSecretValue"),
        ("EC2FullAccess", "prod-ec2-webserver", "ec2:*"),
        ("IAMPolicyWrite", "aws:resource:*:iam", "iam:AttachRolePolicy"),
        ("LambdaBasicExecution", "api-gateway-lambda", "logs:PutLogEvents"),
    ]
    for policy_name, resource_name, action in action_edges:
        if resource_name.startswith("aws:resource:"):
            res_id = resource_name
        else:
            res_id = f"aws:resource:{ACCOUNT_ID}:{resource_name}"
        result.edges.append(GraphEdge(
            source_id=f"aws:policy:{ACCOUNT_ID}:{policy_name}",
            target_id=res_id,
            type=RelationshipType.ALLOWS_ACTION.value,
            properties={"action": action},
        ))

    # Resource -> Data (CONTAINS_DATA)
    data_edges = [
        ("customer-data-bucket", "customer-pii"),
        ("secrets-vault", "api-keys"),
        ("secrets-vault", "database-credentials"),
        ("terraform-state-bucket", "source-code"),
    ]
    for resource, data in data_edges:
        result.edges.append(GraphEdge(
            source_id=f"aws:resource:{ACCOUNT_ID}:{resource}",
            target_id=f"aws:data:{ACCOUNT_ID}:{data}",
            type=RelationshipType.CONTAINS_DATA.value,
        ))

    # === Derived escalation edges ===
    # These represent the privilege escalation paths the analysis engine would discover

    # Alice -> DeveloperRole -> IAMPolicyWrite -> can attach AdminRole policy -> AdminRole
    result.edges.append(GraphEdge(
        source_id=f"aws:user:{ACCOUNT_ID}:alice",
        target_id=f"aws:role:{ACCOUNT_ID}:AdminRole",
        type=RelationshipType.CAN_ESCALATE_TO.value,
        properties={"technique_id": "AWS-PRIV-001", "risk_score": "9", "path_length": "3"},
    ))

    # Eve -> IAMFullAccess -> can create any role/policy -> AdminRole
    result.edges.append(GraphEdge(
        source_id=f"aws:user:{ACCOUNT_ID}:eve",
        target_id=f"aws:role:{ACCOUNT_ID}:AdminRole",
        type=RelationshipType.CAN_ESCALATE_TO.value,
        properties={"technique_id": "AWS-PRIV-001", "risk_score": "10", "path_length": "2"},
    ))

    # DeploymentRole -> PassRole + EC2 -> can launch EC2 with AdminRole
    result.edges.append(GraphEdge(
        source_id=f"aws:role:{ACCOUNT_ID}:DeploymentRole",
        target_id=f"aws:role:{ACCOUNT_ID}:AdminRole",
        type=RelationshipType.CAN_ESCALATE_TO.value,
        properties={"technique_id": "AWS-PRIV-003", "risk_score": "8", "path_length": "2"},
    ))

    logger.info(
        "seed_data_generated",
        nodes=len(result.nodes),
        edges=len(result.edges),
    )
    return result


@click.command()
@click.option("--backend-url", envvar="BACKEND_URL", default="http://localhost:8080")
@click.option("--dry-run", is_flag=True, help="Print stats without pushing to backend")
def main(backend_url: str, dry_run: bool):
    """Seed the PathPrivilege graph with sample AWS IAM data."""
    result = generate_seed_data()

    click.echo(f"Generated {len(result.nodes)} nodes and {len(result.edges)} edges")

    if dry_run:
        click.echo("\nNode breakdown:")
        labels = {}
        for n in result.nodes:
            labels[n.label] = labels.get(n.label, 0) + 1
        for label, count in sorted(labels.items()):
            click.echo(f"  {label}: {count}")

        click.echo("\nEdge breakdown:")
        types = {}
        for e in result.edges:
            types[e.type] = types.get(e.type, 0) + 1
        for etype, count in sorted(types.items()):
            click.echo(f"  {etype}: {count}")
        return

    client = BackendClient(backend_url)
    if not client.health_check():
        click.echo(f"Error: Backend at {backend_url} is not reachable")
        return

    click.echo("Pushing seed data to backend...")
    client.ingest(result.to_ingest_payload())
    click.echo("Seed data ingested successfully!")

    click.echo("\nSample queries to try in the Graph Explorer:")
    click.echo(f"  - aws:user:{ACCOUNT_ID}:alice  (developer with escalation path)")
    click.echo(f"  - aws:user:{ACCOUNT_ID}:eve    (user with IAMFullAccess)")
    click.echo(f"  - aws:role:{ACCOUNT_ID}:AdminRole  (high-value target)")


if __name__ == "__main__":
    main()
