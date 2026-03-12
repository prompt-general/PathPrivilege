"""
PathPrivilege - Permission Normalizer.

Normalizes cloud-specific permission strings into a unified permission model
so that cross-cloud analysis can use common action names.
"""

from dataclasses import dataclass


@dataclass
class NormalizedPermission:
    """A cloud-agnostic permission."""
    action: str          # e.g. READ_OBJECT, WRITE_OBJECT, ADMIN_IAM
    resource_type: str   # e.g. storage, compute, iam, database
    scope: str           # e.g. full, conditional


# AWS action prefix -> normalized action mapping
AWS_ACTION_MAP: dict[str, str] = {
    # Storage
    "s3:GetObject": "READ_OBJECT",
    "s3:PutObject": "WRITE_OBJECT",
    "s3:DeleteObject": "DELETE_OBJECT",
    "s3:ListBucket": "LIST_STORAGE",
    "s3:GetBucketPolicy": "READ_POLICY",
    "s3:PutBucketPolicy": "WRITE_POLICY",
    # IAM
    "iam:CreateUser": "CREATE_IDENTITY",
    "iam:DeleteUser": "DELETE_IDENTITY",
    "iam:CreateRole": "CREATE_IDENTITY",
    "iam:DeleteRole": "DELETE_IDENTITY",
    "iam:AttachRolePolicy": "ATTACH_POLICY",
    "iam:DetachRolePolicy": "DETACH_POLICY",
    "iam:AttachUserPolicy": "ATTACH_POLICY",
    "iam:DetachUserPolicy": "DETACH_POLICY",
    "iam:PutRolePolicy": "WRITE_INLINE_POLICY",
    "iam:PutUserPolicy": "WRITE_INLINE_POLICY",
    "iam:CreateAccessKey": "CREATE_CREDENTIAL",
    "iam:PassRole": "PASS_ROLE",
    "iam:CreatePolicyVersion": "WRITE_POLICY",
    # STS
    "sts:AssumeRole": "ASSUME_ROLE",
    "sts:AssumeRoleWithSAML": "ASSUME_ROLE",
    "sts:AssumeRoleWithWebIdentity": "ASSUME_ROLE",
    "sts:GetSessionToken": "GET_TOKEN",
    # EC2
    "ec2:RunInstances": "CREATE_COMPUTE",
    "ec2:TerminateInstances": "DELETE_COMPUTE",
    "ec2:DescribeInstances": "READ_COMPUTE",
    # Lambda
    "lambda:InvokeFunction": "INVOKE_FUNCTION",
    "lambda:CreateFunction": "CREATE_FUNCTION",
    "lambda:UpdateFunctionCode": "WRITE_FUNCTION",
    # Secrets
    "secretsmanager:GetSecretValue": "READ_SECRET",
    "secretsmanager:CreateSecret": "WRITE_SECRET",
    "ssm:GetParameter": "READ_SECRET",
    "kms:Decrypt": "DECRYPT",
    "kms:Encrypt": "ENCRYPT",
}

# Azure action -> normalized action mapping
AZURE_ACTION_MAP: dict[str, str] = {
    # Storage
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read": "READ_OBJECT",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write": "WRITE_OBJECT",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete": "DELETE_OBJECT",
    "Microsoft.Storage/storageAccounts/listkeys/action": "READ_CREDENTIAL",
    # IAM / RBAC
    "Microsoft.Authorization/roleAssignments/write": "ATTACH_POLICY",
    "Microsoft.Authorization/roleAssignments/delete": "DETACH_POLICY",
    "Microsoft.Authorization/roleDefinitions/write": "WRITE_POLICY",
    # Compute
    "Microsoft.Compute/virtualMachines/write": "CREATE_COMPUTE",
    "Microsoft.Compute/virtualMachines/delete": "DELETE_COMPUTE",
    "Microsoft.Compute/virtualMachines/read": "READ_COMPUTE",
    # Key Vault
    "Microsoft.KeyVault/vaults/secrets/getSecret/action": "READ_SECRET",
    "Microsoft.KeyVault/vaults/secrets/setSecret/action": "WRITE_SECRET",
}

# GCP permission -> normalized action mapping
GCP_ACTION_MAP: dict[str, str] = {
    # Storage
    "storage.objects.get": "READ_OBJECT",
    "storage.objects.create": "WRITE_OBJECT",
    "storage.objects.delete": "DELETE_OBJECT",
    "storage.buckets.list": "LIST_STORAGE",
    # IAM
    "iam.serviceAccounts.actAs": "PASS_ROLE",
    "iam.serviceAccountKeys.create": "CREATE_CREDENTIAL",
    "iam.roles.create": "WRITE_POLICY",
    "resourcemanager.projects.setIamPolicy": "ATTACH_POLICY",
    "resourcemanager.projects.getIamPolicy": "READ_POLICY",
    # Compute
    "compute.instances.create": "CREATE_COMPUTE",
    "compute.instances.delete": "DELETE_COMPUTE",
    "compute.instances.get": "READ_COMPUTE",
    # Functions
    "cloudfunctions.functions.create": "CREATE_FUNCTION",
    "cloudfunctions.functions.invoke": "INVOKE_FUNCTION",
    # Secrets
    "secretmanager.versions.access": "READ_SECRET",
}

# Normalized action -> resource type classification
ACTION_RESOURCE_TYPE: dict[str, str] = {
    "READ_OBJECT": "storage",
    "WRITE_OBJECT": "storage",
    "DELETE_OBJECT": "storage",
    "LIST_STORAGE": "storage",
    "READ_POLICY": "iam",
    "WRITE_POLICY": "iam",
    "CREATE_IDENTITY": "iam",
    "DELETE_IDENTITY": "iam",
    "ATTACH_POLICY": "iam",
    "DETACH_POLICY": "iam",
    "WRITE_INLINE_POLICY": "iam",
    "CREATE_CREDENTIAL": "iam",
    "READ_CREDENTIAL": "iam",
    "PASS_ROLE": "iam",
    "ASSUME_ROLE": "iam",
    "GET_TOKEN": "iam",
    "CREATE_COMPUTE": "compute",
    "DELETE_COMPUTE": "compute",
    "READ_COMPUTE": "compute",
    "CREATE_FUNCTION": "function",
    "WRITE_FUNCTION": "function",
    "INVOKE_FUNCTION": "function",
    "READ_SECRET": "secret_store",
    "WRITE_SECRET": "secret_store",
    "DECRYPT": "secret_store",
    "ENCRYPT": "secret_store",
}

# High-risk actions that indicate privilege escalation potential
HIGH_RISK_ACTIONS = {
    "ATTACH_POLICY",
    "WRITE_INLINE_POLICY",
    "WRITE_POLICY",
    "CREATE_CREDENTIAL",
    "PASS_ROLE",
    "ASSUME_ROLE",
    "CREATE_IDENTITY",
}


def normalize_action(provider: str, action: str) -> NormalizedPermission | None:
    """Normalize a cloud-specific action to a unified permission."""
    action_maps = {
        "aws": AWS_ACTION_MAP,
        "azure": AZURE_ACTION_MAP,
        "gcp": GCP_ACTION_MAP,
    }

    action_map = action_maps.get(provider, {})

    # Exact match first
    if action in action_map:
        normalized = action_map[action]
        return NormalizedPermission(
            action=normalized,
            resource_type=ACTION_RESOURCE_TYPE.get(normalized, "other"),
            scope="full",
        )

    # Prefix match for AWS wildcard actions (e.g., s3:*)
    if provider == "aws" and action.endswith(":*"):
        service = action.split(":")[0]
        # Map common service wildcards
        service_map = {
            "s3": "ADMIN_STORAGE",
            "iam": "ADMIN_IAM",
            "ec2": "ADMIN_COMPUTE",
            "lambda": "ADMIN_FUNCTION",
            "sts": "ADMIN_IAM",
            "secretsmanager": "ADMIN_SECRET",
            "kms": "ADMIN_SECRET",
        }
        if service in service_map:
            normalized = service_map[service]
            return NormalizedPermission(
                action=normalized,
                resource_type=ACTION_RESOURCE_TYPE.get(normalized, "other"),
                scope="full",
            )

    # Full wildcard
    if action == "*":
        return NormalizedPermission(
            action="ADMIN_ALL",
            resource_type="all",
            scope="full",
        )

    return None


def is_high_risk(action: str) -> bool:
    """Check if a normalized action is high-risk for privilege escalation."""
    return action in HIGH_RISK_ACTIONS


def get_risk_score(normalized_action: str) -> int:
    """Return a risk score (0-10) for a normalized action."""
    risk_scores = {
        "ADMIN_ALL": 10,
        "ADMIN_IAM": 10,
        "ATTACH_POLICY": 9,
        "WRITE_INLINE_POLICY": 9,
        "WRITE_POLICY": 9,
        "CREATE_CREDENTIAL": 8,
        "PASS_ROLE": 8,
        "ASSUME_ROLE": 7,
        "CREATE_IDENTITY": 7,
        "READ_SECRET": 6,
        "ADMIN_COMPUTE": 6,
        "ADMIN_STORAGE": 5,
        "ADMIN_FUNCTION": 5,
        "ADMIN_SECRET": 7,
        "WRITE_SECRET": 5,
        "WRITE_OBJECT": 4,
        "WRITE_FUNCTION": 5,
        "CREATE_COMPUTE": 4,
        "CREATE_FUNCTION": 4,
        "INVOKE_FUNCTION": 3,
        "READ_OBJECT": 2,
        "READ_COMPUTE": 1,
        "LIST_STORAGE": 1,
        "GET_TOKEN": 3,
        "DECRYPT": 5,
        "ENCRYPT": 3,
    }
    return risk_scores.get(normalized_action, 0)
