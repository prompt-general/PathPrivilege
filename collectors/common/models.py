"""
PathPrivilege Collector - Common base classes and models.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Provider(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"


class NodeLabel(str, Enum):
    CLOUD_IDENTITY = "CloudIdentity"
    CLOUD_RESOURCE = "CloudResource"
    POLICY = "Policy"
    CLOUD_SCOPE = "CloudScope"
    DATA_ASSET = "DataAsset"


class IdentityType(str, Enum):
    USER = "user"
    ROLE = "role"
    SERVICE_ACCOUNT = "service_account"
    MANAGED_IDENTITY = "managed_identity"


class ResourceType(str, Enum):
    COMPUTE = "compute"
    STORAGE = "storage"
    DATABASE = "database"
    SECRET_STORE = "secret_store"
    FUNCTION = "function"
    CONTAINER = "container"


class RelationshipType(str, Enum):
    # Identity
    ASSUMES_ROLE = "ASSUMES_ROLE"
    MEMBER_OF = "MEMBER_OF"
    FEDERATED_TO = "FEDERATED_TO"
    # Permission
    HAS_POLICY = "HAS_POLICY"
    ALLOWS_ACTION = "ALLOWS_ACTION"
    # Access
    CAN_READ = "CAN_READ"
    CAN_WRITE = "CAN_WRITE"
    CAN_ADMIN = "CAN_ADMIN"
    CAN_DEPLOY = "CAN_DEPLOY"
    # Trust
    TRUSTS = "TRUSTS"
    DELEGATES_TO = "DELEGATES_TO"
    # Data
    CONTAINS_DATA = "CONTAINS_DATA"
    # Derived
    CAN_ESCALATE_TO = "CAN_ESCALATE_TO"
    CAN_PIVOT_TO = "CAN_PIVOT_TO"
    CAN_IMPERSONATE = "CAN_IMPERSONATE"
    CAN_GAIN_ADMIN = "CAN_GAIN_ADMIN"


@dataclass
class GraphNode:
    """A node to be ingested into the PathPrivilege graph."""
    id: str
    label: str
    properties: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "properties": self.properties,
        }


@dataclass
class GraphEdge:
    """An edge to be ingested into the PathPrivilege graph."""
    source_id: str
    target_id: str
    type: str
    properties: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "type": self.type,
            "properties": self.properties,
        }


@dataclass
class CollectorResult:
    """Result of a collection run."""
    provider: str
    nodes: list[GraphNode] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_ingest_payload(self) -> dict:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
        }


class BaseCollector:
    """Base class for cloud collectors."""

    provider: Provider = None

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}

    def collect(self) -> CollectorResult:
        raise NotImplementedError("Subclasses must implement collect()")
