"""
PathPrivilege - API client for pushing collected data to the backend.
"""

import requests
import structlog

logger = structlog.get_logger()


class BackendClient:
    """Client for the PathPrivilege backend API."""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()

    def health_check(self) -> bool:
        try:
            resp = self.session.get(f"{self.base_url}/health", timeout=5)
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def ingest(self, payload: dict) -> dict:
        """Push nodes and edges to the backend ingest endpoint."""
        resp = self.session.post(
            f"{self.base_url}/api/v1/graph/ingest",
            json=payload,
            timeout=60,
        )
        resp.raise_for_status()
        result = resp.json()
        logger.info(
            "ingest_complete",
            nodes_created=result.get("result", {}).get("nodes_created", 0),
            edges_created=result.get("result", {}).get("edges_created", 0),
        )
        return result
