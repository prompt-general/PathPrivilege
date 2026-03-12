"""
PathPrivilege - Collector CLI entry point.

Runs cloud collectors and pushes data to the backend API.
"""

import os
import sys
import click
import structlog

from collectors.common.client import BackendClient
from collectors.common.models import CollectorResult

logger = structlog.get_logger()


@click.group()
def cli():
    """PathPrivilege Cloud Data Collector."""
    pass


@cli.command()
@click.option("--provider", type=click.Choice(["aws", "azure", "gcp", "all"]), default="all")
@click.option("--backend-url", envvar="BACKEND_URL", default="http://localhost:8080")
@click.option("--dry-run", is_flag=True, help="Collect data but don't push to backend")
def collect(provider: str, backend_url: str, dry_run: bool):
    """Run cloud data collection."""
    client = BackendClient(backend_url)

    if not dry_run:
        if not client.health_check():
            logger.error("backend_unreachable", url=backend_url)
            click.echo(f"Error: Backend at {backend_url} is not reachable")
            sys.exit(1)

    providers = ["aws", "azure", "gcp"] if provider == "all" else [provider]
    total_nodes = 0
    total_edges = 0

    for p in providers:
        click.echo(f"Collecting from {p.upper()}...")
        result = _run_collector(p)

        if result.errors:
            for err in result.errors:
                logger.warning("collection_error", provider=p, error=err)

        click.echo(f"  Nodes: {len(result.nodes)}, Edges: {len(result.edges)}, Errors: {len(result.errors)}")

        if not dry_run and (result.nodes or result.edges):
            click.echo(f"  Pushing to backend...")
            try:
                client.ingest(result.to_ingest_payload())
                click.echo(f"  Ingested successfully")
            except Exception as e:
                click.echo(f"  Ingest failed: {e}")

        total_nodes += len(result.nodes)
        total_edges += len(result.edges)

    click.echo(f"\nTotal: {total_nodes} nodes, {total_edges} edges")


@cli.command()
@click.option("--backend-url", envvar="BACKEND_URL", default="http://localhost:8080")
def status(backend_url: str):
    """Check backend connectivity."""
    client = BackendClient(backend_url)
    if client.health_check():
        click.echo(f"Backend at {backend_url} is healthy")
    else:
        click.echo(f"Backend at {backend_url} is unreachable")
        sys.exit(1)


def _run_collector(provider: str) -> CollectorResult:
    """Create and run the appropriate collector."""
    if provider == "aws":
        from collectors.aws.collector import AWSCollector
        return AWSCollector(config={
            "profile": os.getenv("AWS_PROFILE"),
            "region": os.getenv("AWS_DEFAULT_REGION", "us-east-1"),
        }).collect()
    elif provider == "azure":
        from collectors.azure.collector import AzureCollector
        return AzureCollector(config={
            "subscription_id": os.getenv("AZURE_SUBSCRIPTION_ID", ""),
            "tenant_id": os.getenv("AZURE_TENANT_ID", ""),
        }).collect()
    elif provider == "gcp":
        from collectors.gcp.collector import GCPCollector
        return GCPCollector(config={
            "project_id": os.getenv("GCP_PROJECT_ID", ""),
            "credentials_file": os.getenv("GOOGLE_APPLICATION_CREDENTIALS"),
        }).collect()
    else:
        return CollectorResult(provider=provider, errors=[f"Unknown provider: {provider}"])


if __name__ == "__main__":
    cli()
