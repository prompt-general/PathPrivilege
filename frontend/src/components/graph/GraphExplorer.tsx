import { useEffect, useRef, useCallback, useState } from 'react';
import * as d3 from 'd3';
import { useGraphStore } from '../../store/graphStore';

interface D3Node extends d3.SimulationNodeDatum {
  id: string;
  labels: string[];
  properties: Record<string, unknown>;
}

interface D3Link extends d3.SimulationLinkDatum<D3Node> {
  type: string;
}

const LABEL_COLORS: Record<string, string> = {
  CloudIdentity: '#3b82f6',
  CloudResource: '#10b981',
  Policy: '#f59e0b',
  CloudScope: '#8b5cf6',
  DataAsset: '#ef4444',
};

export default function GraphExplorer() {
  const svgRef = useRef<SVGSVGElement>(null);
  const { subgraph, fetchNeighbors, loading } = useGraphStore();
  const [searchId, setSearchId] = useState('');

  const handleSearch = useCallback(() => {
    if (searchId.trim()) {
      fetchNeighbors(searchId.trim(), 2, 200);
    }
  }, [searchId, fetchNeighbors]);

  useEffect(() => {
    if (!svgRef.current || !subgraph) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const width = svgRef.current.clientWidth;
    const height = svgRef.current.clientHeight;

    const g = svg.append('g');

    // Zoom
    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.1, 4])
      .on('zoom', (event) => g.attr('transform', event.transform));
    svg.call(zoom);

    const nodes: D3Node[] = (subgraph.nodes || []).map((n: Record<string, unknown>) => ({
      id: n.id as string,
      labels: (n.labels || []) as string[],
      properties: (n.properties || {}) as Record<string, unknown>,
    }));

    const nodeIndex = new Map(nodes.map((n) => [n.id, n]));

    const links: D3Link[] = (subgraph.edges || []).filter((e: Record<string, unknown>) =>
      nodeIndex.has(e.source_id as string) && nodeIndex.has(e.target_id as string)
    ).map((e: Record<string, unknown>) => ({
      source: e.source_id as string,
      target: e.target_id as string,
      type: e.type as string,
    }));

    const simulation = d3.forceSimulation<D3Node>(nodes)
      .force('link', d3.forceLink<D3Node, D3Link>(links).id((d) => d.id).distance(120))
      .force('charge', d3.forceManyBody().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2));

    // Edges
    const link = g.append('g')
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke', '#4a5568')
      .attr('stroke-width', 1.5)
      .attr('stroke-opacity', 0.6);

    // Edge labels
    const linkLabel = g.append('g')
      .selectAll('text')
      .data(links)
      .join('text')
      .text((d) => d.type)
      .attr('font-size', 9)
      .attr('fill', '#718096')
      .attr('text-anchor', 'middle');

    // Nodes
    const node = g.append('g')
      .selectAll<SVGCircleElement, D3Node>('circle')
      .data(nodes)
      .join('circle')
      .attr('r', 12)
      .attr('fill', (d) => LABEL_COLORS[d.labels[0]] || '#6b7280')
      .attr('stroke', '#1a202c')
      .attr('stroke-width', 2);

    // Drag behavior (applied separately to avoid D3 type conflicts)
    const drag = d3.drag<SVGCircleElement, D3Node>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    node.call(drag as any);

    // Node labels
    const nodeLabel = g.append('g')
      .selectAll('text')
      .data(nodes)
      .join('text')
      .text((d) => (d.properties.name as string) || d.id)
      .attr('font-size', 10)
      .attr('fill', '#e2e8f0')
      .attr('dx', 16)
      .attr('dy', 4);

    simulation.on('tick', () => {
      link
        .attr('x1', (d) => (d.source as D3Node).x!)
        .attr('y1', (d) => (d.source as D3Node).y!)
        .attr('x2', (d) => (d.target as D3Node).x!)
        .attr('y2', (d) => (d.target as D3Node).y!);

      linkLabel
        .attr('x', (d) => ((d.source as D3Node).x! + (d.target as D3Node).x!) / 2)
        .attr('y', (d) => ((d.source as D3Node).y! + (d.target as D3Node).y!) / 2);

      node
        .attr('cx', (d) => d.x!)
        .attr('cy', (d) => d.y!);

      nodeLabel
        .attr('x', (d) => d.x!)
        .attr('y', (d) => d.y!);
    });

    return () => { simulation.stop(); };
  }, [subgraph]);

  return (
    <div style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      <div style={{ display: 'flex', gap: 12, marginBottom: 16, alignItems: 'center' }}>
        <h2 style={{ fontSize: 24, fontWeight: 600 }}>Graph Explorer</h2>
        <div style={{ flex: 1 }} />
        <input
          type="text"
          placeholder="Search node by ID..."
          value={searchId}
          onChange={(e) => setSearchId(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
          style={{ width: 300 }}
        />
        <button className="btn-primary" onClick={handleSearch} disabled={loading}>
          {loading ? 'Loading...' : 'Explore'}
        </button>
      </div>

      <div style={{
        flex: 1,
        background: 'var(--bg-card)',
        border: '1px solid var(--border)',
        borderRadius: 8,
        overflow: 'hidden',
        position: 'relative',
      }}>
        {!subgraph ? (
          <div style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-secondary)',
          }}>
            Search for a node ID to explore the attack graph
          </div>
        ) : null}
        <svg ref={svgRef} style={{ width: '100%', height: '100%' }} />
      </div>

      <div style={{
        display: 'flex',
        gap: 16,
        marginTop: 8,
        fontSize: 12,
        color: 'var(--text-secondary)',
      }}>
        {Object.entries(LABEL_COLORS).map(([label, color]) => (
          <div key={label} style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
            <div style={{ width: 10, height: 10, borderRadius: '50%', background: color }} />
            {label}
          </div>
        ))}
      </div>
    </div>
  );
}
