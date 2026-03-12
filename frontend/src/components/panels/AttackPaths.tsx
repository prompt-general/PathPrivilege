import { useState, useEffect, useCallback } from 'react';
import { useGraphStore } from '../../store/graphStore';

const RISK_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#10b981',
};

function riskLevel(score: number): string {
  if (score >= 8) return 'critical';
  if (score >= 6) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

export default function AttackPaths() {
  const { paths, objectives, techniques, pathsLoading, error, findEscalationPaths, findObjectivePaths, findPathBetween, fetchObjectives, fetchTechniques } = useGraphStore();

  const [mode, setMode] = useState<'escalation' | 'objective' | 'between'>('escalation');
  const [startId, setStartId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [maxDepth, setMaxDepth] = useState(6);
  const [objectiveType, setObjectiveType] = useState('admin_access');
  const [expandedPath, setExpandedPath] = useState<string | null>(null);

  useEffect(() => {
    fetchObjectives();
    fetchTechniques();
  }, [fetchObjectives, fetchTechniques]);

  const handleSearch = useCallback(() => {
    if (!startId.trim()) return;
    if (mode === 'escalation') {
      findEscalationPaths(startId.trim(), maxDepth, 0);
    } else if (mode === 'objective') {
      findObjectivePaths(startId.trim(), objectiveType, maxDepth);
    } else if (mode === 'between') {
      if (!targetId.trim()) return;
      findPathBetween(startId.trim(), targetId.trim(), maxDepth);
    }
  }, [mode, startId, targetId, maxDepth, objectiveType, findEscalationPaths, findObjectivePaths, findPathBetween]);

  return (
    <div>
      <h2 style={{ fontSize: 24, fontWeight: 600, marginBottom: 24 }}>Attack Path Discovery</h2>

      {/* Mode selector */}
      <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
        {[
          { key: 'escalation' as const, label: 'Escalation Paths' },
          { key: 'objective' as const, label: 'Objective Planning' },
          { key: 'between' as const, label: 'Path Between Nodes' },
        ].map((m) => (
          <button
            key={m.key}
            onClick={() => setMode(m.key)}
            style={{
              padding: '8px 16px',
              borderRadius: 6,
              fontSize: 13,
              fontWeight: 500,
              background: mode === m.key ? 'var(--accent)' : 'var(--bg-card)',
              color: mode === m.key ? 'white' : 'var(--text-secondary)',
              border: `1px solid ${mode === m.key ? 'var(--accent)' : 'var(--border)'}`,
            }}
          >
            {m.label}
          </button>
        ))}
      </div>

      {/* Search inputs */}
      <div style={{
        background: 'var(--bg-card)',
        border: '1px solid var(--border)',
        borderRadius: 8,
        padding: 20,
        marginBottom: 16,
      }}>
        <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 200 }}>
            <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
              Starting Identity ID
            </label>
            <input
              type="text"
              placeholder="e.g. aws:user:123456789012:alice"
              value={startId}
              onChange={(e) => setStartId(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              style={{ width: '100%' }}
            />
          </div>

          {mode === 'between' && (
            <div style={{ flex: 1, minWidth: 200 }}>
              <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
                Target Node ID
              </label>
              <input
                type="text"
                placeholder="e.g. aws:role:123456789012:AdminRole"
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                style={{ width: '100%' }}
              />
            </div>
          )}

          {mode === 'objective' && (
            <div style={{ minWidth: 200 }}>
              <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
                Objective
              </label>
              <select value={objectiveType} onChange={(e) => setObjectiveType(e.target.value)} style={{ width: '100%' }}>
                {objectives.map((o) => (
                  <option key={o.type} value={o.type}>{o.name}</option>
                ))}
                {objectives.length === 0 && (
                  <>
                    <option value="admin_access">Gain Administrative Access</option>
                    <option value="sensitive_data">Access Sensitive Data</option>
                    <option value="secret_store">Access Secret Stores</option>
                    <option value="cross_cloud">Cross-Cloud Identity Control</option>
                    <option value="deploy_access">Gain Deployment Access</option>
                  </>
                )}
              </select>
            </div>
          )}

          <div>
            <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
              Max Depth
            </label>
            <select value={maxDepth} onChange={(e) => setMaxDepth(Number(e.target.value))}>
              <option value={3}>3</option>
              <option value={6}>6</option>
              <option value={10}>10</option>
            </select>
          </div>

          <button className="btn-primary" onClick={handleSearch} disabled={pathsLoading} style={{ height: 38 }}>
            {pathsLoading ? 'Searching...' : 'Find Paths'}
          </button>
        </div>
      </div>

      {error && (
        <div style={{ color: 'var(--danger)', marginBottom: 16, fontSize: 13 }}>
          Error: {error}
        </div>
      )}

      {/* Results */}
      <div>
        {paths.length > 0 && (
          <div style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 12 }}>
            Found {paths.length} attack path{paths.length !== 1 ? 's' : ''}
          </div>
        )}

        {paths.map((path) => {
          const level = riskLevel(path.risk_score);
          const isExpanded = expandedPath === path.id;
          return (
            <div
              key={path.id}
              style={{
                background: 'var(--bg-card)',
                border: `1px solid ${isExpanded ? RISK_COLORS[level] : 'var(--border)'}`,
                borderRadius: 8,
                marginBottom: 8,
                overflow: 'hidden',
              }}
            >
              {/* Path header */}
              <div
                onClick={() => setExpandedPath(isExpanded ? null : path.id)}
                style={{
                  padding: '14px 20px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 16,
                  cursor: 'pointer',
                }}
              >
                <div style={{
                  width: 40, height: 40, borderRadius: 8,
                  background: RISK_COLORS[level] + '22',
                  color: RISK_COLORS[level],
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  fontWeight: 700, fontSize: 14,
                }}>
                  {path.risk_score.toFixed(1)}
                </div>

                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 600, fontSize: 14 }}>
                    {(path.nodes?.[0]?.properties as Record<string, unknown>)?.name as string || path.nodes?.[0]?.id as string || '?'}
                    <span style={{ color: 'var(--text-secondary)', margin: '0 8px' }}>→</span>
                    {(path.nodes?.[path.nodes.length - 1]?.properties as Record<string, unknown>)?.name as string || path.nodes?.[path.nodes.length - 1]?.id as string || '?'}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>
                    {path.length} step{path.length !== 1 ? 's' : ''}
                    {path.technique_id && ` | Technique: ${path.technique_id}`}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 12, fontSize: 11, color: 'var(--text-secondary)' }}>
                  <span>Step: {path.scoring?.step_score?.toFixed(1)}</span>
                  <span>Priv: {path.scoring?.privilege_score?.toFixed(1)}</span>
                  <span>Sens: {path.scoring?.sensitivity_score?.toFixed(1)}</span>
                </div>

                <div style={{ fontSize: 18, color: 'var(--text-secondary)' }}>
                  {isExpanded ? '▾' : '▸'}
                </div>
              </div>

              {/* Expanded path details */}
              {isExpanded && (
                <div style={{ padding: '0 20px 20px', borderTop: '1px solid var(--border)' }}>
                  <div style={{ paddingTop: 16 }}>
                    {path.nodes?.map((node, i) => (
                      <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                        <div style={{
                          width: 8, height: 8, borderRadius: '50%',
                          background: i === 0 ? 'var(--accent)' : i === (path.nodes?.length ?? 0) - 1 ? RISK_COLORS[level] : 'var(--text-secondary)',
                        }} />
                        <span style={{ fontSize: 13, fontWeight: i === 0 || i === (path.nodes?.length ?? 0) - 1 ? 600 : 400 }}>
                          {(node.properties as Record<string, unknown>)?.name as string || node.id as string}
                        </span>
                        <span style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                          [{(node.labels as string[])?.join(', ')}]
                        </span>
                        {i < (path.edges?.length ?? 0) && (
                          <span style={{ fontSize: 11, color: 'var(--accent)', marginLeft: 8 }}>
                            —{(path.edges?.[i] as Record<string, unknown>)?.type as string}→
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}

        {paths.length === 0 && !pathsLoading && (
          <div style={{
            padding: 40,
            textAlign: 'center',
            color: 'var(--text-secondary)',
            border: '1px dashed var(--border)',
            borderRadius: 8,
            background: 'var(--bg-card)',
          }}>
            Enter a starting identity and click "Find Paths" to discover escalation paths.
          </div>
        )}
      </div>

      {/* Techniques sidebar */}
      {techniques.length > 0 && (
        <div style={{ marginTop: 24 }}>
          <h3 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Technique Knowledge Base ({techniques.length})</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: 8 }}>
            {techniques.map((t) => (
              <div key={t.id} style={{
                background: 'var(--bg-card)',
                border: '1px solid var(--border)',
                borderRadius: 8,
                padding: 14,
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--accent)' }}>{t.id}</span>
                  <span style={{
                    fontSize: 11,
                    padding: '2px 8px',
                    borderRadius: 4,
                    background: RISK_COLORS[riskLevel(t.scoring?.risk_score ?? 0)] + '22',
                    color: RISK_COLORS[riskLevel(t.scoring?.risk_score ?? 0)],
                  }}>
                    Risk: {t.scoring?.risk_score}
                  </span>
                </div>
                <div style={{ fontSize: 13, fontWeight: 500 }}>{t.name}</div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>{t.description}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
