import { useEffect } from 'react';
import { useGraphStore } from '../../store/graphStore';

export default function Dashboard() {
  const { stats, fetchStats, loading } = useGraphStore();

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  const statCards = [
    { label: 'Cloud Identities', value: stats?.CloudIdentity ?? 0, color: '#3b82f6' },
    { label: 'Cloud Resources', value: stats?.CloudResource ?? 0, color: '#10b981' },
    { label: 'Policies', value: stats?.Policy ?? 0, color: '#f59e0b' },
    { label: 'Scopes', value: stats?.CloudScope ?? 0, color: '#8b5cf6' },
    { label: 'Data Assets', value: stats?.DataAsset ?? 0, color: '#ef4444' },
    { label: 'Relationships', value: stats?.total_relationships ?? 0, color: '#06b6d4' },
  ];

  return (
    <div>
      <h2 style={{ fontSize: 24, fontWeight: 600, marginBottom: 24 }}>Dashboard</h2>

      {loading ? (
        <p style={{ color: 'var(--text-secondary)' }}>Loading graph stats...</p>
      ) : (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
          gap: 16,
        }}>
          {statCards.map((card) => (
            <div key={card.label} style={{
              background: 'var(--bg-card)',
              border: '1px solid var(--border)',
              borderRadius: 8,
              padding: 20,
            }}>
              <div style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 8 }}>
                {card.label}
              </div>
              <div style={{ fontSize: 28, fontWeight: 700, color: card.color }}>
                {typeof card.value === 'number' ? card.value.toLocaleString() : card.value}
              </div>
            </div>
          ))}
        </div>
      )}

      <div style={{
        marginTop: 32,
        background: 'var(--bg-card)',
        border: '1px solid var(--border)',
        borderRadius: 8,
        padding: 24,
      }}>
        <h3 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Quick Actions</h3>
        <div style={{ display: 'flex', gap: 12 }}>
          <button className="btn-primary" onClick={() => fetchStats()}>
            Refresh Stats
          </button>
        </div>
      </div>
    </div>
  );
}
