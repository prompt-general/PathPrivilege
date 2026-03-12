export default function AttackPaths() {
  return (
    <div>
      <h2 style={{ fontSize: 24, fontWeight: 600, marginBottom: 24 }}>Attack Paths</h2>
      <div style={{
        background: 'var(--bg-card)',
        border: '1px solid var(--border)',
        borderRadius: 8,
        padding: 24,
      }}>
        <p style={{ color: 'var(--text-secondary)', marginBottom: 16 }}>
          Discover privilege escalation paths from a starting identity to high-value targets.
        </p>
        <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
          <input
            type="text"
            placeholder="Source identity ID"
            style={{ flex: 1 }}
          />
          <input
            type="text"
            placeholder="Target identity ID (optional)"
            style={{ flex: 1 }}
          />
          <select>
            <option value="6">Max Depth: 6</option>
            <option value="3">Max Depth: 3</option>
            <option value="10">Max Depth: 10</option>
          </select>
          <button className="btn-primary">Find Paths</button>
        </div>
        <div style={{
          padding: 40,
          textAlign: 'center',
          color: 'var(--text-secondary)',
          border: '1px dashed var(--border)',
          borderRadius: 8,
        }}>
          Run a collection and populate the graph to discover attack paths.
        </div>
      </div>
    </div>
  );
}
