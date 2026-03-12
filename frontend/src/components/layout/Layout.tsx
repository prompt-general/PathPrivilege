import { Outlet, NavLink } from 'react-router-dom';

export default function Layout() {
  return (
    <div style={{ display: 'flex', height: '100vh' }}>
      <nav style={{
        width: 220,
        background: 'var(--bg-secondary)',
        borderRight: '1px solid var(--border)',
        display: 'flex',
        flexDirection: 'column',
        padding: '16px 0',
      }}>
        <div style={{
          padding: '0 20px 20px',
          borderBottom: '1px solid var(--border)',
          marginBottom: 8,
        }}>
          <h1 style={{ fontSize: 18, fontWeight: 700, color: 'var(--accent)' }}>
            PathPrivilege
          </h1>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
            Cloud Attack Graph Platform
          </span>
        </div>

        <NavItem to="/" label="Dashboard" />
        <NavItem to="/graph" label="Graph Explorer" />
        <NavItem to="/paths" label="Attack Paths" />
      </nav>

      <main style={{ flex: 1, overflow: 'auto', padding: 24 }}>
        <Outlet />
      </main>
    </div>
  );
}

function NavItem({ to, label }: { to: string; label: string }) {
  return (
    <NavLink
      to={to}
      end={to === '/'}
      style={({ isActive }) => ({
        display: 'block',
        padding: '10px 20px',
        fontSize: 14,
        color: isActive ? 'var(--accent)' : 'var(--text-secondary)',
        background: isActive ? 'rgba(59,130,246,0.1)' : 'transparent',
        borderLeft: isActive ? '3px solid var(--accent)' : '3px solid transparent',
        textDecoration: 'none',
        transition: 'all 0.15s',
      })}
    >
      {label}
    </NavLink>
  );
}
