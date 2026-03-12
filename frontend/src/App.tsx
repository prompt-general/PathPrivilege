import { Routes, Route } from 'react-router-dom';
import Layout from './components/layout/Layout';
import Dashboard from './components/panels/Dashboard';
import GraphExplorer from './components/graph/GraphExplorer';
import AttackPaths from './components/panels/AttackPaths';

function App() {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="graph" element={<GraphExplorer />} />
        <Route path="paths" element={<AttackPaths />} />
      </Route>
    </Routes>
  );
}

export default App;
