import { create } from 'zustand';

const API_BASE = import.meta.env.VITE_API_URL || '';

interface GraphStats {
  CloudIdentity: number;
  CloudResource: number;
  Policy: number;
  CloudScope: number;
  DataAsset: number;
  total_relationships: number;
}

interface SubGraph {
  nodes: Record<string, unknown>[];
  edges: Record<string, unknown>[];
}

interface PathScoring {
  step_score: number;
  privilege_score: number;
  sensitivity_score: number;
  technique_score: number;
  composite_score: number;
}

interface DiscoveredPath {
  id: string;
  nodes: Record<string, unknown>[];
  edges: Record<string, unknown>[];
  length: number;
  risk_score: number;
  scoring: PathScoring;
  technique_id?: string;
}

interface Objective {
  type: string;
  name: string;
  description: string;
}

interface TechniqueDef {
  id: string;
  name: string;
  provider: string;
  description: string;
  scoring: { risk_score: number; privilege_gained: string; description: string };
}

interface GraphStore {
  stats: GraphStats | null;
  subgraph: SubGraph | null;
  selectedNode: Record<string, unknown> | null;
  loading: boolean;
  error: string | null;

  // Phase 2
  paths: DiscoveredPath[];
  objectives: Objective[];
  techniques: TechniqueDef[];
  pathsLoading: boolean;

  fetchStats: () => Promise<void>;
  fetchNeighbors: (id: string, depth: number, limit: number) => Promise<void>;
  setSelectedNode: (node: Record<string, unknown> | null) => void;

  // Phase 2
  findEscalationPaths: (startId: string, maxDepth: number, minRisk: number) => Promise<void>;
  findObjectivePaths: (startId: string, objectiveType: string, maxDepth: number) => Promise<void>;
  findPathBetween: (from: string, to: string, maxDepth: number) => Promise<void>;
  fetchObjectives: () => Promise<void>;
  fetchTechniques: (provider?: string) => Promise<void>;
  generateDerivedEdges: () => Promise<number>;
  evaluateTechniques: (provider?: string) => Promise<void>;
}

export const useGraphStore = create<GraphStore>((set) => ({
  stats: null,
  subgraph: null,
  selectedNode: null,
  loading: false,
  error: null,
  paths: [],
  objectives: [],
  techniques: [],
  pathsLoading: false,

  fetchStats: async () => {
    set({ loading: true, error: null });
    try {
      const res = await fetch(`${API_BASE}/api/v1/graph/stats`);
      if (!res.ok) throw new Error(`Stats failed: ${res.status}`);
      const data = await res.json();
      set({ stats: data, loading: false });
    } catch (e) {
      set({ error: (e as Error).message, loading: false });
    }
  },

  fetchNeighbors: async (id: string, depth = 1, limit = 200) => {
    set({ loading: true, error: null });
    try {
      const res = await fetch(`${API_BASE}/api/v1/graph/neighbors/${encodeURIComponent(id)}?depth=${depth}&limit=${limit}`);
      if (!res.ok) throw new Error(`Neighbors failed: ${res.status}`);
      const data = await res.json();
      set({ subgraph: data, loading: false });
    } catch (e) {
      set({ error: (e as Error).message, loading: false });
    }
  },

  setSelectedNode: (node) => set({ selectedNode: node }),

  findEscalationPaths: async (startId: string, maxDepth = 6, minRisk = 0) => {
    set({ pathsLoading: true, error: null });
    try {
      const res = await fetch(`${API_BASE}/api/v1/paths/escalation?start_id=${encodeURIComponent(startId)}&max_depth=${maxDepth}&min_risk=${minRisk}`);
      if (!res.ok) throw new Error(`Escalation paths failed: ${res.status}`);
      const data = await res.json();
      set({ paths: data.paths || [], pathsLoading: false });
    } catch (e) {
      set({ error: (e as Error).message, pathsLoading: false });
    }
  },

  findObjectivePaths: async (startId: string, objectiveType: string, maxDepth = 6) => {
    set({ pathsLoading: true, error: null });
    try {
      const res = await fetch(`${API_BASE}/api/v1/paths/objective`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ start_id: startId, objective: { type: objectiveType }, max_depth: maxDepth }),
      });
      if (!res.ok) throw new Error(`Objective paths failed: ${res.status}`);
      const data = await res.json();
      set({ paths: data.paths || [], pathsLoading: false });
    } catch (e) {
      set({ error: (e as Error).message, pathsLoading: false });
    }
  },

  findPathBetween: async (from: string, to: string, maxDepth = 6) => {
    set({ pathsLoading: true, error: null });
    try {
      const res = await fetch(`${API_BASE}/api/v1/paths/between?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&max_depth=${maxDepth}`);
      if (!res.ok) throw new Error(`Path between failed: ${res.status}`);
      const data = await res.json();
      set({ paths: data.paths || [], pathsLoading: false });
    } catch (e) {
      set({ error: (e as Error).message, pathsLoading: false });
    }
  },

  fetchObjectives: async () => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/objectives`);
      if (!res.ok) return;
      const data = await res.json();
      set({ objectives: data.objectives || [] });
    } catch { /* silent */ }
  },

  fetchTechniques: async (provider?: string) => {
    try {
      const url = provider ? `${API_BASE}/api/v1/techniques?provider=${provider}` : `${API_BASE}/api/v1/techniques`;
      const res = await fetch(url);
      if (!res.ok) return;
      const data = await res.json();
      set({ techniques: data.techniques || [] });
    } catch { /* silent */ }
  },

  generateDerivedEdges: async () => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/paths/derived`, { method: 'POST' });
      if (!res.ok) return 0;
      const data = await res.json();
      return data.edges_created || 0;
    } catch { return 0; }
  },

  evaluateTechniques: async (provider?: string) => {
    try {
      const url = provider ? `${API_BASE}/api/v1/techniques/evaluate?provider=${provider}` : `${API_BASE}/api/v1/techniques/evaluate`;
      await fetch(url, { method: 'POST' });
    } catch { /* silent */ }
  },
}));
