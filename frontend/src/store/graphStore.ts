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

interface GraphStore {
  stats: GraphStats | null;
  subgraph: SubGraph | null;
  selectedNode: Record<string, unknown> | null;
  loading: boolean;
  error: string | null;

  fetchStats: () => Promise<void>;
  fetchNeighbors: (id: string, depth: number, limit: number) => Promise<void>;
  setSelectedNode: (node: Record<string, unknown> | null) => void;
}

export const useGraphStore = create<GraphStore>((set) => ({
  stats: null,
  subgraph: null,
  selectedNode: null,
  loading: false,
  error: null,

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
}));
