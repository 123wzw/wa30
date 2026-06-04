const API_BASE = '/api';

async function request(url, options = {}) {
  const response = await fetch(`${API_BASE}${url}`, {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...options,
  });

  if (!response.ok) {
    const error = await response.text();
    throw new Error(`HTTP ${response.status}: ${error}`);
  }

  if (response.status === 204) {
    return null;
  }

  return response.json();
}

export const api = {
  health: () => request('/health'),

  getTopology: () => request('/topology'),
  setTopology: (topology) => request('/topology', {
    method: 'POST',
    body: JSON.stringify(topology),
  }),

  getPolicies: () => request('/policies'),
  setPolicies: (policies) => request('/policies', {
    method: 'POST',
    body: JSON.stringify(policies),
  }),

  applyPolicies: (requestData) => request('/apply', {
    method: 'POST',
    body: JSON.stringify(requestData),
  }),

  getEvents: (limit = 100) => request(`/events?limit=${limit}`),

  getStats: () => request('/stats'),
  resetStats: () => request('/stats', { method: 'POST' }),

  getRuleset: () => request('/ruleset'),

  addNode: (node) => request('/nodes', {
    method: 'POST',
    body: JSON.stringify(node),
  }),

  deleteNode: (nodeId) => request('/nodes', {
    method: 'DELETE',
    body: JSON.stringify(nodeId),
  }),

  addEdge: (edge) => request('/edges', {
    method: 'POST',
    body: JSON.stringify(edge),
  }),

  deleteEdge: (edgeId) => request('/edges', {
    method: 'DELETE',
    body: JSON.stringify(edgeId),
  }),

  updateNodePosition: (nodeId, position) => request('/nodes/position', {
    method: 'POST',
    body: JSON.stringify({ node_id: nodeId, position }),
  }),

  getAuditLogs: () => request('/audit'),

  getEbpfStatus: () => request('/ebpf/status'),

  getAttackTypes: () => request('/attack/types'),

  getAttackState: () => request('/attack/state'),

  startAttack: (config) => request('/attack/start', {
    method: 'POST',
    body: JSON.stringify(config),
  }),

  stopAttack: () => request('/attack/stop', {
    method: 'POST',
  }),

  getComplexityReport: () => request('/complexity'),

  connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    return new WebSocket(`${protocol}//${host}/api/ws`);
  },

  connectAttackWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    return new WebSocket(`${protocol}//${host}/api/attack/ws`);
  },
};
