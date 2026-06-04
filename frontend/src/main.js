import { NetworkGraph } from './graph.js';
import { api } from './api.js';

let graph;
let policies = [];
let ws;
let vmCounter = 0;

function generateUUID() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

function generateIP() {
  vmCounter++;
  return `192.168.1.${10 + vmCounter}`;
}

function showToast(message, type = 'success') {
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  document.body.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100%)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

function formatTime(isoString) {
  const date = new Date(isoString);
  return date.toLocaleTimeString('zh-CN', { hour12: false });
}

function updateStats(stats) {
  document.getElementById('stat-total').textContent = stats.total_packets?.toLocaleString() || '0';
  document.getElementById('stat-allowed').textContent = stats.allowed_packets?.toLocaleString() || '0';
  document.getElementById('stat-denied').textContent = stats.denied_packets?.toLocaleString() || '0';
  document.getElementById('stat-bytes').textContent = formatBytes(stats.bytes_total || 0);
}

function updateNodeSelects() {
  const nodes = graph.getNodes();
  const sourceSelect = document.getElementById('policy-source');
  const destSelect = document.getElementById('policy-dest');

  const options = nodes.map(n =>
    `<option value="${n.id}">${n.name} (${n.ip_address})</option>`
  ).join('');

  sourceSelect.innerHTML = options;
  destSelect.innerHTML = options;
}

function updatePolicyList() {
  const list = document.getElementById('policy-list');
  list.innerHTML = policies.map((policy, idx) => {
    const sourceNode = graph.getNodes().find(n => n.id === policy.source.node_id);
    const destNode = graph.getNodes().find(n => n.id === policy.destination.node_id);
    const sourceName = sourceNode ? sourceNode.name : policy.source.ip_address || '任意';
    const destName = destNode ? destNode.name : policy.destination.ip_address || '任意';

    return `
      <div class="policy-item ${policy.action.toLowerCase()}">
        <div class="policy-info">
          <div class="policy-rule">
            <strong>${sourceName}</strong> → <strong>${destName}</strong>
          </div>
          <div class="policy-meta">
            ${policy.protocol} ${policy.port ? ':' + policy.port : ''} · ${policy.action === 'Allow' ? '允许' : '拒绝'}
          </div>
        </div>
        <button class="policy-delete" data-idx="${idx}">×</button>
      </div>
    `;
  }).join('');

  list.querySelectorAll('.policy-delete').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const idx = parseInt(e.target.dataset.idx);
      policies.splice(idx, 1);
      updatePolicyList();
    });
  });
}

function addEventLog(event) {
  const container = document.getElementById('event-log-content');
  const entry = document.createElement('div');
  entry.className = 'event-entry';

  let type, info;
  if (event.Allowed) {
    type = 'allowed';
    info = event.Allowed;
  } else if (event.Denied) {
    type = 'denied';
    info = event.Denied;
  } else {
    type = 'captured';
    info = event.Captured;
  }

  const sourceName = info.source_node_id
    ? graph.getNodes().find(n => n.id === info.source_node_id)?.name || info.source_ip
    : info.source_ip;
  const destName = info.dest_node_id
    ? graph.getNodes().find(n => n.id === info.dest_node_id)?.name || info.dest_ip
    : info.dest_ip;

  const portStr = info.dest_port ? `:${info.dest_port}` : '';

  entry.innerHTML = `
    <span class="event-time">${formatTime(info.timestamp)}</span>
    <span class="event-type ${type}">${type === 'allowed' ? '允许' : type === 'denied' ? '拒绝' : '捕获'}</span>
    <span class="event-details">
      <strong>${sourceName}</strong> → <strong>${destName}</strong>${portStr}
      <span style="color:#64748b">(${info.protocol}, ${formatBytes(info.payload_size)})</span>
    </span>
  `;

  container.insertBefore(entry, container.firstChild);

  while (container.children.length > 100) {
    container.removeChild(container.lastChild);
  }

  if (info.source_node_id && info.dest_node_id) {
    graph.highlightPath(info.source_node_id, info.dest_node_id, type === 'allowed');
  }
}

async function loadAuditLogs() {
  try {
    const logs = await api.getAuditLogs();
    updateAuditLogDisplay(logs);
  } catch (err) {
    console.error('Failed to load audit logs:', err);
  }
}

function updateAuditLogDisplay(logs) {
  const container = document.getElementById('audit-log-content');

  if (logs.length === 0) {
    container.innerHTML = '<div class="audit-empty">暂无审计日志</div>';
    return;
  }

  const table = document.createElement('table');
  table.className = 'audit-table';
  table.innerHTML = `
    <thead>
      <tr>
        <th>时间</th>
        <th>动作</th>
        <th>源节点</th>
        <th>目标节点</th>
        <th>协议</th>
        <th>端口</th>
        <th>大小</th>
        <th>策略</th>
      </tr>
    </thead>
    <tbody>
      ${logs.map(log => `
        <tr class="audit-row ${log.action.toLowerCase()}">
          <td>${formatTime(log.timestamp)}</td>
          <td><span class="action-badge ${log.action.toLowerCase()}">${log.action === 'ALLOWED' ? '允许' : log.action === 'DENIED' ? '拒绝' : '捕获'}</span></td>
          <td>${log.source_node_name || log.source_ip}</td>
          <td>${log.dest_node_name || log.dest_ip}</td>
          <td>${log.protocol}</td>
          <td>${log.dest_port || '-'}</td>
          <td>${formatBytes(log.payload_size)}</td>
          <td>${log.policy_name || '-'}</td>
        </tr>
      `).join('')}
    </tbody>
  `;

  container.innerHTML = '';
  container.appendChild(table);
}

async function loadEbpfStatus() {
  try {
    const status = await api.getEbpfStatus();
    updateEbpfStatusDisplay(status);
  } catch (err) {
    console.error('Failed to load eBPF status:', err);
  }
}

function updateEbpfStatusDisplay(status) {
  const container = document.getElementById('ebpf-status');

  let html = '<div class="ebpf-status-items">';

  html += `
    <div class="ebpf-status-item">
      <span class="status-label">Linux 支持:</span>
      <span class="status-value ${status.supported ? 'success' : 'warning'}">
        ${status.supported ? '✓ 支持' : '✗ 不支持'}
      </span>
    </div>
  `;

  html += `
    <div class="ebpf-status-item">
      <span class="status-label">eBPF 模式:</span>
      <span class="status-value ${status.enabled ? 'success' : 'info'}">
        ${status.enabled ? '✓ 已启用' : '模拟模式'}
      </span>
    </div>
  `;

  if (!status.supported) {
    html += '<div class="status-note">eBPF 需要在 Linux 系统上运行</div>';
  }

  html += '</div>';
  container.innerHTML = html;
}

function addNode(nodeType) {
  const typeNames = {
    VirtualMachine: '虚拟机',
    Router: '路由器',
    Firewall: '防火墙',
    LoadBalancer: '负载均衡',
  };

  const typeColors = {
    VirtualMachine: '#667eea',
    Router: '#f59e0b',
    Firewall: '#ef4444',
    LoadBalancer: '#10b981',
  };

  const id = generateUUID();
  const name = `${typeNames[nodeType]}-${String(vmCounter + 1).padStart(2, '0')}`;
  const ip = generateIP();

  const node = {
    id,
    name,
    ip_address: ip,
    node_type: nodeType,
    position: {
      x: (Math.random() - 0.5) * 40,
      y: (Math.random() - 0.5) * 20,
      z: (Math.random() - 0.5) * 40,
    },
    color: typeColors[nodeType],
  };

  const nodes = graph.getNodes();
  const edges = graph.getEdges();

  if (nodes.length > 0) {
    const randomNode = nodes[Math.floor(Math.random() * nodes.length)];
    edges.push({
      id: generateUUID(),
      source: randomNode.id,
      target: id,
      policy_id: null,
      label: null,
      bandwidth: 1000,
    });
  }

  graph.setData([...nodes, node], edges);
  updateNodeSelects();
  updateAttackNodeSelectors();
  api.addNode(node).catch(err => console.error('Failed to add node:', err));
}

function deleteSelectedNode() {
  const selectedId = graph.getSelectedNode();
  if (!selectedId) {
    showToast('请先选择一个节点', 'error');
    return;
  }

  const nodes = graph.getNodes().filter(n => n.id !== selectedId);
  const edges = graph.getEdges().filter(e => e.source !== selectedId && e.target !== selectedId);

  graph.setData(nodes, edges);
  updateNodeSelects();
  updateAttackNodeSelectors();
  policies = policies.filter(p =>
    p.source.node_id !== selectedId && p.destination.node_id !== selectedId
  );
  updatePolicyList();

  api.deleteNode(selectedId).catch(err => console.error('Failed to delete node:', err));
  showToast('节点已删除');
}

function addPolicy() {
  const sourceId = document.getElementById('policy-source').value;
  const destId = document.getElementById('policy-dest').value;
  const protocol = document.getElementById('policy-protocol').value;
  const portInput = document.getElementById('policy-port').value;
  const action = document.getElementById('policy-action').value;

  if (sourceId === destId) {
    showToast('源节点和目标节点不能相同', 'error');
    return;
  }

  const sourceNode = graph.getNodes().find(n => n.id === sourceId);
  const destNode = graph.getNodes().find(n => n.id === destId);

  if (!sourceNode || !destNode) {
    showToast('请选择有效的节点', 'error');
    return;
  }

  const now = new Date().toISOString();
  const policy = {
    id: generateUUID(),
    name: `策略-${policies.length + 1}`,
    description: null,
    source: {
      ip_address: sourceNode.ip_address,
      cidr: null,
      node_id: sourceId,
    },
    destination: {
      ip_address: destNode.ip_address,
      cidr: null,
      node_id: destId,
    },
    protocol: protocol.toUpperCase(),
    port: portInput ? parseInt(portInput) : null,
    action: action === 'allow' ? 'Allow' : 'Deny',
    enabled: true,
    created_at: now,
    updated_at: now,
  };

  policies.push(policy);
  updatePolicyList();

  const edges = graph.getEdges();
  const existingEdge = edges.find(e =>
    (e.source === sourceId && e.target === destId) ||
    (e.source === destId && e.target === sourceId)
  );

  if (!existingEdge) {
    edges.push({
      id: generateUUID(),
      source: sourceId,
      target: destId,
      policy_id: policy.id,
      label: policy.name,
      bandwidth: 1000,
    });
    graph.setData(graph.getNodes(), edges);
  }

  showToast('策略已添加');
}

async function applyPolicies() {
  const topology = {
    nodes: graph.getNodes().map(n => ({
      id: n.id,
      name: n.name,
      ip_address: n.ip_address,
      node_type: n.node_type,
      position: { x: n.x, y: n.y, z: n.z },
      color: n.color,
    })),
    edges: graph.getEdges(),
  };

  try {
    const response = await api.applyPolicies({ topology, policies });
    if (response.success) {
      showToast(`✅ 已成功应用 ${response.loaded_policies} 条策略`);
    } else {
      showToast(`❌ ${response.message}`, 'error');
    }
  } catch (err) {
    showToast(`应用失败: ${err.message}`, 'error');
  }
}

async function exportRuleset() {
  try {
    const ruleset = await api.getRuleset();
    const blob = new Blob([JSON.stringify(ruleset, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ruleset-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('规则集已导出');
  } catch (err) {
    showToast(`导出失败: ${err.message}`, 'error');
  }
}

async function resetStats() {
  try {
    await api.resetStats();
    updateStats({});
    document.getElementById('event-log-content').innerHTML = '';
    showToast('统计已重置');
  } catch (err) {
    showToast(`重置失败: ${err.message}`, 'error');
  }
}

function connectWebSocket() {
  ws = api.connectWebSocket();
  const statusDot = document.querySelector('.status-dot');
  const statusText = document.getElementById('status-text');

  ws.onopen = () => {
    statusDot.className = 'status-dot connected';
    statusText.textContent = '已连接';
    console.log('WebSocket connected');
  };

  ws.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data);
      addEventLog(data);
      updateStatsDisplay();
    } catch (e) {
      console.error('Failed to parse WebSocket message:', e);
    }
  };

  ws.onclose = () => {
    statusDot.className = 'status-dot disconnected';
    statusText.textContent = '断开连接';
    console.log('WebSocket disconnected, reconnecting...');
    setTimeout(connectWebSocket, 3000);
  };

  ws.onerror = (error) => {
    console.error('WebSocket error:', error);
    statusDot.className = 'status-dot disconnected';
    statusText.textContent = '连接错误';
  };
}

async function updateStatsDisplay() {
  try {
    const stats = await api.getStats();
    updateStats(stats);
  } catch (e) {
    console.error('Failed to update stats:', e);
  }
}

async function loadInitialData() {
  try {
    const topology = await api.getTopology();
    const loadedPolicies = await api.getPolicies();
    const stats = await api.getStats();
    const events = await api.getEvents(50);

    if (topology && topology.nodes) {
      graph.setData(topology.nodes, topology.edges || []);
      updateNodeSelects();
      setTimeout(updateAttackNodeSelectors, 100);
    } else {
      createDefaultTopology();
      setTimeout(updateAttackNodeSelectors, 100);
    }

    if (Array.isArray(loadedPolicies) && loadedPolicies.length > 0) {
      policies = loadedPolicies;
      updatePolicyList();
    }

    updateStats(stats);

    events.reverse().forEach(event => addEventLog(event));
  } catch (err) {
    console.error('Failed to load initial data:', err);
    createDefaultTopology();
  }
}

function createDefaultTopology() {
  const defaultNodes = [
    {
      id: generateUUID(),
      name: 'Web-Server-01',
      ip_address: '192.168.1.10',
      node_type: 'VirtualMachine',
      position: { x: -20, y: 0, z: -10 },
      color: '#667eea',
    },
    {
      id: generateUUID(),
      name: 'Web-Server-02',
      ip_address: '192.168.1.11',
      node_type: 'VirtualMachine',
      position: { x: -20, y: 0, z: 10 },
      color: '#667eea',
    },
    {
      id: generateUUID(),
      name: 'Load-Balancer',
      ip_address: '192.168.1.20',
      node_type: 'LoadBalancer',
      position: { x: 0, y: 0, z: 0 },
      color: '#10b981',
    },
    {
      id: generateUUID(),
      name: 'Firewall',
      ip_address: '192.168.1.30',
      node_type: 'Firewall',
      position: { x: 20, y: 0, z: 0 },
      color: '#ef4444',
    },
    {
      id: generateUUID(),
      name: 'Database',
      ip_address: '192.168.1.40',
      node_type: 'VirtualMachine',
      position: { x: 35, y: 0, z: 0 },
      color: '#667eea',
    },
    {
      id: generateUUID(),
      name: 'Router-01',
      ip_address: '192.168.1.1',
      node_type: 'Router',
      position: { x: 0, y: 0, z: 25 },
      color: '#f59e0b',
    },
  ];

  vmCounter = 5;

  const defaultEdges = [
    { id: generateUUID(), source: defaultNodes[0].id, target: defaultNodes[2].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[1].id, target: defaultNodes[2].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[2].id, target: defaultNodes[3].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[3].id, target: defaultNodes[4].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[0].id, target: defaultNodes[5].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[1].id, target: defaultNodes[5].id, policy_id: null, label: null, bandwidth: 1000 },
    { id: generateUUID(), source: defaultNodes[4].id, target: defaultNodes[5].id, policy_id: null, label: null, bandwidth: 1000 },
  ];

  graph.setData(defaultNodes, defaultEdges);
  updateNodeSelects();

  const now = new Date().toISOString();
  policies = [
    {
      id: generateUUID(),
      name: 'HTTP 访问',
      description: '允许负载均衡器访问 Web 服务器',
      source: { ip_address: '192.168.1.20', cidr: null, node_id: defaultNodes[2].id },
      destination: { ip_address: '192.168.1.10', cidr: null, node_id: defaultNodes[0].id },
      protocol: 'TCP',
      port: 80,
      action: 'Allow',
      enabled: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: generateUUID(),
      name: 'HTTPS 访问',
      description: '允许负载均衡器访问 Web 服务器 HTTPS',
      source: { ip_address: '192.168.1.20', cidr: null, node_id: defaultNodes[2].id },
      destination: { ip_address: '192.168.1.11', cidr: null, node_id: defaultNodes[1].id },
      protocol: 'TCP',
      port: 443,
      action: 'Allow',
      enabled: true,
      created_at: now,
      updated_at: now,
    },
    {
      id: generateUUID(),
      name: '禁止 SSH',
      description: '禁止从外部直接 SSH 访问数据库',
      source: { ip_address: null, cidr: '0.0.0.0/0', node_id: null },
      destination: { ip_address: '192.168.1.40', cidr: null, node_id: defaultNodes[4].id },
      protocol: 'TCP',
      port: 22,
      action: 'Deny',
      enabled: true,
      created_at: now,
      updated_at: now,
    },
  ];
  updatePolicyList();
}

let attackWs = null;

function connectAttackWebSocket() {
  if (attackWs) {
    attackWs.close();
  }

  try {
    attackWs = api.connectAttackWebSocket();

    attackWs.onopen = () => {
      console.log('Attack WebSocket connected');
    };

    attackWs.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        handleAttackEvent(data);
      } catch (e) {
        console.error('Failed to parse attack event:', e);
      }
    };

    attackWs.onclose = () => {
      console.log('Attack WebSocket disconnected');
      setTimeout(connectAttackWebSocket, 3000);
    };

    attackWs.onerror = (err) => {
      console.error('Attack WebSocket error:', err);
    };
  } catch (e) {
    console.error('Failed to connect attack WebSocket:', e);
  }
}

function handleAttackEvent(event) {
  if (event.blocked) {
    graph.highlightAttackPath(event.source_node_id, event.dest_node_id);
  }
}

function updateAttackNodeSelectors() {
  const nodes = graph.getNodes();
  const sourceSelect = document.getElementById('attack-source');
  const targetSelect = document.getElementById('attack-target');

  if (!nodes || nodes.length === 0) return;

  const options = nodes.map(n => `<option value="${n.id}">${n.name} (${n.ip_address})</option>`).join('');

  if (sourceSelect) {
    sourceSelect.innerHTML = options;
  }
  if (targetSelect) {
    targetSelect.innerHTML = options;
    if (nodes.length > 1) {
      targetSelect.selectedIndex = 1;
    }
  }
}

async function loadAttackState() {
  try {
    const state = await api.getAttackState();
    updateAttackStateDisplay(state);
  } catch (err) {
    console.error('Failed to load attack state:', err);
  }
}

function updateAttackStateDisplay(state) {
  document.getElementById('attack-sent').textContent = state.packets_sent.toLocaleString();
  document.getElementById('attack-blocked').textContent = state.packets_blocked.toLocaleString();
  document.getElementById('attack-allowed').textContent = state.packets_allowed.toLocaleString();

  const isRunning = state.status === 'Running';
  document.getElementById('btn-start-attack').disabled = isRunning;
  document.getElementById('btn-stop-attack').disabled = !isRunning;

  if (isRunning) {
    document.getElementById('btn-start-attack').textContent = '⚔️ 攻击中...';
  } else {
    document.getElementById('btn-start-attack').textContent = '🚀 开始攻击';
  }

  if (state.status === 'Error' && state.error_message) {
    showToast(state.error_message, 'error');
  }
}

async function startAttack() {
  const attackType = document.getElementById('attack-type').value;
  const sourceNodeId = document.getElementById('attack-source').value;
  const targetNodeId = document.getElementById('attack-target').value;
  const targetPort = parseInt(document.getElementById('attack-port').value) || null;
  const portStart = parseInt(document.getElementById('attack-port-start').value) || null;
  const portEnd = parseInt(document.getElementById('attack-port-end').value) || null;
  const pps = parseInt(document.getElementById('attack-pps').value) || 100;
  const duration = parseInt(document.getElementById('attack-duration').value) || 30;

  const nodes = graph.getNodes();
  const targetNode = nodes.find(n => n.id === targetNodeId);

  if (!targetNode) {
    showToast('请选择目标节点', 'error');
    return;
  }

  if (sourceNodeId === targetNodeId) {
    showToast('源节点和目标节点不能相同', 'error');
    return;
  }

  const config = {
    attack_type: attackType,
    source_node_id: sourceNodeId,
    target_node_id: targetNodeId,
    target_ip: targetNode.ip_address,
    packets_per_second: pps,
    duration_seconds: duration,
    target_port: targetPort,
    port_range: portStart && portEnd ? [portStart, portEnd] : null,
  };

  try {
    const state = await api.startAttack(config);
    updateAttackStateDisplay(state);
    showToast('攻击已启动', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function stopAttack() {
  try {
    const state = await api.stopAttack();
    updateAttackStateDisplay(state);
    showToast('攻击已停止', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function init() {
  const container = document.querySelector('.canvas-container');

  const onNodeSelect = (nodeId) => {
    if (nodeId) {
      const node = graph.getNodes().find(n => n.id === nodeId);
      if (node) {
        console.log('Selected node:', node.name);
      }
    }
  };

  const onNodeMove = (nodeId, position) => {
    api.updateNodePosition(nodeId, position).catch(err =>
      console.error('Failed to update node position:', err)
    );
  };

  graph = new NetworkGraph(container, onNodeSelect, onNodeMove);

  document.getElementById('btn-add-vm').addEventListener('click', () => addNode('VirtualMachine'));
  document.getElementById('btn-add-router').addEventListener('click', () => addNode('Router'));
  document.getElementById('btn-add-fw').addEventListener('click', () => addNode('Firewall'));
  document.getElementById('btn-delete-node').addEventListener('click', deleteSelectedNode);
  document.getElementById('btn-add-policy').addEventListener('click', addPolicy);
  document.getElementById('btn-apply').addEventListener('click', applyPolicies);
  document.getElementById('btn-reset').addEventListener('click', resetStats);
  document.getElementById('btn-export').addEventListener('click', exportRuleset);
  document.getElementById('btn-clear-log').addEventListener('click', () => {
    document.getElementById('event-log-content').innerHTML = '';
  });
  document.getElementById('btn-refresh-audit').addEventListener('click', loadAuditLogs);
  document.getElementById('btn-start-attack').addEventListener('click', startAttack);
  document.getElementById('btn-stop-attack').addEventListener('click', stopAttack);

  loadInitialData();
  connectWebSocket();
  connectAttackWebSocket();
  loadEbpfStatus();
  loadAttackState();
  updateAttackNodeSelectors();

  setInterval(updateStatsDisplay, 2000);
  setInterval(loadAuditLogs, 5000);
  setInterval(loadAttackState, 1000);
}

document.addEventListener('DOMContentLoaded', init);
