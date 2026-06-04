import * as THREE from 'three';
import * as d3 from 'd3-force';

const NODE_COLORS = {
  VirtualMachine: 0x667eea,
  Container: 0x8b5cf6,
  Router: 0xf59e0b,
  Firewall: 0xef4444,
  LoadBalancer: 0x10b981,
};

const LOD_LEVELS = {
  CLOSE: 30,
  MEDIUM: 60,
  FAR: 100,
};

const LARGE_DATASET_THRESHOLD = 50;

export class NetworkGraph {
  constructor(container, onNodeSelect, onNodeMove) {
    this.container = container;
    this.onNodeSelect = onNodeSelect;
    this.onNodeMove = onNodeMove;

    this.nodes = [];
    this.edges = [];
    this.packetAnimations = [];

    this.selectedNode = null;
    this.dragging = false;
    this.dragTarget = null;

    this.frameCount = 0;
    this.isLargeDataset = false;

    this.init();
  }

  init() {
    const width = this.container.clientWidth;
    const height = this.container.clientHeight;

    this.scene = new THREE.Scene();
    this.scene.fog = new THREE.Fog(0x0a0e17, 50, 300);

    this.camera = new THREE.PerspectiveCamera(60, width / height, 0.1, 1000);
    this.camera.position.set(0, 30, 50);
    this.camera.lookAt(0, 0, 0);

    this.renderer = new THREE.WebGLRenderer({
      canvas: this.container.querySelector('#graph-canvas'),
      antialias: false,
      alpha: true,
      powerPreference: 'high-performance',
    });
    this.renderer.setSize(width, height);
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.5));
    this.renderer.setClearColor(0x000000, 0);

    const ambientLight = new THREE.AmbientLight(0xffffff, 0.4);
    this.scene.add(ambientLight);

    const directionalLight = new THREE.DirectionalLight(0xffffff, 0.8);
    directionalLight.position.set(10, 20, 10);
    this.scene.add(directionalLight);

    const pointLight = new THREE.PointLight(0x667eea, 0.5);
    pointLight.position.set(-10, 10, 10);
    this.scene.add(pointLight);

    this.createGrid();

    this.raycaster = new THREE.Raycaster();
    this.mouse = new THREE.Vector2();

    this.simulation = d3.forceSimulation()
      .force('link', d3.forceLink().id(d => d.id).distance(15).strength(0.3))
      .force('charge', d3.forceManyBody().strength(-150))
      .force('center', d3.forceCenter(0, 0))
      .force('collision', d3.forceCollide().radius(6))
      .alphaDecay(0.02)
      .on('tick', () => this.onForceTick());

    this.setupControls();
    this.setupEventListeners();

    this.sharedGeometries = this.createSharedGeometries();
    this.sharedMaterials = this.createSharedMaterials();

    this.nodeInstancedMesh = null;
    this.edgeInstancedMesh = null;
    this.labelSprites = new Map();
    this.nodeDataArray = [];

    this.animate();
  }

  createSharedGeometries() {
    return {
      nodeHigh: new THREE.IcosahedronGeometry(1.5, 2),
      nodeMedium: new THREE.IcosahedronGeometry(1.5, 1),
      nodeLow: new THREE.OctahedronGeometry(1.2, 0),
      edge: new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(1, 1, 1),
      ]),
    };
  }

  createSharedMaterials() {
    const materials = {};
    for (const [type, color] of Object.entries(NODE_COLORS)) {
      materials[type] = new THREE.MeshPhongMaterial({
        color,
        emissive: color,
        emissiveIntensity: 0.2,
        shininess: 80,
      });
    }
    materials.default = new THREE.MeshPhongMaterial({
      color: 0x667eea,
      emissive: 0x667eea,
      emissiveIntensity: 0.2,
      shininess: 80,
    });
    materials.edge = new THREE.LineBasicMaterial({
      color: 0x3a4158,
      transparent: true,
      opacity: 0.5,
    });
    return materials;
  }

  createGrid() {
    const gridHelper = new THREE.GridHelper(100, 50, 0x1a1f35, 0x151a28);
    gridHelper.position.y = -10;
    this.scene.add(gridHelper);
  }

  setupControls() {
    this.controls = {
      isDragging: false,
      previousMouse: { x: 0, y: 0 },
      rotation: { x: 0, y: 0 },
      targetRotation: { x: 0, y: 0 },
      zoom: 50,
      targetZoom: 50,
    };
  }

  setupEventListeners() {
    const canvas = this.renderer.domElement;

    canvas.addEventListener('mousedown', (e) => this.onMouseDown(e));
    canvas.addEventListener('mousemove', (e) => this.onMouseMove(e));
    canvas.addEventListener('mouseup', () => this.onMouseUp());
    canvas.addEventListener('mouseleave', () => this.onMouseUp());
    canvas.addEventListener('wheel', (e) => this.onWheel(e));
    canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    window.addEventListener('resize', () => this.onResize());
  }

  onMouseDown(e) {
    e.preventDefault();

    const rect = this.renderer.domElement.getBoundingClientRect();
    this.mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    this.mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

    const nodeId = this.raycastNode();

    if (nodeId && e.button === 0) {
      this.dragging = true;
      this.dragTarget = nodeId;
      this.selectNode(nodeId);

      const node = this.nodes.find(n => n.id === nodeId);
      if (node) {
        node.fx = node.x;
        node.fy = node.y;
        node.fz = node.z;
      }
    } else if (e.button === 2 || e.button === 1) {
      this.controls.isDragging = true;
      this.controls.previousMouse = { x: e.clientX, y: e.clientY };
    }
  }

  raycastNode() {
    if (!this.nodeInstancedMesh) return null;

    this.raycaster.setFromCamera(this.mouse, this.camera);
    const intersects = this.raycaster.intersectObject(this.nodeInstancedMesh);

    if (intersects.length > 0) {
      const instanceId = intersects[0].instanceId;
      if (instanceId !== undefined && this.nodeDataArray[instanceId]) {
        return this.nodeDataArray[instanceId].id;
      }
    }
    return null;
  }

  onMouseMove(e) {
    const rect = this.renderer.domElement.getBoundingClientRect();

    if (this.dragging && this.dragTarget) {
      const x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

      const vector = new THREE.Vector3(x, y, 0.5);
      vector.unproject(this.camera);
      const dir = vector.sub(this.camera.position).normalize();
      const distance = -this.camera.position.y / dir.y;
      const pos = this.camera.position.clone().add(dir.multiplyScalar(distance));

      const node = this.nodes.find(n => n.id === this.dragTarget);
      if (node) {
        node.fx = pos.x;
        node.fy = pos.y;
        node.fz = pos.z;

        if (this.onNodeMove) {
          this.onNodeMove(node.id, { x: pos.x, y: pos.y, z: pos.z });
        }
      }
    } else if (this.controls.isDragging) {
      const deltaX = e.clientX - this.controls.previousMouse.x;
      const deltaY = e.clientY - this.controls.previousMouse.y;

      this.controls.targetRotation.y += deltaX * 0.005;
      this.controls.targetRotation.x += deltaY * 0.005;
      this.controls.targetRotation.x = Math.max(-Math.PI / 3, Math.min(Math.PI / 3, this.controls.targetRotation.x));

      this.controls.previousMouse = { x: e.clientX, y: e.clientY };
    }

    this.mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    this.mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
  }

  onMouseUp() {
    if (this.dragging && this.dragTarget) {
      const node = this.nodes.find(n => n.id === this.dragTarget);
      if (node) {
        node.fx = null;
        node.fy = null;
        node.fz = null;
      }
    }

    this.dragging = false;
    this.dragTarget = null;
    this.controls.isDragging = false;
  }

  onWheel(e) {
    e.preventDefault();
    this.controls.targetZoom += e.deltaY * 0.05;
    this.controls.targetZoom = Math.max(20, Math.min(150, this.controls.targetZoom));
  }

  onResize() {
    const width = this.container.clientWidth;
    const height = this.container.clientHeight;

    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();

    this.renderer.setSize(width, height);
  }

  setData(nodes, edges) {
    this.nodes = nodes.map(n => ({
      ...n,
      x: n.position?.x || (Math.random() - 0.5) * 40,
      y: n.position?.y || (Math.random() - 0.5) * 40,
      z: n.position?.z || (Math.random() - 0.5) * 40,
      fx: n.position?.x,
      fy: n.position?.y,
      fz: n.position?.z,
    }));

    this.edges = edges.map(e => ({
      ...e,
      source: e.source,
      target: e.target,
    }));

    this.isLargeDataset = this.nodes.length >= LARGE_DATASET_THRESHOLD;

    if (this.isLargeDataset) {
      this.simulation.force('charge').strength(-100);
      this.simulation.force('collision').radius(5);
    }

    this.rebuildMeshes();

    this.simulation.stop();
    this.simulation.nodes(this.nodes);
    this.simulation.force('link').links(this.edges);
    this.simulation.alpha(0.5).restart();
  }

  rebuildMeshes() {
    if (this.nodeInstancedMesh) {
      this.scene.remove(this.nodeInstancedMesh);
      this.nodeInstancedMesh.geometry.dispose();
    }

    this.labelSprites.forEach((sprite) => {
      this.scene.remove(sprite);
      sprite.material.map?.dispose();
      sprite.material.dispose();
    });
    this.labelSprites.clear();

    if (this.edgeInstancedMesh) {
      this.scene.remove(this.edgeInstancedMesh);
      this.edgeInstancedMesh.geometry.dispose();
    }

    if (this.nodes.length === 0) return;

    this.nodeDataArray = [...this.nodes];

    const nodeCount = this.nodes.length;
    const nodeGeometry = this.isLargeDataset ? this.sharedGeometries.nodeLow : this.sharedGeometries.nodeMedium;

    this.nodeInstancedMesh = new THREE.InstancedMesh(
      nodeGeometry,
      this.sharedMaterials.default,
      nodeCount
    );
    this.nodeInstancedMesh.instanceColor = new THREE.InstancedBufferAttribute(new Float32Array(nodeCount * 3), 3);

    const dummy = new THREE.Object3D();
    const color = new THREE.Color();

    this.nodes.forEach((node, i) => {
      dummy.position.set(node.x, node.y, node.z);
      dummy.updateMatrix();
      this.nodeInstancedMesh.setMatrixAt(i, dummy.matrix);

      const nodeColor = NODE_COLORS[node.node_type] || 0x667eea;
      color.setHex(nodeColor);
      this.nodeInstancedMesh.setColorAt(i, color);

      if (!this.isLargeDataset) {
        this.createLabelSprite(node);
      }
    });

    this.nodeInstancedMesh.instanceMatrix.needsUpdate = true;
    this.nodeInstancedMesh.instanceColor.needsUpdate = true;
    this.scene.add(this.nodeInstancedMesh);

    if (this.edges.length > 0) {
      const edgePositions = new Float32Array(this.edges.length * 6);

      this.edges.forEach((edge, i) => {
        const source = this.nodes.find(n => n.id === edge.source);
        const target = this.nodes.find(n => n.id === edge.target);
        if (source && target) {
          const idx = i * 6;
          edgePositions[idx] = source.x;
          edgePositions[idx + 1] = source.y;
          edgePositions[idx + 2] = source.z;
          edgePositions[idx + 3] = target.x;
          edgePositions[idx + 4] = target.y;
          edgePositions[idx + 5] = target.z;
        }
      });

      const edgeGeometry = new THREE.BufferGeometry();
      edgeGeometry.setAttribute('position', new THREE.BufferAttribute(edgePositions, 3));

      this.edgeInstancedMesh = new THREE.LineSegments(edgeGeometry, this.sharedMaterials.edge);
      this.scene.add(this.edgeInstancedMesh);
    }
  }

  createLabelSprite(node) {
    const canvas = document.createElement('canvas');
    canvas.width = 256;
    canvas.height = 64;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, 256, 64);
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 20px Arial';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(node.name, 128, 24);
    ctx.font = '14px Arial';
    ctx.fillStyle = '#8892b0';
    ctx.fillText(node.ip_address, 128, 48);

    const texture = new THREE.CanvasTexture(canvas);
    const labelMaterial = new THREE.SpriteMaterial({
      map: texture,
      transparent: true,
      depthTest: false,
    });
    const label = new THREE.Sprite(labelMaterial);
    label.position.set(node.x, node.y + 3, node.z);
    label.scale.set(6, 1.5, 1);
    label.visible = false;

    this.scene.add(label);
    this.labelSprites.set(node.id, label);
  }

  selectNode(nodeId) {
    this.selectedNode = nodeId;

    if (this.onNodeSelect) {
      this.onNodeSelect(nodeId);
    }
  }

  highlightPath(sourceId, destId, allowed) {
    this.createPacketAnimation(sourceId, destId, allowed);
  }

  highlightAttackPath(sourceId, destId) {
    this.createAttackAnimation(sourceId, destId);
  }

  createPacketAnimation(sourceId, destId, allowed) {
    const sourceNode = this.nodes.find(n => n.id === sourceId);
    const destNode = this.nodes.find(n => n.id === destId);

    if (!sourceNode || !destNode) return;

    const color = allowed ? 0x22c55e : 0xef4444;

    const geometry = new THREE.SphereGeometry(0.4, 8, 8);
    const material = new THREE.MeshBasicMaterial({
      color,
      transparent: true,
      opacity: 1,
      depthTest: false,
    });

    const packet = new THREE.Mesh(geometry, material);
    packet.position.set(sourceNode.x, sourceNode.y, sourceNode.z);
    packet.layers.set(1);

    this.scene.add(packet);

    const animation = {
      mesh: packet,
      sourceId,
      destId,
      progress: 0,
      duration: 25,
      allowed,
    };

    this.packetAnimations.push(animation);
  }

  createAttackAnimation(sourceId, destId) {
    const sourceNode = this.nodes.find(n => n.id === sourceId);
    const destNode = this.nodes.find(n => n.id === destId);

    if (!sourceNode || !destNode) return;

    const attackGroup = new THREE.Group();

    const mainGeometry = new THREE.SphereGeometry(0.6, 12, 12);
    const mainMaterial = new THREE.MeshBasicMaterial({
      color: 0xff0000,
      transparent: true,
      opacity: 1,
      depthTest: false,
    });

    const mainPacket = new THREE.Mesh(mainGeometry, mainMaterial);
    mainPacket.position.set(0, 0, 0);
    attackGroup.add(mainPacket);

    const trailGeometry = new THREE.ConeGeometry(0.3, 1.5, 8);
    const trailMaterial = new THREE.MeshBasicMaterial({
      color: 0xff3333,
      transparent: true,
      opacity: 0.7,
      depthTest: false,
    });

    const trail = new THREE.Mesh(trailGeometry, trailMaterial);
    trail.position.set(0, 0, 0.8);
    trail.rotation.x = Math.PI / 2;
    attackGroup.add(trail);

    const glowGeometry = new THREE.SphereGeometry(0.9, 16, 16);
    const glowMaterial = new THREE.MeshBasicMaterial({
      color: 0xff0000,
      transparent: true,
      opacity: 0.3,
      depthTest: false,
    });

    const glow = new THREE.Mesh(glowGeometry, glowMaterial);
    attackGroup.add(glow);

    const dx = destNode.x - sourceNode.x;
    const dy = destNode.y - sourceNode.y;
    const dz = destNode.z - sourceNode.z;
    const distance = Math.sqrt(dx * dx + dy * dy + dz * dz);

    attackGroup.position.set(sourceNode.x, sourceNode.y, sourceNode.z);
    attackGroup.lookAt(destNode.x, destNode.y, destNode.z);
    attackGroup.layers.set(1);

    this.scene.add(attackGroup);

    const animation = {
      group: attackGroup,
      sourceId,
      destId,
      progress: 0,
      duration: 35,
      isAttack: true,
    };

    this.packetAnimations.push(animation);
  }

  updatePacketAnimations() {
    for (let i = this.packetAnimations.length - 1; i >= 0; i--) {
      const anim = this.packetAnimations[i];
      anim.progress++;

      if (anim.progress >= anim.duration) {
        if (anim.isAttack) {
          this.scene.remove(anim.group);
          anim.group.traverse((child) => {
            if (child.geometry) child.geometry.dispose();
            if (child.material) child.material.dispose();
          });
        } else {
          this.scene.remove(anim.mesh);
          anim.mesh.geometry.dispose();
          anim.mesh.material.dispose();
        }
        this.packetAnimations.splice(i, 1);
        continue;
      }

      const t = anim.progress / anim.duration;
      const easeT = t < 0.5 ? 2 * t * t : -1 + (4 - 2 * t) * t;

      const sourceNode = this.nodes.find(n => n.id === anim.sourceId);
      const destNode = this.nodes.find(n => n.id === anim.destId);

      if (sourceNode && destNode) {
        const targetX = sourceNode.x + (destNode.x - sourceNode.x) * easeT;
        const targetY = sourceNode.y + (destNode.y - sourceNode.y) * easeT;
        const targetZ = sourceNode.z + (destNode.z - sourceNode.z) * easeT;

        if (anim.isAttack) {
          anim.group.position.x = targetX;
          anim.group.position.y = targetY;
          anim.group.position.z = targetZ;

          const scale = Math.sin(easeT * Math.PI) * 0.5 + 1;
          anim.group.scale.setScalar(scale);

          anim.group.children.forEach((child, idx) => {
            if (child.material) {
              child.material.opacity = 1 - easeT * 0.3;
            }
          });

          anim.group.rotation.y += 0.1;
        } else {
          anim.mesh.position.x = targetX;
          anim.mesh.position.y = targetY;
          anim.mesh.position.z = targetZ;

          const scale = Math.sin(easeT * Math.PI) * 0.5 + 0.5;
          anim.mesh.scale.setScalar(scale);
          anim.mesh.material.opacity = 1 - easeT * 0.5;
        }
      }
    }
  }

  updateLOD() {
    const cameraDistance = this.controls.zoom;

    this.labelSprites.forEach((sprite, nodeId) => {
      const node = this.nodes.find(n => n.id === nodeId);
      if (node) {
        sprite.position.set(node.x, node.y + 3, node.z);
      }
      sprite.visible = cameraDistance < LOD_LEVELS.CLOSE;
    });

    if (this.nodeInstancedMesh) {
      let targetGeometry = this.sharedGeometries.nodeMedium;
      if (cameraDistance > LOD_LEVELS.FAR) {
        targetGeometry = this.sharedGeometries.nodeLow;
      } else if (cameraDistance < LOD_LEVELS.CLOSE) {
        targetGeometry = this.sharedGeometries.nodeHigh;
      }

      if (this.nodeInstancedMesh.geometry !== targetGeometry) {
        this.nodeInstancedMesh.geometry = targetGeometry;
      }
    }
  }

  onForceTick() {
    const updateMesh = () => {
      if (!this.nodeInstancedMesh) return;

      const dummy = new THREE.Object3D();
      this.nodes.forEach((node, i) => {
        dummy.position.set(node.x, node.y, node.z);
        dummy.updateMatrix();
        this.nodeInstancedMesh.setMatrixAt(i, dummy.matrix);
      });
      this.nodeInstancedMesh.instanceMatrix.needsUpdate = true;

      if (this.edgeInstancedMesh) {
        const positions = this.edgeInstancedMesh.geometry.attributes.position.array;
        this.edges.forEach((edge, i) => {
          const source = this.nodes.find(n => n.id === edge.source);
          const target = this.nodes.find(n => n.id === edge.target);
          if (source && target) {
            const idx = i * 6;
            positions[idx] = source.x;
            positions[idx + 1] = source.y;
            positions[idx + 2] = source.z;
            positions[idx + 3] = target.x;
            positions[idx + 4] = target.y;
            positions[idx + 5] = target.z;
          }
        });
        this.edgeInstancedMesh.geometry.attributes.position.needsUpdate = true;
      }
    };

    if (this.isLargeDataset) {
      this.frameCount++;
      if (this.frameCount % 2 === 0) {
        updateMesh();
      }
    } else {
      updateMesh();
    }
  }

  animate() {
    requestAnimationFrame(() => this.animate());

    this.frameCount++;

    this.controls.rotation.x += (this.controls.targetRotation.x - this.controls.rotation.x) * 0.1;
    this.controls.rotation.y += (this.controls.targetRotation.y - this.controls.rotation.y) * 0.1;
    this.controls.zoom += (this.controls.targetZoom - this.controls.zoom) * 0.1;

    const radius = this.controls.zoom;
    this.camera.position.x = Math.sin(this.controls.rotation.y) * Math.cos(this.controls.rotation.x) * radius;
    this.camera.position.y = Math.sin(this.controls.rotation.x) * radius + 10;
    this.camera.position.z = Math.cos(this.controls.rotation.y) * Math.cos(this.controls.rotation.x) * radius;
    this.camera.lookAt(0, 0, 0);

    if (this.frameCount % 10 === 0) {
      this.updateLOD();
    }

    if (!this.isLargeDataset || this.frameCount % 3 === 0) {
      this.updatePacketAnimations();
    }

    if (this.frameCount % 60 === 0) {
      this.frameCount = 0;
    }

    this.renderer.render(this.scene, this.camera);
  }

  getSelectedNode() {
    return this.selectedNode;
  }

  getNodes() {
    return this.nodes;
  }

  getEdges() {
    return this.edges;
  }

  destroy() {
    this.simulation.stop();

    Object.values(this.sharedGeometries).forEach(g => g.dispose());
    Object.values(this.sharedMaterials).forEach(m => m.dispose());

    this.renderer.dispose();
  }
}
