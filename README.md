# 🌐 网络策略沙箱 (Network Policy Sandbox)

一个图形化的网络策略可视化和调试平台，结合 Rust 后端、eBPF 内核钩子和 Three.js 3D 可视化技术。

## ✨ 功能特性

### 🔧 核心功能
- **3D 网络拓扑可视化**：使用 Three.js + D3.js 力导向图展示网络结构
- **节点拖拽交互**：直观地添加、删除和移动虚拟机、路由器、防火墙等节点
- **策略可视化编辑**：通过连线定义节点间的网络访问策略
- **实时包路径高亮**：WebSocket 实时推送，动态展示被拦截或允许的数据包
- **eBPF 内核钩子**：通过 kprobe 挂载 `tcp_v4_rcv` 和 `ip_forward` 函数拦截网络包
- **模拟模式**：无需 Linux 内核环境也能体验完整功能
- **CLI 工具**：命令行导出和管理 eBPF 规则集

### 📊 技术栈

| 层级 | 技术 |
|------|------|
| 前端 | Three.js, D3.js (force), Vite, Vanilla JS |
| 后端 | Rust, Axum, Tokio, WebSocket |
| 内核 | eBPF (C), kprobe, BPF maps, perf events |
| CLI | Rust, Clap, reqwest |
| 共享库 | Serde, UUID, Chrono |

## 📁 项目结构

```
netpolicy-sandbox/
├── common/              # 共享数据类型
│   └── src/
│       ├── lib.rs
│       ├── policy.rs       # 网络策略定义
│       ├── topology.rs     # 拓扑数据结构
│       └── events.rs       # 事件和统计类型
├── ebpf/                # eBPF 内核模块
│   ├── src/
│   │   └── netfilter.bpf.c  # kprobe 钩子实现
│   └── Makefile
├── backend/             # Rust 后端服务
│   └── src/
│       ├── main.rs         # 服务入口
│       ├── state.rs        # 应用状态管理
│       ├── api.rs          # REST API 路由
│       ├── events.rs       # WebSocket 处理
│       ├── ebpf_loader.rs  # eBPF 程序加载器
│       └── simulation.rs   # 数据包模拟模式
├── cli/                 # 命令行工具
│   └── src/
│       └── main.rs
├── frontend/            # Web 前端
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── main.js         # 应用入口
│       ├── graph.js        # Three.js 3D 图
│       ├── api.js          # API 客户端
│       └── style.css       # 样式
├── Cargo.toml
├── Makefile
└── README.md
```

## 🚀 快速开始

### 环境要求

**通用依赖：**
- Rust nightly (2024-01-01+)
- Node.js 18+
- npm 或 yarn

**eBPF 模式（Linux 专属）：**
- Linux Kernel >= 5.4
- CONFIG_DEBUG_INFO_BTF=y
- clang/llvm >= 12
- bpftool
- root 权限

### 安装与运行

#### 1. 克隆项目

```bash
git clone <repository-url>
cd netpolicy-sandbox
```

#### 2. 模拟模式（推荐快速体验）

```bash
# 安装前端依赖
make frontend

# 启动后端（模拟模式，默认端口 8080）
make run &

# 启动前端（另开终端，端口 3000）
make dev
```

打开浏览器访问 `http://localhost:3000`

#### 3. eBPF 模式（Linux）

```bash
# 构建 eBPF 模块
make ebpf

# 构建带 eBPF 支持的后端
make backend-ebpf

# 运行（需要 root 权限加载内核模块）
make run-ebpf

# 启动前端
make dev
```

### 构建生产版本

```bash
# 构建所有 Rust 组件
make build

# 构建前端
cd frontend
npm run build

# 安装到系统
sudo make install
```

## 🎮 使用指南

### Web 界面操作

1. **添加节点**：点击左侧面板的「添加虚拟机/路由器/防火墙」按钮
2. **移动节点**：左键拖拽节点到目标位置
3. **旋转视角**：右键拖拽旋转 3D 场景
4. **缩放**：滚轮缩放
5. **添加策略**：
   - 选择源节点和目标节点
   - 配置协议（TCP/UDP/ICMP/ANY）和端口
   - 选择动作（允许/拒绝）
   - 点击「添加策略」
6. **应用策略**：点击「🚀 应用策略」按钮激活所有规则
7. **观察效果**：底部事件日志实时显示数据包流动，拓扑图上高亮显示路径

### CLI 工具使用

```bash
# 查看帮助
netpolicy --help

# 检查后端状态
netpolicy status

# 导出规则集（YAML 格式）
netpolicy export --format yaml --output rules.yaml

# 导出规则集（JSON 格式）
netpolicy export --format json --output rules.json

# 应用规则集
netpolicy apply --file rules.yaml

# 查看统计信息
netpolicy stats

# 查看最近事件
netpolicy events --limit 50

# 查看当前策略
netpolicy policies

# 查看拓扑结构
netpolicy topology

# 重置统计
netpolicy reset
```

## 🔌 API 文档

### REST API

| 方法 | 路径 | 描述 |
|------|------|------|
| GET | `/api/health` | 健康检查 |
| GET | `/api/topology` | 获取网络拓扑 |
| POST | `/api/topology` | 设置网络拓扑 |
| GET | `/api/policies` | 获取策略列表 |
| POST | `/api/policies` | 设置策略列表 |
| POST | `/api/apply` | 应用策略（触发 eBPF map 更新）|
| GET | `/api/events` | 获取事件列表 |
| GET | `/api/stats` | 获取统计信息 |
| POST | `/api/stats` | 重置统计 |
| GET | `/api/ruleset` | 导出规则集 |
| POST | `/api/nodes` | 添加节点 |
| DELETE | `/api/nodes` | 删除节点 |
| POST | `/api/nodes/position` | 更新节点位置 |
| POST | `/api/edges` | 添加边 |
| DELETE | `/api/edges` | 删除边 |

### WebSocket

**端点**：`ws://<host>/api/ws`

**消息格式**：
```json
{
  "Allowed": {
    "timestamp": "2024-01-01T00:00:00Z",
    "source_ip": "192.168.1.10",
    "dest_ip": "192.168.1.20",
    "source_port": 12345,
    "dest_port": 80,
    "protocol": "Tcp",
    "payload_size": 512,
    "matched_policy_id": "uuid",
    "source_node_id": "uuid",
    "dest_node_id": "uuid"
  }
}
```

事件类型：`Allowed`、`Denied`、`Captured`

## 🛠️ eBPF 工作原理

### 钩子点
- **`kprobe/tcp_v4_rcv`**：拦截 TCP 接收路径
- **`kprobe/ip_forward`**：拦截 IP 转发路径

### BPF Maps
- **`policy_map`** (HASH)：存储策略规则，键为五元组，值为动作和策略 ID
- **`events`** (PERF_EVENT_ARRAY)：向用户空间发送数据包事件
- **`stats`** (HASH)：统计数据包计数

### 事件流
```
┌─────────────────────────────────────────────────┐
│                Linux Kernel                     │
│  ┌──────────┐    ┌───────────┐    ┌─────────┐  │
│  │  Network │───▶│  kprobe   │───▶│ BPF Map │  │
│  │  Stack   │    │  Hook     │    │ Lookup  │  │
│  └──────────┘    └───────────┘    └────┬────┘  │
│                                        │        │
│                                        ▼        │
│                                ┌─────────────┐ │
│                                │ Perf Buffer │ │
│                                └──────┬──────┘ │
└───────────────────────────────────────┼─────────┘
                                        │
                                ┌───────▼───────┐
                                │   Rust Backend │
                                │  (Aya Library) │
                                └───────┬───────┘
                                        │
                                ┌───────▼───────┐
                                │  WebSocket    │
                                │  Broadcast    │
                                └───────┬───────┘
                                        │
                                ┌───────▼───────┐
                                │   Frontend    │
                                │  (Three.js)   │
                                └───────────────┘
```

## 🧪 开发与测试

```bash
# 代码格式化
make fmt

# Lint 检查
make lint

# 运行测试
make test

# 清理构建
make clean
```

## 📝 配置选项

### 环境变量

| 变量 | 描述 | 默认值 |
|------|------|--------|
| `BIND_ADDR` | 后端监听地址 | `0.0.0.0:8080` |
| `RUST_LOG` | 日志级别 | `info` |
| `NETPOLICY_BACKEND` | CLI 默认后端地址 | `http://localhost:8080` |

### Feature Flags

| Flag | 描述 |
|------|------|
| `ebpf` | 启用 eBPF 支持（需要 Linux） |
| `simulation` | 启用数据包模拟模式（默认） |

## ⚠️ 注意事项

1. **eBPF 模式需要 root 权限**：加载内核模块和挂载 kprobe 需要特权权限
2. **生产环境慎用**：这是一个沙箱/调试工具，不要直接用于生产环境
3. **性能影响**：kprobe 会带来一定的性能开销，高流量环境下请注意监控
4. **内核版本**：确保内核支持 BTF 和 kprobe 功能

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

## 📄 许可证

MIT License

## 🔗 相关链接

- [Aya - Rust eBPF Library](https://github.com/aya-rs/aya)
- [Three.js](https://threejs.org/)
- [D3.js Force](https://d3js.org/d3-force)
- [eBPF 官方文档](https://ebpf.io/)
- [Linux Kernel kprobe](https://www.kernel.org/doc/html/latest/trace/kprobes.html)
