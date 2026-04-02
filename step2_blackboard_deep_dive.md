# Step 2: Blackboard 数据流深度剖析

## 为什么 Blackboard 如此重要？

> 如果说 Manager 是大脑，Agent 是四肢，那么 **Blackboard 就是神经系统** — 所有信号都必须经过它传递。

在经典的多智能体系统中，有三种通信模式：

| 模式 | 特点 | OmniSolver 采用？ |
|---|---|---|
| **直接通信** | Agent A 直接调用 Agent B | ❌ 耦合太强 |
| **消息队列** | Agent 发消息，其他 Agent 订阅 | ❌ 过于复杂 |
| **黑板模式** | 所有 Agent 读写同一块共享状态 | ✅ 本系统采用 |

黑板模式最适合**信息逐步累积、决策依赖全局上下文**的场景 — 渗透测试正是如此。

---

## Blackboard 的内部结构

打开 [blackboard.py](file:///d:/Code/OmniSolver/omnisolver/core/blackboard.py)，核心数据结构是这样的：

```python
class Blackboard:
    def __init__(self):
        self._hosts: dict[str, dict]       # IP → {ports, os, services, ...}
        self._vulnerabilities: list[dict]   # 漏洞列表（只追加）
        self._credentials: list[dict]       # 凭据列表（只追加）
        self._network_topology: dict        # {pivot_nodes: [...], proxy_chain: [...]}
        self._history: list[HistoryEntry]   # 操作审计日志
        self._task_queue: TaskQueue         # 优先级任务队列
        self._lock: asyncio.Lock            # 并发安全锁
```

用一个直观的类比来理解每个部分：

```
┌─────────────────────────────────────────────────┐
│                  Blackboard                      │
│                                                  │
│  📍 hosts          = 地图上的标记点              │
│     "这里有一台 Linux 服务器，开了 80 和 22 端口" │
│                                                  │
│  🔓 vulnerabilities = 侦察报告                  │
│     "80 端口的 Apache 存在路径穿越，置信度 85%"   │
│                                                  │
│  🔑 credentials    = 缴获的钥匙                  │
│     "admin:s3cret，明文密码，来自 MySQL"          │
│                                                  │
│  🌐 network_topology = 作战地图                  │
│     "通过 10.0.0.2 建了 SOCKS5 隧道到内网"       │
│                                                  │
│  📋 tasks          = 任务清单                    │
│     "扫描任务(完成), 审计任务(进行中), ..."       │
│                                                  │
│  📜 history        = 作战日志                    │
│     "14:32 ReconAgent 添加主机 10.0.0.1"         │
└─────────────────────────────────────────────────┘
```

---

## 关键机制 #1: Deep Merge（深度合并）

这是最重要的设计细节。看这个函数（[blackboard.py L286-305](file:///d:/Code/OmniSolver/omnisolver/core/blackboard.py#L286-L305)）：

```python
def _deep_merge(base, patch):
    for key, value in patch.items():
        if key in base:
            if isinstance(base[key], dict) and isinstance(value, dict):
                merged[key] = _deep_merge(base[key], value)  # dict → 递归合并
            elif isinstance(base[key], list) and isinstance(value, list):
                merged[key] = base[key] + value              # list → 追加
            else:
                merged[key] = value                           # 标量 → 覆盖
```

**为什么不直接赋值？** 举个例子：

```python
# 第一次 Recon 扫描发现了端口
await bb.add_host("10.0.0.1", {
    "ports": [{"port": 22}, {"port": 80}],
    "os": "Linux"
})

# 第二次 Recon 扫描发现了更多端口
await bb.add_host("10.0.0.1", {
    "ports": [{"port": 3306}],           # ← 不会覆盖之前的 22, 80
    "services": {"80": "http (nginx)"}   # ← 新字段，直接添加
})

# 结果：三个端口都在，且 services 也加上了
# {
#   "ports": [{"port": 22}, {"port": 80}, {"port": 3306}],
#   "os": "Linux",
#   "services": {"80": "http (nginx)"}
# }
```

> **核心原则**：信息只增不减。渗透测试中，你不知道什么信息后面有用。

---

## 关键机制 #2: History（审计日志）

每次写入 Blackboard，都会自动记录一条 `HistoryEntry`：

```python
def _record(self, action, agent, details):
    entry = HistoryEntry(
        timestamp="2026-04-01T12:00:00",
        action="add_host",           # 做了什么
        agent="recon",               # 谁做的
        details={"ip": "10.0.0.1"}   # 具体内容
    )
    self._history.append(entry)
```

这意味着你可以**回放整个渗透过程**，每一步操作都有记录。在真实场景中，这对于：
- **事后分析**：为什么系统选择了这条攻击路径？
- **合规报告**：向客户证明每一步操作都在授权范围内
- **调试**：为什么某个任务失败了？前一步做了什么？

---

## 关键机制 #3: asyncio.Lock（并发安全）

```python
async def add_host(self, ip, data, *, agent=""):
    async with self._lock:          # ← 同一时刻只有一个写入者
        if ip in self._hosts:
            self._hosts[ip] = _deep_merge(self._hosts[ip], data)
        else:
            self._hosts[ip] = dict(data)
        self._record("add_host", agent, ...)
```

**为什么需要锁？** 理论上 Manager 是单线程 ReAct 循环，一次只执行一个 Agent。但：
- 未来可能改成**并行调度多个 Agent**
- `TaskQueue` 内部也有自己的锁
- 锁的开销在这个场景下几乎为零（都是内存操作）

> 设计原则：**为将来的并发留好接口，即使现在用不上**。

---

## 谁读？谁写？

```
                    读(Read)              写(Write)
                 ┌───────────┐        ┌───────────┐
  Manager        │ get_state │        │ update_task│
  (Planner)      │ get_section│       │ add_task   │
                 │ pop_task  │        │            │
                 └───────────┘        └───────────┘

                 ┌───────────┐        ┌───────────┐
  ReconAgent     │ get_host  │        │ add_host   │
                 │           │        │ update_host│
                 └───────────┘        └───────────┘

                 ┌───────────┐        ┌────────────────┐
  AuditorAgent   │ get_section│       │ add_vulnerability│
                 │ ("hosts") │        │                  │
                 └───────────┘        └────────────────┘

                 ┌───────────┐        ┌────────────────┐
  Executioner    │ (通过 task │        │ add_credential  │
  Agent          │  params)  │        │ add_vulnerability│
                 └───────────┘        └────────────────┘

                 ┌───────────┐        ┌─────────────────────┐
  PivoterAgent   │ get_section│       │ update_network_      │
                 │("network_ │        │    topology")        │
                 │ topology")│        │                       │
                 └───────────┘        └─────────────────────┘
```

**注意一个重要的模式**：
- **Recon 主要写 hosts** — 它是信息的"源头"
- **Auditor 读 hosts，写 vulnerabilities** — 它在 Recon 的基础上"提炼"
- **Executioner 读 vulnerabilities，写 credentials** — 它把漏洞"变现"

这形成了一条**数据增值链**：

```
原始数据 ──→ 端口/服务 ──→ 漏洞线索 ──→ 凭据/权限
(Recon)      (Recon)     (Auditor)    (Executioner)
```

---

## 数据演变时间线

以下是一次完整渗透过程中，Blackboard 数据的变化轨迹：

```
时间轴 ──────────────────────────────────────────────→

T0: 初始状态
┌─────────────────────────────────┐
│ hosts: {}                        │
│ vulnerabilities: []              │
│ credentials: []                  │
│ network_topology: {              │
│   pivot_nodes: [],               │
│   proxy_chain: []                │
│ }                                │
│ tasks: [port_scan (PENDING)]     │
└─────────────────────────────────┘

T1: Recon 完成端口扫描
┌─────────────────────────────────┐
│ hosts: {                         │
│   "10.0.0.1": {                  │
│ +    ports: [22, 80, 443],       │  ← 新增
│ +    os: "Linux",                │  ← 新增
│ +    services: {80: "http"}      │  ← 新增
│   }                              │
│ }                                │
│ tasks: [port_scan (COMPLETED),   │
│ +       audit_http (PENDING)]    │  ← Agent 发射的新任务
└─────────────────────────────────┘

T2: Recon 完成目录爆破
┌─────────────────────────────────┐
│ hosts: {                         │
│   "10.0.0.1": {                  │
│     ports: [22, 80, 443],        │
│ +   discovered_paths: [          │  ← 追加（deep merge）
│ +     "/admin", "/api/v2"        │
│ +   ]                            │
│   }                              │
│ }                                │
└─────────────────────────────────┘

T3: Auditor 发现漏洞
┌─────────────────────────────────┐
│ vulnerabilities: [               │
│ + {                              │  ← 追加
│ +   host: "10.0.0.1",           │
│ +   type: "sqli",               │
│ +   severity: "critical",       │
│ +   confidence: 0.95,           │
│ +   proof: "http://.../api?id=" │
│ + }                              │
│ ]                                │
│ tasks: [...,                     │
│ +       exploit_sqli (PENDING)]  │  ← 新任务
└─────────────────────────────────┘

T4: Executioner 利用成功
┌─────────────────────────────────┐
│ credentials: [                   │
│ + {                              │  ← 追加
│ +   user: "admin",              │
│ +   pass: "s3cret",             │
│ +   type: "cleartext",          │
│ +   service: "mysql"            │
│ + }                              │
│ ]                                │
│ vulnerabilities: [               │
│   {..., exploited: true}         │  ← Executioner 标记为已利用
│ ]                                │
└─────────────────────────────────┘

T5: RuleBasedPlanner 自动 Re-plan
┌─────────────────────────────────┐
│ tasks: [...,                     │
│ + auto_cred_reuse_admin          │  ← Planner 自动注入
│ +   (PENDING, recon)             │
│ ]                                │
└─────────────────────────────────┘

T6: Pivoter 建立隧道（如果有内网目标）
┌─────────────────────────────────┐
│ network_topology: {              │
│ + pivot_nodes: [{                │  ← 追加
│ +   host: "10.0.0.1",           │
│ +   proxy_url: "socks5://...",  │
│ +   status: "active"            │
│ + }],                            │
│ + proxy_chain: [                 │  ← 追加
│ +   "socks5://127.0.0.1:1080"   │
│ + ]                              │
│ }                                │
└─────────────────────────────────┘
```

---

## 一个微妙的设计权衡

### `get_state()` 返回的是深拷贝

```python
async def get_state(self):
    async with self._lock:
        return {
            "hosts": copy.deepcopy(self._hosts),  # ← 深拷贝！
            ...
        }
```

**为什么？** 防止外部代码拿到引用后直接修改内部状态，绕过锁和 history 记录。

**代价是什么？** 每次 `get_state()` 都会复制整个状态树。如果 Blackboard 数据量很大（比如扫描了几百台主机），这会产生**性能开销**。

> 这是一个经典的 **安全性 vs 性能** 权衡。当前实现选择了安全性，对于几十台主机的场景完全够用。但如果要扫描 /16 的大网段，就需要优化了（比如返回只读代理对象而非深拷贝）。

---

## 🧪 理解检测

1. **如果两个 Agent 同时调用 `add_host("10.0.0.1", ...)`，会发生什么？**
   （提示：思考 `asyncio.Lock` 的作用）

2. **Blackboard 的 `_deep_merge` 对 list 采用追加策略。这在什么情况下可能产生问题？**
   （提示：如果 Recon 跑了两次完全相同的扫描……）

3. **为什么 `credentials` 和 `vulnerabilities` 是 list 而不是 dict？这对去重有什么影响？**

准备好了就告诉我，我们进入 **Step 3: Manager 控制流深度剖析** 🎯
