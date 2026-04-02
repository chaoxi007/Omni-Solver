# Step 1: 系统全景 — OmniSolver 架构解析

## 一句话总结

OmniSolver 是一个**自主决策的多智能体渗透测试系统**。你可以把它想象成一支特种部队：

> **Manager（指挥官）** 读取战场情报（Blackboard），分析局势，派遣不同特长的 **Agent（特工）** 执行任务，每位特工用自己的**工具（Tool）**完成操作后，把发现写回情报板，指挥官再根据新情报决定下一步行动。

---

## 整体架构图

```
┌─────────────────────────────────────────────────────────┐
│                    Manager (The Brain)                   │
│              ┌──────────────────────────┐                │
│              │     ReAct Loop           │                │
│              │  Thought → Action →      │                │
│              │  Observe → Update →      │                │
│              │  (repeat)                │                │
│              └──────────┬───────────────┘                │
│                         │ dispatch                       │
│          ┌──────────────┼──────────────────┐             │
│          ▼              ▼                  ▼             │
│   ┌──────────┐   ┌──────────┐   ┌────────────────┐      │
│   │  Recon   │   │ Auditor  │   │  Executioner   │  ... │
│   │  Agent   │   │  Agent   │   │    Agent       │      │
│   └────┬─────┘   └────┬─────┘   └───────┬────────┘      │
│        │              │                  │               │
│   ┌────┴────┐    ┌────┴────┐        ┌────┴────┐          │
│   │NmapTool │    │Nuclei   │        │subprocess│         │
│   │Dirsearch│    │Tool     │        │(sandboxed)│        │
│   └─────────┘    └─────────┘        └──────────┘         │
│        │              │                  │               │
│        ▼              ▼                  ▼               │
│   ┌─────────────────────────────────────────────────┐    │
│   │              Blackboard (共享状态)                │    │
│   │  hosts ─ vulnerabilities ─ credentials           │    │
│   │  network_topology ─ tasks ─ history              │    │
│   └─────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────┘
         ▲                                    ▲
         │           Agent Registry           │
         │  (auto-discovery, @register_agent) │
         └────────────────────────────────────┘
```

---

## 三大核心组件的职责

### 1. Blackboard（情报板） — 唯一的沟通渠道

**类比**：想象一个作战指挥室里的白板。所有人只能在这块白板上读写信息，**不允许**特工之间私下交流。

```
Blackboard = {
    "hosts":              { "10.0.0.1": {ports, os, services...} },
    "vulnerabilities":    [ {host, type, severity, confidence, proof} ],
    "credentials":        [ {user, pass, service, type} ],
    "network_topology":   { pivot_nodes, proxy_chain },
    "tasks":              [ {name, agent_type, status, priority} ],
    "history":            [ {timestamp, action, agent, details} ]
}
```

**关键设计原则**：
- **只增不覆盖（Append-only）**：新数据追加，不删除旧数据
- **深度合并（Deep-merge）**：dict 递归合并，list 追加拼接
- **全程记录（History log）**：每次写入都留下审计记录（谁、什么时候、做了什么）

**为什么这样设计？**
> 在渗透测试中，你永远不知道一小时前发现的一个 "不重要" 的信息，会不会在后来变成关键线索。Append-only 保证**信息不丢失**，History 提供**可追溯性**。

---

### 2. Agent（特工） — 各司其职的执行者

每位 Agent 都继承自 `BaseAgent`，只需实现一个方法：

```python
async def run(self, task: Task, blackboard: Blackboard) -> AgentResult
```

| Agent | 角色类比 | 做什么 |
|---|---|---|
| **Recon** | 侦察兵 | 扫端口、爆目录 → 发现主机和服务 |
| **Auditor** | 分析师 | 漏洞扫描、模式匹配 → 产出带置信度的漏洞线索 |
| **Executioner** | 突击手 | 运行 exploit → 获取凭据或证明漏洞 |
| **Pivoter** | 工兵 | 建隧道、搭代理链 → 打通网络路径 |

**关键设计原则**：
- Agent 之间**完全解耦** — 只通过 Blackboard 通信
- Agent 可以**发射新任务** — 通过 `AgentResult.new_tasks` 返回后续任务
- Agent 通过 `@register_agent` 装饰器**自动注册**到 Registry

---

### 3. Manager（指挥官） — 决策中枢

Manager 运行一个 **ReAct 循环**（Reason + Act）：

```
┌──────────────────────────────────────────┐
│            Manager ReAct Loop            │
│                                          │
│  ① THOUGHT  ─→  分析 Blackboard 状态     │
│       ↓                                  │
│  ② ACTION   ─→  选择 Agent + 弹出任务    │
│       ↓                                  │
│  ③ EXECUTE  ─→  调度 Agent 执行任务      │
│       ↓                                  │
│  ④ OBSERVE  ─→  接收 AgentResult         │
│       ↓                                  │
│  ⑤ UPDATE   ─→  结果写回 Blackboard      │
│       ↓              + 注入新任务         │
│  ⑥ RE-PLAN  ─→  检查是否有新漏洞/凭据    │
│       ↓              需要临时加急处理      │
│  ╰──→ 回到 ① ←──╯                       │
│                                          │
│  停止条件:                                │
│  • 没有更多待处理任务                      │
│  • 达到最大迭代次数                        │
│  • 连续5次失败（死锁检测）                 │
└──────────────────────────────────────────┘
```

---

## 一个任务的完整生命周期

让我用一个**实际场景**来走一遍：

```
目标：扫描 10.0.0.1，发现漏洞并尝试利用
```

````carousel
### 🟢 Phase 1: 播种（Seed）

```
Manager.seed_tasks([
    Task(name="scan_target",
         agent_type="recon",
         description="action=port_scan target=10.0.0.1")
])
```

Blackboard 状态：
```
tasks: [scan_target (PENDING, recon)]
hosts: {}
```

Manager 把初始任务放入优先级队列。
就像指挥官在白板上写下第一个命令："侦察兵，去扫描这个 IP"
<!-- slide -->
### 🔵 Phase 2: 第一轮 ReAct — 侦察

**Thought**: "有一个待处理的 recon 任务 scan_target"
**Action**: 弹出任务 → 派给 ReconAgent
**Execute**: ReconAgent 调用 NmapTool 扫描
**Observe**: 发现端口 22(SSH), 80(HTTP), 3306(MySQL)

```
AgentResult:
  success: true
  data: {hosts_discovered: 1}
  new_tasks: [audit_http_80 → 给 auditor]
```

**Update**: 
- 主机数据写入 `blackboard.hosts["10.0.0.1"]`
- 新任务 `audit_http_80` 加入队列

Blackboard 状态：
```
tasks: [scan_target (COMPLETED), audit_http_80 (PENDING)]
hosts: {"10.0.0.1": {ports: [22,80,3306], os: "Linux"}}
```
<!-- slide -->
### 🟡 Phase 3: 第二轮 ReAct — 审计

**Thought**: "有一个 HIGH 优先级的 auditor 任务"
**Action**: 弹出 audit_http_80 → 派给 AuditorAgent
**Execute**: AuditorAgent 调用 NucleiTool 扫描 HTTP 服务
**Observe**: 发现 SQL 注入漏洞（critical）

```
AgentResult:
  success: true
  new_tasks: [exploit_sqli → 给 executioner]
```

**Update**: 
- 漏洞写入 `blackboard.vulnerabilities`
- 新任务 `exploit_sqli` 加入队列
<!-- slide -->
### 🔴 Phase 4: 第三轮 ReAct — 利用

**Thought**: "有一个 HIGH 优先级的 executioner 任务"
**Action**: 弹出 exploit_sqli → 派给 ExecutionerAgent
**Execute**: ExecutionerAgent 运行 exploit 命令
**Observe**: 获得管理员凭据 admin:s3cret

```
AgentResult:
  success: true
  data: {credentials_found: 1}
```

**Update**: 
- 凭据写入 `blackboard.credentials`
- **⚡ 触发 Re-plan**: RuleBasedPlanner 发现新凭据
  → 自动注入 `auto_cred_reuse_admin` 任务（扫描其他服务是否复用相同密码）
<!-- slide -->
### ⬛ Phase 5: 停止

当所有任务完成，Planner 返回 `should_stop=True`。

最终 Blackboard：
```
hosts:           {"10.0.0.1": {ports, os, services}}
vulnerabilities: [{sqli, critical, confidence: 0.95}]
credentials:     [{admin:s3cret, cleartext}]
tasks:           [scan(✅), audit(✅), exploit(✅), cred_reuse(✅)]
history:         [18 条操作记录]
```

Manager 返回完整的 `ReActStep[]` 历史，
每一步的思考、行动和结果都有记录。
````

---

## 组件间的依赖关系

```mermaid
graph TD
    M["Manager"] --> BB["Blackboard"]
    M --> REG["AgentRegistry"]
    M --> P["Planner (RuleBasedPlanner)"]
    
    REG --> RA["ReconAgent"]
    REG --> AA["AuditorAgent"]
    REG --> EA["ExecutionerAgent"]
    REG --> PA["PivoterAgent"]
    
    RA --> NT["NmapTool"]
    RA --> DT["DirsearchTool"]
    AA --> NuT["NucleiTool"]
    
    NT --> BT["BaseTool (ABC)"]
    DT --> BT
    NuT --> BT
    
    RA --> BB
    AA --> BB
    EA --> BB
    PA --> BB
    
    style BB fill:#f9d71c,stroke:#333,color:#000
    style M fill:#ff6b6b,stroke:#333,color:#fff
```

**核心洞察**：所有箭头都经过 Blackboard — 它是系统的**脊柱**。

---

## 🧪 理解检测

在继续下一步之前，试着回答这几个问题：

1. **如果 Executioner 遇到 HTTP 403，Manager 会怎么做？** 
   （提示：看 `ExecutionerAgent._handle_failure` 和 `RuleBasedPlanner` 的协作）

2. **Agent 之间可以直接调用彼此吗？为什么不可以？**

3. **如果你想添加一个新的 `CloudAgent`（扫描 AWS/阿里云资产），你需要修改哪些文件？**
   （提示：答案应该是"只需要一个新文件"）

准备好了就告诉我，我们进入 **Step 2: Blackboard 数据流深度剖析** 🔬
