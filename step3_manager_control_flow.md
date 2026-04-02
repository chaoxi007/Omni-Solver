# Step 3: Manager 控制流深度剖析

## Manager 的本质

上一步我们理解了 Blackboard 是"数据的脊柱"。现在来看**控制的脊柱** — Manager。

> **类比**：如果 OmniSolver 是一盘棋，Blackboard 是棋盘，Agent 是棋子，那么 Manager 就是**下棋的人**。它观察棋盘（Thought），选择走法（Action），落子（Execute），看对手反应（Observe），然后决定下一步（Re-plan）。

---

## ReAct 循环：逐行解析

打开 [manager.py](file:///d:/Code/OmniSolver/omnisolver/core/manager.py)，`run()` 方法是整个系统的心跳。我把它拆成 6 个阶段：

```
   ┌─────────────────────────────────────────────────┐
   │              Manager.run()                       │
   │                                                  │
   │  for iteration in range(1, max_iterations + 1):  │
   │     │                                            │
   │     │  ┌──────────────────────────────────────┐  │
   │     ├─→│ ① THOUGHT: planner.think(bb, history)│  │
   │     │  └──────────────┬───────────────────────┘  │
   │     │                 │                          │
   │     │        decision.should_stop?               │
   │     │         YES → break                        │
   │     │         NO  ↓                              │
   │     │  ┌──────────────────────────────────────┐  │
   │     ├─→│ ② ACTION: update_task → RUNNING      │  │
   │     │  └──────────────┬───────────────────────┘  │
   │     │                 ↓                          │
   │     │  ┌──────────────────────────────────────┐  │
   │     ├─→│ ③ EXECUTE: _dispatch(task)           │  │
   │     │  │    → registry.create(agent_type)      │  │
   │     │  │    → inject_proxy()                   │  │
   │     │  │    → agent.run(task, blackboard)      │  │
   │     │  └──────────────┬───────────────────────┘  │
   │     │                 ↓                          │
   │     │  ┌──────────────────────────────────────┐  │
   │     ├─→│ ④ OBSERVE: 检查 AgentResult          │  │
   │     │  │    success → COMPLETED                │  │
   │     │  │    failure → FAILED                   │  │
   │     │  └──────────────┬───────────────────────┘  │
   │     │                 ↓                          │
   │     │  ┌──────────────────────────────────────┐  │
   │     ├─→│ ⑤ UPDATE: 写入 new_tasks 到队列      │  │
   │     │  └──────────────┬───────────────────────┘  │
   │     │                 ↓                          │
   │     │  ╰── 回到 ① ──╯                           │
   │     │                                            │
   │  (⑥ RE-PLAN 发生在下一轮的 ① 内部)              │
   └─────────────────────────────────────────────────┘
```

---

## 阶段 ①: THOUGHT — 谁在思考？

Manager 自己**不思考**。它把思考委托给一个 `Planner`：

```python
# manager.py — run() 内部
decision = await self.planner.think(self.blackboard, self.history)
```

这是一个**策略模式（Strategy Pattern）**。`Planner` 是一个 Protocol（接口）：

```python
class Planner(Protocol):
    async def think(self, blackboard, history) -> PlannerDecision: ...
```

当前系统内置了 `RuleBasedPlanner`。但你可以随时替换成 `LLMPlanner`：

```python
# 用规则引擎（默认）
mgr = Manager(bb, planner=RuleBasedPlanner())

# 用 LLM（将来）
mgr = Manager(bb, planner=LLMPlanner(api_key="sk-..."))
```

### RuleBasedPlanner 的决策逻辑

打开 [manager.py L98-145](file:///d:/Code/OmniSolver/omnisolver/core/manager.py#L98-L145)，逻辑是这样的：

```
think() 被调用
    │
    ├─→ 先执行 _replan_on_new_findings()     ← ⑥ RE-PLAN 在这里！
    │     └─ 检查是否有新的高危漏洞/凭据
    │        → 有就注入新任务到队列
    │
    ├─→ 尝试 pop_task() 弹出最高优先级任务
    │     └─ 有任务 → 返回 PlannerDecision(task=该任务)
    │
    ├─→ 没有待处理任务？
    │     ├─ 有正在运行的任务 → 返回 "等待"
    │     ├─ 最近5次都失败 → 返回 "停止（死锁）"
    │     └─ 真没事干了 → 返回 "停止（完成）"
    │
    ▼
   PlannerDecision {
       thought: "描述当前判断"
       action:  "描述要做什么"
       task:    Task 或 None
       should_stop: bool
   }
```

> **注意**：Re-plan 不是 ReAct 循环的独立步骤，它**嵌在 THOUGHT 阶段的开头**。
> 每次 Planner 开始思考时，先检查 Blackboard 有没有值得紧急处理的新发现。

---

## 阶段 ②③: ACTION + EXECUTE — 调度的细节

```python
# ② 标记任务为 RUNNING
await self.blackboard.update_task(task.id, TaskStatus.RUNNING)

# ③ 调度执行
result = await self._dispatch(task)
```

`_dispatch` 内部做了三件事：

```python
async def _dispatch(self, task):
    # 1. 获取或创建 Agent 实例（有缓存）
    agent = self._agent_cache.get(agent_type)
    if agent is None:
        agent = self.registry.create(agent_type)
        self._agent_cache[agent_type] = agent

    # 2. 注入代理（如果 Pivoter 建了隧道）
    await self._inject_proxy_into_agent(agent)

    # 3. 执行
    return await agent.run(task, self.blackboard)
```

**Agent 缓存**的意义：Agent 实例只创建一次。这很重要，因为 Agent 内部持有 Tool 实例（比如 `ReconAgent._nmap`），Tool 可能有需要保持的状态（比如 proxy 设置）。

**Proxy 自动注入**：Manager 在每次 dispatch 前，检查 Blackboard 的 `network_topology.proxy_chain`，如果有活跃代理链，就把最外层的代理 URL 写入 Agent 的每个 Tool 的 `_proxy` 属性。

```python
# 伪代码
for tool in agent 的所有 _tool 属性:
    if hasattr(tool, "_proxy"):
        tool._proxy = "socks5://127.0.0.1:1080"
```

这样 Agent 和 Tool 完全**不需要知道代理是否存在** — Manager 透明地完成注入。

---

## 阶段 ④⑤: OBSERVE + UPDATE

```python
# ④ 观察结果
if result.success:
    await self.blackboard.update_task(task.id, TaskStatus.COMPLETED, result.data)
else:
    await self.blackboard.update_task(task.id, TaskStatus.FAILED, result.data)

# ⑤ 注入 Agent 发射的新任务
for new_task in result.new_tasks:
    await self.blackboard.add_task(new_task, agent=task.agent_type)
```

**关键洞察**：新任务的来源有两个：

| 来源 | 时机 | 例子 |
|---|---|---|
| **Agent** | 执行完任务后通过 `new_tasks` 返回 | Executioner 遇到 403 → 发射 recon + auditor 任务 |
| **Planner** | 每轮 THOUGHT 开头的 `_replan_on_new_findings` | 发现新凭据 → 自动注入 `auto_cred_reuse` 任务 |

两条路最终都汇入同一个 `TaskQueue`，由优先级决定执行顺序。

---

## 任务调度：优先级队列

```python
class TaskPriority(IntEnum):
    CRITICAL = 1    # ← 数值越小 = 优先级越高
    HIGH     = 2
    MEDIUM   = 3
    LOW      = 4
```

`TaskQueue` 底层用 Python 的 `heapq`，每次 `pop()` 弹出**优先级数值最小**的 PENDING 任务。同优先级按**创建时间**排序（先来先服务）。

```
队列状态示例：

  优先级    任务                    状态
  ───────── ─────────────────────── ──────
  HIGH (2)  exploit_sqli            PENDING  ← pop() 会取这个
  HIGH (2)  audit_waf               PENDING
  MEDIUM(3) dir_bruteforce          PENDING
  MEDIUM(3) auto_cred_reuse_admin   PENDING
  ────────────────────────────────────────
  已完成：  port_scan (COMPLETED)
            audit_http (COMPLETED)
```

---

## 核心问题：这个系统是真正动态的吗？

这是你需要带着批判眼光思考的问题。

### ✅ 动态的部分

1. **任务不是预定义的** — Agent 运行时动态生成 `new_tasks`
2. **Re-plan 机制** — 新漏洞/凭据出现时自动注入任务
3. **Planner 可替换** — 可以从规则引擎切换到 LLM
4. **执行顺序由优先级决定** — 不是固定的 A→B→C 流水线

### ⚠️ 半硬编码的部分

1. **Agent 内部的 `new_tasks` 是硬编码的** — 比如 `ExecutionerAgent._handle_failure` 里写死了"403 → 发射 dir_bruteforce + pattern_match"。真正的自主系统应该由 LLM 根据上下文决定发射什么任务
2. **RuleBasedPlanner 的规则是固定的** — 它只检查"有没有新漏洞"和"有没有新凭据"，不会产生创造性的决策
3. **Agent 选择是确定性的** — task 里 `agent_type="recon"` 直接指定了谁来执行，没有"根据能力匹配最合适的 Agent"的逻辑

```
┌─────────────────────────────────────────────┐
│         自主性光谱                           │
│                                              │
│  完全硬编码 ──────────── 当前系统 ──── 完全自主 │
│  (固定流水线)      (规则+动态任务)    (LLM驱动) │
│       ▲                  ▲              ▲     │
│       │                  │              │     │
│    Phase 0          Phase 3         未来目标   │
└─────────────────────────────────────────────┘
```

> **总结**：当前系统处于光谱的中间位置。它比固定流水线灵活得多（任务是动态生成的），但还不是真正的自主系统（决策逻辑是预编程的规则）。**Planner Protocol 的设计为升级到 LLM 驱动留好了接口。**

---

## 模拟一个完整的决策周期

让我带你走一遍 403 场景中**Manager 的完整内心独白**：

```
═══════════════════════════════════════════════════
 Iteration 1
═══════════════════════════════════════════════════

① THOUGHT (RuleBasedPlanner.think):
   → _replan_on_new_findings(): 没有新漏洞，没有新凭据，跳过
   → pop_task(): 弹出 "exploit_sqli" (HIGH priority)
   → 返回 PlannerDecision:
       thought: "Pending task: [HIGH] 'exploit_sqli' for 'executioner'"
       task: exploit_sqli

② ACTION:
   → blackboard.update_task("exploit_sqli", RUNNING)
   日志: {"iteration": 1, "agent_type": "executioner", "task": "exploit_sqli"}

③ EXECUTE:
   → _dispatch: 创建 ExecutionerAgent 实例（首次，写入缓存）
   → _inject_proxy: 无代理链，跳过
   → agent.run(task, blackboard):
       → 构建 curl 命令
       → 运行 → 输出 "403 Forbidden"
       → _analyse_output: failure_type = "access_denied"
       → _handle_failure: 创建 2 个 new_tasks
       → 返回 AgentResult(success=False, new_tasks=[recon_task, auditor_task])

④ OBSERVE:
   → result.success == False
   → blackboard.update_task("exploit_sqli", FAILED)
   → step.observation = "Agent 'executioner' failed 'exploit_sqli'. 
                          Errors: ['HTTP 403 Forbidden']"

⑤ UPDATE:
   → blackboard.add_task(rescan_dirs)     → 加入队列
   → blackboard.add_task(audit_waf)       → 加入队列
   → step.new_tasks_created = 2

   日志: {"iteration": 1, "new_tasks": 2}

═══════════════════════════════════════════════════
 Iteration 2
═══════════════════════════════════════════════════

① THOUGHT:
   → _replan_on_new_findings(): 仍然没有新发现，跳过
   → pop_task(): 弹出 "rescan_dirs" (HIGH)     ← 两个 HIGH 任务，按创建时间排序
   → 返回 PlannerDecision(task=rescan_dirs)

② ACTION → ③ EXECUTE → ④ OBSERVE → ⑤ UPDATE
   → ReconAgent 跑 dirsearch → 发现 /api/v2, /admin
   → 写入 blackboard.hosts["10.0.0.1"].discovered_paths

═══════════════════════════════════════════════════
 Iteration 3
═══════════════════════════════════════════════════

① THOUGHT:
   → _replan_on_new_findings(): 仍无新漏洞（Recon 不写漏洞），跳过
   → pop_task(): 弹出 "audit_waf" (HIGH)

② → ⑤:
   → AuditorAgent 做 pattern_match → 发现 WAF bypass 漏洞 (high severity)
   → 写入 blackboard.vulnerabilities

═══════════════════════════════════════════════════
 Iteration 4
═══════════════════════════════════════════════════

① THOUGHT:
   → ⚡ _replan_on_new_findings():
       发现新的 high-severity 漏洞 "waf_bypass"
       → 注入 "auto_exploit_waf_bypass_10.0.0.1" 任务 (HIGH)
   → pop_task(): 弹出这个新任务

② → ⑤: Executioner 再次尝试利用...

═══════════════════════════════════════════════════
```

> 注意 **Iteration 4 的 Re-plan** — 这就是 RuleBasedPlanner 的价值。即使 AuditorAgent 本身没有发射 exploit 任务，Planner 也会**主动发现**新的高危漏洞并注入任务。这是 Agent 级任务发射之外的**第二层安全网**。

---

## 🧪 理解检测

1. **如果你把 `max_iterations` 设为 3，上面的 403 场景会怎样？Manager 会完成哪些任务，跳过哪些？**

2. **RuleBasedPlanner 中的"死锁检测"机制（连续 5 次失败 → 停止）能否被一个永远成功但不产生有用结果的 Agent 绕过？**
   （提示：死锁检测只看 `success` 字段）

3. **当前的 Proxy 注入是在 `_dispatch` 中完成的。如果 Agent 在运行过程中 Pivoter 建了新隧道，这次运行的 Agent 会用到新代理吗？**

准备好了就告诉我，我们进入 **Step 4: Agent 设计对比分析** 🔍
