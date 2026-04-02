# Step 7: 重构路线图

## 原则

作为一个独立开发者，你的时间是最稀缺的资源。我们按 **投入产出比** 排序：

```
  价值
  ▲
  │         ④ LLM Planner
  │              ⭐⭐⭐⭐⭐
  │
  │    ③ 并行执行
  │         ⭐⭐⭐
  │
  │  ① Dedup 层   ② 安全加固
  │     ⭐⭐⭐         ⭐⭐⭐
  │
  │                        ⑤ 配置系统
  │                            ⭐⭐
  ├──────────────────────────────────→ 工作量
        小                       大
```

---

## 改进 1: Blackboard 去重层 ⭐⭐⭐

**目标**: 消除重复扫描导致的数据膨胀

**投入**: ~30 行代码 | **影响**: 高 — 修复级联放大问题

### 具体方案

修改 [blackboard.py](file:///d:/Code/OmniSolver/omnisolver/core/blackboard.py) 中的 `_deep_merge`：

```python
# 现在
elif isinstance(existing, list) and isinstance(value, list):
    merged[key] = existing + value

# 改为
elif isinstance(existing, list) and isinstance(value, list):
    merged[key] = _dedup_list(existing + value)
```

新增辅助函数：

```python
def _dedup_list(items: list) -> list:
    """对 list 中的 dict 元素按指定 key 去重，保留最后出现的。"""
    # 对 dict 类型：用常见的唯一键（port, url, user）去重
    if items and isinstance(items[0], dict):
        seen: dict[str, Any] = {}
        for item in items:
            # 尝试多种可能的唯一键
            dedup_key = (
                item.get("port") or item.get("url") or
                item.get("user") or item.get("id") or
                json.dumps(item, sort_keys=True)  # 最后手段：整体去重
            )
            seen[str(dedup_key)] = item
        return list(seen.values())
    # 对标量类型：直接去重并保序
    return list(dict.fromkeys(items))
```

**测试**: 在 `test_blackboard.py` 中添加一个 `test_deep_merge_dedup_ports` 用例。

---

## 改进 2: 安全加固 — _parse_params 提取 + Shell 安全 ⭐⭐⭐

**目标**: 同时消除代码重复和 shell 注入风险

**投入**: ~40 行代码 | **影响**: 高 — 一箭双雕

### 2a: 把 _parse_params 提升到 BaseAgent

修改 [base_agent.py](file:///d:/Code/OmniSolver/omnisolver/core/base_agent.py)：

```python
class BaseAgent(ABC):
    ...

    @staticmethod
    def parse_params(task: "Task") -> dict[str, Any]:
        """从 Task 的 description 中解析 key=value 参数。"""
        params: dict[str, Any] = {}
        if task.result and isinstance(task.result, dict):
            params.update(task.result)
        for part in task.description.split():
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v
        return params
```

然后在四个 Agent 中删除各自的 `_parse_params`，改用 `self.parse_params(task)`。

### 2b: Executioner 用 shlex 替代裸 shell

修改 [executioner_agent.py](file:///d:/Code/OmniSolver/omnisolver/agents/executioner_agent.py)：

```python
import shlex

async def _run_sandboxed(self, command: str, timeout: float):
    args = shlex.split(command)                # ← 安全解析
    proc = await asyncio.create_subprocess_exec(
        *args,                                  # ← exec 而非 shell
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    ...
```

> ⚠️ 注意：这会导致包含 shell 特殊字符（如 `|`, `&&`）的命令失效。如果确实需要管道，改用 `["sh", "-c", command]` 并对 command 中的用户输入做 `shlex.quote()`。

---

## 改进 3: 并行任务调度 ⭐⭐⭐

**目标**: 独立任务可以同时执行

**投入**: ~60 行代码 | **影响**: 中高 — 大幅提升扫描速度

### 方案: 在 Manager 中引入并行批次

```python
# manager.py — run() 方法中

async def run(self):
    for iteration in range(1, self.max_iterations + 1):
        decision = await self.planner.think(self.blackboard, self.history)

        if decision.should_stop:
            break

        if decision.task is None:
            continue

        # 收集同类型的独立任务（最多 N 个）
        batch = [decision.task]
        for _ in range(self.max_parallel - 1):
            next_task = await self.blackboard.pop_task()
            if next_task and self._can_parallel(next_task, batch):
                batch.append(next_task)
            elif next_task:
                # 放回去
                await self.blackboard.add_task(next_task, agent="manager")
                break

        if len(batch) == 1:
            # 单任务，走原来的逻辑
            result = await self._dispatch(batch[0])
            ...
        else:
            # 并行执行
            results = await asyncio.gather(
                *[self._dispatch(t) for t in batch],
                return_exceptions=True
            )
            ...
```

关键的 `_can_parallel` 判断：

```python
def _can_parallel(self, task, existing_batch):
    """判断 task 是否可以与 batch 中的任务并行执行。"""
    # 规则：同类型 Agent + 目标不同 → 可以并行
    # 例：扫描 10.0.0.1 和扫描 10.0.0.2 可以并行
    # 例：扫描和 exploit 同一目标不能并行
    for existing in existing_batch:
        if self._get_target(task) == self._get_target(existing):
            return False
    return True
```

**Blackboard 已经有 `asyncio.Lock`**，所以并行写入是安全的。

---

## 改进 4: LLM Planner 集成 ⭐⭐⭐⭐⭐

**目标**: 让 Manager 真正"思考"而非执行固定规则

**投入**: ~120 行代码 | **影响**: 极高 — 根本性提升系统智能

### 设计

```python
class LLMPlanner:
    """通过 LLM API 实现的 Planner。"""

    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514"):
        self.client = ...  # Anthropic / OpenAI client

    async def think(self, blackboard, history) -> PlannerDecision:
        # 1. 序列化 Blackboard 状态（精简版，控制 token）
        state_summary = self._summarize_state(blackboard)

        # 2. 构建 prompt
        prompt = f"""你是一个渗透测试专家。当前状态：

{state_summary}

最近 5 步操作历史：
{self._format_history(history[-5:])}

可用的 Agent 和能力：
- recon: port_scan, dir_bruteforce
- auditor: vuln_scan, pattern_match
- executioner: exploit
- pivoter: setup_tunnel, manage_proxy_chain

请分析当前局势并决定下一步行动。输出 JSON：
{{"thought": "你的分析", "agent_type": "...", "action": "...", 
  "task_name": "...", "task_description": "...", "priority": "HIGH/MEDIUM/LOW",
  "should_stop": false, "stop_reason": ""}}"""

        # 3. 调用 LLM
        response = await self.client.chat(prompt)

        # 4. 解析 JSON → PlannerDecision
        return self._parse_response(response)
```

**关键挑战**:
- Token 控制：Blackboard 数据量大时需要摘要
- 输出格式：LLM 可能输出不合法的 JSON → 需要 fallback 到 RuleBasedPlanner
- 延迟：每轮迭代增加 1-3 秒的 API 调用时间

**建议策略**：**混合模式** — 简单决策用 RuleBasedPlanner，复杂局面才调用 LLM：

```python
class HybridPlanner:
    async def think(self, blackboard, history):
        decision = await self.rule_planner.think(blackboard, history)

        # 只在以下情况调用 LLM：
        # 1. 连续 3 次失败（RuleBased 没主意了）
        # 2. 没有待处理任务但有未利用的漏洞
        # 3. 发现新的网段需要战略决策
        if self._needs_llm(decision, history):
            return await self.llm_planner.think(blackboard, history)

        return decision
```

---

## 改进 5: 配置系统 ⭐⭐

**目标**: 消除硬编码常量

**投入**: ~50 行代码 | **影响**: 中低 — 改善运维体验

```python
# omnisolver/core/config.py (新文件)
from dataclasses import dataclass

@dataclass
class OmniSolverConfig:
    # Manager
    max_iterations: int = 100
    max_parallel: int = 5
    stall_threshold: int = 5

    # Executioner
    exploit_timeout: float = 60.0
    max_output_size: int = 50_000

    # Tools
    nmap_timeout: float = 300.0
    dirsearch_timeout: float = 120.0
    nuclei_timeout: float = 120.0

    # LLM (可选)
    llm_api_key: str = ""
    llm_model: str = "claude-sonnet-4-20250514"

    @classmethod
    def from_file(cls, path: str) -> "OmniSolverConfig":
        import json
        with open(path) as f:
            return cls(**json.load(f))
```

然后 Manager、Agent、Tool 通过构造函数接收 config，不再用硬编码常量。

---

## 实施时间线建议

```
Week 1                Week 2               Week 3+
├── 改进①: Dedup      ├── 改进③: 并行       ├── 改进④: LLM Planner
├── 改进②: 安全加固    ├── 改进⑤: 配置系统    │   (持续迭代)
├── 补充测试           ├── 集成测试           │
│                      │                      │
│  低风险，快速见效     │  中等复杂度           │  高复杂度，长期价值
```

---

## 全 7 步学习回顾

```
Step 1: 全景        → 三大核心组件 + 它们如何协作
Step 2: Blackboard  → 数据结构 + 只增不减 + 深度合并
Step 3: Manager     → ReAct 循环 + Planner 可插拔 + 真实 vs 伪动态
Step 4: Agent 对比  → 共同合同 + 数据增值链 + 反馈回路
Step 5: Tool 层     → 模板方法 + 重试策略 + 代理注入链
Step 6: 弱点分析    → 8 个问题 + CTF 实战评估
Step 7: 重构路线图  → 5 个具体改进 + 优先级排序
```

你现在已经从**使用者**变成了**理解者**。下一步是从**理解者**变成**改造者** — 选择路线图中的第一项改进，动手实施。

> 有任何问题，或者想深入某个改进的具体实现，随时告诉我 💪
