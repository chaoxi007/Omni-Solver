# Step 4: Agent 设计对比分析

## 统一的 Agent 合同

在深入每个 Agent 之前，先理解它们共同遵守的**合同**（Contract）。

所有 Agent 继承自 [BaseAgent](file:///d:/Code/OmniSolver/omnisolver/core/base_agent.py)：

```python
class BaseAgent(ABC):
    agent_type: str = ""                    # 身份标识，如 "recon"

    @property
    def capabilities(self) -> list[str]: ...  # 能力清单

    @abstractmethod
    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult: ...
```

每个 Agent 的 `run()` 方法遵循**完全相同的处理模式**：

```
run(task, blackboard)
    │
    ├─ 1. 解析参数：_parse_params(task) → dict
    │     从 task.description 中提取 key=value 对
    │
    ├─ 2. 路由到子动作：根据 action 参数分发
    │     if action == "port_scan": ...
    │     elif action == "dir_bruteforce": ...
    │
    ├─ 3. 调用工具（如有）：await tool.execute(params)
    │
    ├─ 4. 写入 Blackboard：await blackboard.add_xxx(...)
    │
    └─ 5. 返回 AgentResult：
          {success, data, errors, new_tasks}
```

> **注意 `_parse_params` 在四个 Agent 中是复制粘贴的。** 这是一个代码重复的味道（code smell），理想情况下应该放进 `BaseAgent`。我们在 Step 7 讨论。

---

## 四个 Agent 逐一拆解

### 1. ReconAgent — 侦察兵 👀

**文件**: [recon_agent.py](file:///d:/Code/OmniSolver/omnisolver/agents/recon_agent.py)

```
角色：信息的"源头"。没有 Recon 的发现，后续 Agent 就无米之炊。

    ┌──────────────────────────────────────┐
    │ ReconAgent                           │
    │                                      │
    │ 输入：target IP / URL                │
    │                                      │
    │ 工具：NmapTool      DirsearchTool    │
    │        ↓                 ↓           │
    │      端口扫描          目录爆破       │
    │        ↓                 ↓           │
    │ 写BB：add_host()    update_host()    │
    │        ↓                 ↓           │
    │ 发射：audit_* 任务  audit_path_* 任务│
    └──────────────────────────────────────┘
```

**两个子动作的对比**：

| | `port_scan` | `dir_bruteforce` |
|---|---|---|
| **工具** | NmapTool | DirsearchTool |
| **写 BB** | `add_host(ip, {ports, os, services})` | `update_host(ip, {discovered_paths})` |
| **发射任务条件** | 端口开放 + 是 HTTP 类服务 | 路径状态码 200/301/302 + 包含关键词 (admin, api...) |
| **发射给** | auditor (`vuln_scan`) | auditor (`vuln_scan`) |
| **优先级** | HIGH | MEDIUM |

**设计亮点**：`_extract_services()` 把 nmap 的原始端口数据转成 `{"80": "http (nginx 1.19)"}` 格式，方便 Auditor 后续做模式匹配。

**局限**：`_ip_from_url()` 用 `urlparse` 做 best-effort 的 IP 提取，对非标准 URL 可能失败。

---

### 2. AuditorAgent — 分析师 🔍

**文件**: [auditor_agent.py](file:///d:/Code/OmniSolver/omnisolver/agents/auditor_agent.py)

```
角色：在 Recon 的原始数据上"炼金"，产出有置信度的漏洞线索。

    ┌──────────────────────────────────────┐
    │ AuditorAgent                         │
    │                                      │
    │ 输入：target URL / host data from BB │
    │                                      │
    │ 工具：NucleiTool    (无工具)          │
    │        ↓                 ↓           │
    │     模板扫描         正则匹配         │
    │        ↓                 ↓           │
    │ 写BB：add_vulnerability()            │
    │        ↓                 ↓           │
    │ 发射：exploit_* 任务（仅 high/crit） │
    └──────────────────────────────────────┘
```

**两个子动作的区别很大**：

| | `vuln_scan` | `pattern_match` |
|---|---|---|
| **工具** | NucleiTool（外部进程） | 无工具（纯 Python 正则） |
| **数据源** | 扫描目标 URL | 读 Blackboard 中的 hosts 数据 |
| **匹配逻辑** | nuclei 模板引擎 | `KNOWN_VULNERABLE_PATTERNS` 正则列表 |
| **置信度** | nuclei 自带评级 | 预定义 confidence 值 (0.5~0.85) |

**`pattern_match` 的工作方式值得细看**：

```python
# 1. 从 Blackboard 读取所有主机
hosts = await blackboard.get_section("hosts")

# 2. 把每台主机的数据"压平"成一条可搜索的字符串
searchable = self._build_searchable(host_data)
# 例如："http nginx 1.19.0 22 ssh OpenSSH 8.2"

# 3. 用正则匹配已知漏洞模式
for pattern_info in KNOWN_VULNERABLE_PATTERNS:
    if re.search(pattern_info["pattern"], searchable):
        # 匹配！写入漏洞
```

> 还记得 Phase 2 的那个 bug 吗？`_build_searchable()` 产生 `"Apache 2.4.49"`（空格），但正则写的是 `Apache/2.4.49`（斜杠）。这就是为什么**测试如此重要** — 它暴露了两个组件之间的接口不匹配。

---

### 3. ExecutionerAgent — 突击手 🔫

**文件**: [executioner_agent.py](file:///d:/Code/OmniSolver/omnisolver/agents/executioner_agent.py)

```
角色：把漏洞线索"变现"为实际的权限或证据。

    ┌──────────────────────────────────────────┐
    │ ExecutionerAgent                          │
    │                                          │
    │ 输入：target, vuln_type, command(可选)    │
    │                                          │
    │ 无专用 Tool — 直接用 subprocess          │
    │        ↓                                 │
    │    _run_sandboxed(command, timeout)       │
    │        ↓                                 │
    │    _analyse_output(stdout, stderr, code)  │
    │        ↓                                 │
    │  ┌─────────────┐  ┌─────────────────┐    │
    │  │ 成功         │  │ 失败            │    │
    │  │ → add_cred   │  │ → _handle_failure│   │
    │  │ → add_vuln   │  │ → new_tasks     │    │
    │  │   (exploited)│  │   (re-scan)     │    │
    │  └─────────────┘  └─────────────────┘    │
    └──────────────────────────────────────────┘
```

**它是系统中最复杂的 Agent**，有三个独特设计：

#### 设计 1: 沙箱执行

```python
async def _run_sandboxed(self, command, timeout):
    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
```

注意它用的是 `create_subprocess_shell`（而非 `_exec`）。这允许传入完整的 shell 命令字符串，但**有安全风险**（命令注入）。这是一个有意的 trade-off — 灵活性 > 安全性，因为渗透测试本身就需要执行"危险"命令。

#### 设计 2: 输出分析（关键词匹配）

```python
_analyse_output(stdout, stderr, exit_code)

    检测顺序（优先级从高到低）：
    ┌───────────────────────────────────────┐
    │ "403 forbidden"  → access_denied      │  先检查失败
    │ "waf", "blocked" → waf_detected       │
    │ "401", "login failed" → auth_failed   │
    │ "connection refused" → connection_error│
    ├───────────────────────────────────────┤
    │ "shell", "flag{", "pwned" → 成功！    │  再检查成功
    │ exit_code == 0           → 可能成功   │
    └───────────────────────────────────────┘
```

> **设计选择**：失败模式**优先**于成功检测。为什么？因为一个返回 exit_code=0 的命令可能只是 curl 成功连接了，但返回了 403 页面。"页面内容说 403"比"进程退出码是 0"更重要。

#### 设计 3: 失败驱动的任务发射

```
_handle_failure(analysis, params, task)

    failure_type        →  发射什么任务
    ────────────────────────────────────
    access_denied (403) →  recon/dir_bruteforce (HIGH)
                        +  auditor/pattern_match (HIGH)

    waf_detected        →  auditor/vuln_scan (MEDIUM)

    auth_failed         →  recon/dir_bruteforce (MEDIUM)

    connection_error    →  recon/port_scan (MEDIUM)
```

注意所有发射的任务都设了 `parent_id=task.id`。这建立了**任务之间的父子关系**，方便追溯"这个 recon 任务是因为哪个 exploit 失败而产生的"。

---

### 4. PivoterAgent — 工兵 🌐

**文件**: [pivoter_agent.py](file:///d:/Code/OmniSolver/omnisolver/agents/pivoter_agent.py)

```
角色：打通网络路径，让其他 Agent 能触达内网目标。

    ┌──────────────────────────────────────────┐
    │ PivoterAgent                              │
    │                                          │
    │ 三个子动作：                              │
    │                                          │
    │ setup_tunnel                             │
    │   └─ SSH -D / chisel → socks5 proxy      │
    │   └─ 写 BB: network_topology             │
    │                                          │
    │ manage_proxy_chain                       │
    │   └─ 读 BB: 当前 proxy_chain             │
    │   └─ 添加新跳板 / 移除死节点              │
    │   └─ 写 BB: 更新后的 proxy_chain          │
    │                                          │
    │ check_reachability                       │
    │   └─ TCP 连接测试                         │
    │   └─ 可达 → 发射 recon/port_scan 任务     │
    └──────────────────────────────────────────┘
```

Pivoter 是**唯一一个不使用 BaseTool 子类的 Agent**（和 Executioner 一样直接用 subprocess），因为隧道工具（ssh, chisel）的交互模式与"执行—解析输出"的模式不同 — 它们是**长驻后台进程**。

---

## 四 Agent 全面对比

| 维度 | Recon | Auditor | Executioner | Pivoter |
|---|---|---|---|---|
| **角色** | 侦察兵 | 分析师 | 突击手 | 工兵 |
| **Tool 使用** | NmapTool + DirsearchTool | NucleiTool + 正则 | 裸 subprocess | 裸 subprocess |
| **主要读 BB** | — | hosts | (通过 task params) | network_topology |
| **主要写 BB** | hosts | vulnerabilities | credentials, vulnerabilities | network_topology |
| **发射新任务** | → auditor | → executioner | → recon, auditor | → recon |
| **失败处理** | 返回错误 | 返回错误 | **智能重规划** | 返回错误 |
| **代码复杂度** | 中 (215行) | 中高 (240行) | **最高 (363行)** | 高 (350行) |
| **安全风险** | 低 | 低 | **高**（shell exec） | 中（shell exec） |

---

## Agent 之间的数据流向

```
          ┌────────┐
          │ Recon  │
          │ Agent  │
          └───┬────┘
              │ 写入 hosts
              │ {ports, os, services, paths}
              ▼
    ┌─────────────────┐
    │   Blackboard    │
    │  ┌───────────┐  │
    │  │  hosts     │◄─── Pivoter 写入 network_topology
    │  │  vulns     │         ↑
    │  │  creds     │         │ 代理注入
    │  │  topology  │─────────┘
    │  └───────────┘  │
    └──────┬──────────┘
           │ 读取 hosts
           ▼
    ┌──────────┐
    │ Auditor  │
    │  Agent   │
    └────┬─────┘
         │ 写入 vulnerabilities
         │ {type, severity, confidence}
         ▼
    ┌─────────────────┐
    │   Blackboard    │
    └──────┬──────────┘
           │ 读取 vulns（通过 task params）
           ▼
    ┌──────────────┐
    │ Executioner  │
    │    Agent     │
    └──────┬───────┘
           │ 写入 credentials + vulnerabilities(exploited)
           │
           │ 失败？→ 发射 recon/auditor 任务
           │         (形成反馈回路 ↩)
           ▼
         完成
```

**关键洞察**：这不是简单的线性流水线。Executioner 的失败处理创造了**反馈回路** — 数据可以从"下游"流回"上游"。这就是 ReAct 循环的价值：它让系统能**从失败中学习并调整策略**。

---

## 🧪 理解检测

1. **Executioner 和 Pivoter 都直接用 subprocess 而不是 BaseTool。这样做失去了什么能力？**
   （提示：BaseTool 提供了哪些 Executioner 自己重新实现了的功能？）

2. **AuditorAgent 的 `pattern_match` 从 Blackboard 读取 hosts 数据。如果此时 Recon 还没跑过（hosts 是空的），会发生什么？这是一个 bug 还是 feature？**

3. **四个 Agent 都有一个相同的 `_parse_params` 静态方法。如果你要消除这个重复，你会怎么做？有哪些选项？**

准备好了就告诉我，我们进入 **Step 5: Tool 执行层深度解析** 🔧
