# Step 5: Tool 执行层深度解析

## Tool 层在系统中的位置

```
Manager → Agent → 【Tool 层】 → 外部 CLI 进程 → 解析 → 结构化数据 → Blackboard
                  ^^^^^^^^^^^
                  我们在这里
```

Tool 层是 Agent 和外部世界之间的**翻译器**。它把"扫描这个 IP"变成 `nmap -sS -oX - 10.0.0.1`，把 nmap 的 XML 输出变成 Python dict。

> **类比**：Agent 是军官，Tool 是军官手里的武器。军官不需要知道枪的内部结构，只需要瞄准、扣扳机、看结果。

---

## BaseTool 的设计模式

打开 [base_tool.py](file:///d:/Code/OmniSolver/omnisolver/tools/base_tool.py)，它使用了经典的 **模板方法模式（Template Method Pattern）**：

```
BaseTool (ABC)
    │
    │ 固定的框架方法（子类不能改）：
    │ ├── execute()        → 完整的执行流程
    │ ├── _run_subprocess() → async 进程管理
    │ └── _replace_flags()  → 重试时替换命令参数
    │
    │ 可变的钩子方法（子类必须实现）：
    │ ├── build_command()   → 生成 CLI 命令
    │ ├── parse_output()    → 解析输出
    │ └── inject_proxy()    → 代理注入（可选覆盖）
    │
    ▼
 NmapTool / DirsearchTool / NucleiTool
    └── 只需要关心：怎么构建命令 + 怎么解析输出
```

为什么这样设计？因为**所有外部工具的执行流程都是相同的**：

```
构建命令 → 启动进程 → 等待输出 → 超时管理 → 解析 → 重试？
```

不同的只是"构建什么命令"和"怎么解析输出"。BaseTool 把共同部分固定，差异部分留给子类。

---

## execute() 方法：完整的执行生命周期

这是整个 Tool 层最重要的方法。让我一步步拆解：

```python
async def execute(self, task_params, *, retry_strategy=None):
```

### 第 1 步：准备重试方案

```python
strategy = retry_strategy or RetryStrategy()
base_args = self.build_command(task_params)       # ← 子类实现

# 构建一个 flag 集列表：[None, 替代方案1, 替代方案2, ...]
# None 表示"用原始命令"
flag_sets = [None] + [flags for flags in strategy.alternative_flags]

# 实际尝试次数 = min(1 + max_retries, 可用的 flag 集数量)
total_attempts = min(1 + strategy.max_retries, len(flag_sets))
```

**为什么取 min？** 如果你配置了 `max_retries=5` 但只提供了 2 套替代 flag，那最多也只能尝试 3 次（原始 + 2 套替代）。

### 第 2 步：循环尝试

```python
for attempt_idx in range(total_attempts):
    args = list(base_args)

    # 非首次尝试 → 替换 flag
    if attempt_idx > 0 and flag_sets[attempt_idx] is not None:
        args = self._replace_flags(args, flag_sets[attempt_idx])

    # 代理注入
    if self._proxy:
        args = self.inject_proxy(args, self._proxy)

    # 执行子进程
    result = await self._run_subprocess(args, strategy.timeout, attempt_idx + 1)

    if result.success:
        # 成功 → 解析输出 → 返回
        result.parsed_data = self.parse_output(result.stdout, result.stderr)
        return result

    # 失败 → 延迟 → 下一次重试
    if attempt_idx < total_attempts - 1:
        await asyncio.sleep(strategy.retry_delay)
```

### 用 NmapTool 的重试策略举例

```python
# NmapTool.default_retry
RetryStrategy(
    max_retries=2,
    retry_delay=2.0,
    alternative_flags=[
        ["-sT", "-oX", "-"],               # 替代方案 1: TCP 连接扫描
        ["-Pn", "-sT", "-oX", "-"],        # 替代方案 2: 跳过主机发现 + TCP
    ],
    timeout=300.0
)
```

实际执行过程：

```
尝试 1: nmap -sS -oX - 10.0.0.1          ← SYN 扫描（需要 root 权限）
  失败（权限不足）→ 等待 2 秒
  ↓
尝试 2: nmap -sT -oX - 10.0.0.1          ← TCP 连接扫描（不需要 root）
  失败（主机拒绝 ping）→ 等待 2 秒
  ↓
尝试 3: nmap -Pn -sT -oX - 10.0.0.1     ← 跳过 ping + TCP 连接
  成功！→ 解析 XML → 返回 ToolResult
```

> **设计智慧**：每次重"重试"不是**重复相同的命令**，而是用**不同的策略**。这模仿了人类运维的思路："SYN 扫不了？试试 TCP 连接。还不行？跳过 ping 发现。"

---

## _replace_flags()：flag 替换的策略

```python
@staticmethod
def _replace_flags(args, new_flags):
    # args = ["nmap", "-sS", "-oX", "-", "10.0.0.1"]
    #
    # 规则：
    # 1. 第一个元素 = 程序名（保留）
    # 2. 以 "-" 开头的 = flag（替换掉）
    # 3. 第一个不以 "-" 开头的及之后 = 位置参数（保留）

    program = [args[0]]                    # ["nmap"]
    positional = ["10.0.0.1"]              # 位置参数
    # flag 被丢弃，用 new_flags 替代

    return program + new_flags + positional
    # → ["nmap", "-sT", "-oX", "-", "10.0.0.1"]
```

**局限**：这个启发式方法假设"所有 flag 都在位置参数之前"。对大多数安全工具成立，但如果某个工具在位置参数后面也有 flag，就会出问题。

---

## _run_subprocess()：异步进程管理

```python
async def _run_subprocess(self, args, timeout, attempt):
    start = time.monotonic()
    try:
        # 启动异步子进程
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        # 带超时地等待完成
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )

        return ToolResult(
            success=(exit_code == 0),
            stdout=stdout.decode(errors="replace"),
            ...
        )

    except asyncio.TimeoutError:
        proc.kill()         # ← 超时就杀掉进程
        return ToolResult(success=False, stderr="Timed out")

    except FileNotFoundError:
        return ToolResult(success=False, stderr="Tool binary not found")
```

**三层防护**：

```
┌────────────────────────────┐
│ 1. FileNotFoundError       │  工具没安装？
│    → 立即返回错误           │
├────────────────────────────┤
│ 2. TimeoutError            │  进程卡死？
│    → kill 进程 + 返回错误   │
├────────────────────────────┤
│ 3. 任何其他异常             │  未预料的问题？
│    → 捕获 + 返回错误        │
└────────────────────────────┘
     绝不让异常逸出到 Agent 层
```

> 注意用的是 `create_subprocess_exec`（参数列表）而非 `create_subprocess_shell`（字符串）。这更安全 — 避免了 shell 注入风险。对比 Executioner 用的 `create_subprocess_shell`。

---

## 代理注入链

```
Manager._inject_proxy_into_agent()
    │
    │ 读取 blackboard.network_topology.proxy_chain
    │ 取最后一个 proxy URL: "socks5://127.0.0.1:1080"
    │ 写入 agent._nmap._proxy = "socks5://..."
    │
    ▼
BaseTool.execute()
    │
    │ if self._proxy:
    │     args = self.inject_proxy(args, self._proxy)
    │
    ▼
BaseTool.inject_proxy()（默认实现）
    │
    │ return ["proxychains4", "-q"] + args
    │ 即：proxychains4 -q nmap -sS -oX - 10.0.0.1
    │
    ▼
NucleiTool.inject_proxy()（覆盖实现）
    │
    │ return args + ["-proxy", proxy]
    │ 即：nuclei -t ... -proxy socks5://127.0.0.1:1080
    │
    ▼ 不同工具用不同方式支持代理
```

**为什么默认用 proxychains4？** 因为大多数安全工具不原生支持 SOCKS 代理。proxychains4 通过 LD_PRELOAD 劫持 socket 系统调用，强制所有出站流量走代理 — 这是一种**透明代理**方案，工具本身不需要知道代理的存在。

但有些工具（如 nuclei）原生支持 `-proxy` 参数，这时候用原生方式更可靠。所以 `inject_proxy` 被设计为**可覆盖**的钩子。

---

## 三个具体 Tool 的解析器对比

| | NmapTool | DirsearchTool | NucleiTool |
|---|---|---|---|
| **输出格式** | XML (`-oX -`) | JSON / JSONL | JSONL |
| **解析库** | `xml.etree.ElementTree` | `json.loads` | 逐行 `json.loads` |
| **解析容错** | `ET.ParseError` → 返回 raw | JSON 失败 → 尝试 JSONL → 返回 raw | 跳过非 JSON 行 |
| **输出结构** | `{hosts: {ip: {ports, os}}}` | `{paths: [{url, status}]}` | `{findings: [{template, severity}]}` |
| **代理注入** | proxychains4 前置 | proxychains4 前置 | 原生 `-proxy` 参数 |

### 解析容错的设计理念

```python
# NmapTool.parse_output
try:
    root = ET.fromstring(stdout)
except ET.ParseError:
    return {"hosts": {}, "raw_stdout": stdout}    # ← 降级：返回原始文本

# DirsearchTool.parse_output
try:
    data = json.loads(stdout)                      # 尝试 JSON
except json.JSONDecodeError:
    for line in stdout.strip().splitlines():        # 降级：尝试 JSONL
        try:
            paths.append(json.loads(line))
        except json.JSONDecodeError:
            continue                                # 降级：跳过坏行
```

> **原则：永远不因为解析失败而丢失数据。** 最坏情况下，`raw_stdout` 还在 ToolResult 里，Agent 或人类可以手动分析。

---

## ToolResult 数据流的完整路径

```
NmapTool.execute()
    ↓
ToolResult {
    success: true
    exit_code: 0
    stdout: "<xml>...</xml>"
    stderr: ""
    parsed_data: {                    ← parse_output() 产出
        "hosts": {
            "10.0.0.1": {
                "ports": [
                    {"port": 80, "state": "open", "service": "http",
                     "product": "nginx", "version": "1.19.0"}
                ],
                "os": "Linux"
            }
        }
    }
    execution_time: 12.3
    command: "nmap -sS -oX - 10.0.0.1"
    attempt: 1
}
    ↓
ReconAgent._port_scan()
    ↓
    从 parsed_data["hosts"] 提取数据
    ↓
    blackboard.add_host("10.0.0.1", {...})
    ↓ 
Blackboard._hosts["10.0.0.1"] = {ports, os, services}
```

---

## 🧪 理解检测

1. **BaseTool.execute() 方法中，如果 `parse_output()` 抛出异常，数据会丢失吗？**
   （提示：看 execute() 中解析成功后的 try/except）

2. **当前的 `_replace_flags` 方法有一个边界情况：如果 nmap 的参数是 `nmap -p 80 10.0.0.1`，其中 `80` 不以 `-` 开头但它其实是 `-p` 的参数而非位置参数。这会被正确处理吗？**

3. **你觉得 `ToolResult` 有没有必要记录 `command` 字段？它增加了什么价值？**

准备好了就告诉我，我们进入 **Step 6: 弱点分析（批判性审视）** 🎯
