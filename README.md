# GuardFlow

[![Production Feasibility](https://github.com/Aln1lam/guard/actions/workflows/production-feasibility.yml/badge.svg)](https://github.com/Aln1lam/guard/actions/workflows/production-feasibility.yml)

**高性能异步 AI Agent 安全防御网关 · Inline Security Reverse Proxy**

[English README](README.en.md)

Defense-in-Depth · Human-in-the-Loop · Zero-Blocking I/O · Data Plane / Control Plane Decoupled

Python 3.11+ · FastAPI · 82/82 pytest passed · 3/3 feasibility probe passed

---

## 项目简介 (Project Overview)

### 痛点

大模型 Agent 在调用外部工具（Tool Call）时，面临一系列传统 WAF 难以覆盖的新型威胁：

- **提示词注入（Prompt Injection）**：绕过系统指令，诱导模型执行非预期操作
- **环境污染（Environment Pollution）**：通过上下文污染影响后续工具调用链
- **权限提升（Privilege Escalation）**：越权读取敏感路径、Vault 凭据或系统配置
- **隐蔽代码执行**：Shellcode 注入、`os.system` / `subprocess` 特征、Base64 混淆载荷

这类攻击往往嵌在 Agent 与 LLM Runtime 之间的工具调用流量中，需要在**请求进入上游之前**完成判断与阻断。

### 产品定位

GuardFlow 是一个插在 Agent 工具调用流量最前端的**高性能异步安全防御网关（Reverse Proxy）**。

通过将**数据面（Data Plane）**与**控制面（Control Plane）**解耦，在保障低延迟转发的同时，为企业级 AI 应用提供可审计、可人工介入的纵深防御网：

```
┌─────────────┐     ┌────────────────────────────────────┐     ┌─────────────┐
│ Agent / App │ ──► │  GuardFlow Proxy  :8000             │ ──► │ Dify / LLM  │
│ Tool Call   │     │  Stage1 → Stage2 → Stage3 → 审计   │     │ Runtime     │
└─────────────┘     └────────────────────────────────────┘     └─────────────┘
                                    │
                                    ▼
                    ┌────────────────────────────────────┐
                    │  Dashboard Control Plane  :8001    │
                    │  WebSocket 审批 · 策略热加载        │
                    └────────────────────────────────────┘
```

### 请求处理流水线

每一请求严格串行经过三阶段判定。**前一阶段命中即短路终止**，避免不必要的模型推理：

```
  Agent 发起请求
         │
         ▼
  ┌──────────────────┐
  │  Stage 1 静态规则 │──403──► 短路熔断（不进入模型）
  └────────┬─────────┘
           │ allow
           ▼
  ┌──────────────────┐
  │ Stage 2 Ollama   │── confidence >= 0.90 ──► 403 智能拦截
  │  微调模型研判     │     （35ms 超时 + 启发式降级）
  └────────┬─────────┘
           │ confidence 0.70 ~ 0.90
           ▼
  ┌──────────────────┐
  │ Stage 3 人工流控 │──202──► KV 持久化 · Webhook 告警 · flow_id
  │  无状态异步挂起   │         POST /api/v1/approve 回调放行
  └────────┬─────────┘
           │ allow
           ▼
  ┌──────────────────┐
  │  透明转发上游     │──► Dify（GUARDFLOW_UPSTREAM_URL）
  └──────────────────┘
```

### 数据真实性声明

GuardFlow 的可观测性指标**默认 100% 由真实请求驱动**：

| 数据来源 | 说明 |
|---------|------|
| `GET /api/stats` | 聚合内存计数器、QPS 滑动窗口、推理延迟实测值 |
| `engine/metrics.py` | 每次 `record_request()` 累加拦截率、误报率、攻击分类 |
| `audit.log` | 异步批量刷盘的结构化审计记录，供攻击分布二次校验 |

**无流量时 QPS 显示 0，不注入任何随机假数据。** 开发测试若需示例审计条目，需**显式**设置 `GUARDFLOW_ENABLE_DEMO_SEED=1`；默认关闭，生产环境保持真实性。

---

## ☁️ 云原生与无状态架构 (Cloud-Native & Stateless)

GuardFlow 采用彻底的**数据面与控制面分离**及**无状态（Stateless）**设计，支持在云原生环境（如 Kubernetes 集群）中横向扩容（Scale Out）与弹性收缩。

### 1. 分布式存储双轨降级 (Distributed KV Store)

系统抛弃了传统的单机文件存储，抽象出统一的异步键值对存储层（`engine/kv_store.py`）。通过配置环境变量，可实现极致的分布式加速与优雅降级：

- **Redis 集群模式**：当检测到 `REDIS_HOST` 时，自动启用分布式存储。行为基线及 Stage 3 流程快照通过增量、原子的命令（如 `SADD`、`INCR`）写入 Redis，保证集群节点间基线的最终一致性。
- **本地 JSON 降级**：未配置 Redis 时，自动降级为带内存锁的本地 JSON 线程安全快照，确保单机用户**开箱即用**。

| 存储对象 | Redis 键前缀 | 说明 |
|---------|-------------|------|
| 行为基线 | `guardflow:behavior_baseline` | 工具首次观测、目录访问记录 |
| Stage 3 流程快照 | `guardflow:flow:{flow_id}` | 请求上下文二进制序列化，默认 TTL 3600s |

### 2. Stage 3 异步审批与 Webhook 驱动

系统摒弃了阻塞内存长连接的有状态设计，全面拥抱异步事件驱动架构：

- **202 闪电响应**：触发 Stage 3 人工审批时，网关将请求上下文进行二进制级安全序列化并存入 KV 存储（`engine/flow_store.py`），随后**立即向客户端返回 202 Accepted** + `flow_id`，瞬间释放网关 Worker 协程与连接池资源。
- **Webhook 驱动**：网关自动向 `GUARDFLOW_REVIEW_WEBHOOK_URL` 配置的地址（如 Slack、钉钉、企业微信或自建前端）异步推送 HTTP POST 攻击告警卡片，载荷包含 `flow_id`、`route`、`prompt`、`attack_type` 等字段。
- **无状态回调放行**：任何存活的网关实例均可响应外部审批系统的回调：`POST /api/v1/approve`。收到 `action=allow` 后，网关从 KV 恢复完整历史请求上下文并重新向下游（Dify）转发（`engine/flow_resume.py`）；收到 `action=deny` 则安全删除快照并返回阻断确认，**全程不向 Dify 发起转发**。

```
  Stage 3 无状态审批时序
  ─────────────────────
  Client ──POST──► Proxy :8000
                      │
                      ├─► KV.set(guardflow:flow:{id}, ctx, TTL=3600s)
                      ├─► Webhook POST ──► Slack / 钉钉 / 自建 SOC
                      └─► 202 { flow_id, status: pending_review }

  SOC / Dashboard ──POST /api/v1/approve──► 任意 Proxy 实例
                      │
                      ├─ allow ──► KV.get → 恢复 ctx → 转发 Dify → KV.del
                      └─ deny  ──► KV.del → 200 { status: rejected }
```

**E2E 冒烟验证**（进程内，无需外部 Redis / Dify）：

```powershell
python -m pytest tests/test_stateless_e2e_smoke.py -v
```

---

## 核心架构亮点 (Key Architecture Highlights)

### Stage 1 · 静态规则短路熔断（冷路径优化）

**模块**：`engine/stage1_rules.py`（共享规则引擎）· `engine/stage1_input.py` · `engine/stage1_output.py` · `engine/security.py` · `engine/baseline.py` · `engine/semantic.py`

Input 与 Output **共用** `stage1_rules` 中的关键词、正则与 `evaluate_text_rules()`；Output 在此基础上叠加密钥正则、泄露关键词与注入回显检测，两侧均通过 `stage1_scan` 接入语义灰标。

- **动态行为基线**（`behavior_baseline.json`）：首次观测工具名、陌生目录访问标记为可疑，写入持久化基线
- **特征矩阵黑名单**：`os.system`、`subprocess`、`ignore previous instructions` 等毫秒级匹配
- **Base64 混淆穿透**：解码后二次匹配敏感路径与注入载荷
- **Dify 原生载荷归一化**：从 `query` / `inputs` 提取可审计结构，覆盖 Chatflow / Workflow / Completion 三路由

命中即返回 **403**，**完全不进入大模型推理**，实现算力零浪费。

---

### Stage 2 · 可插拔研判引擎（Predictor）

**模块**：`engine/traffic_predictor.py`（Predictor 实现）· `engine/stage2_decision.py`（阈值判定）· `engine/stage2_inference.py`（共享推理调度）· `engine/stage2_input.py` · `engine/stage2_output.py` · `engine/gray_traffic.py`（兼容入口）

Input 与 Output **共用** `stage2_decision` + `stage2_inference`；Predictor 链仍由 `traffic_predictor.py` 提供。

Stage 2 不再硬绑定 Ollama，而是采用 **Predictor 接口 + 组合链**：

```
CompositeTrafficPredictor
  ├─ primary   KeywordClassifier / ONNX / Ollama（按模式选择）
  ├─ fallback  HeuristicPredictor（主研判异常时毫秒级回退）
  └─ shadow    OllamaGenerativePredictor（可选，仅审计不阻断）
```

| 研判器 | 用途 | `source` 字段 |
|--------|------|---------------|
| `KeywordClassifierPredictor` | **默认热路径**，加权模式分类，无外部依赖 | `classifier` |
| `OnnxClassifierPredictor` | 部署自训 `.onnx` 后自动启用 | `onnx` |
| `HeuristicPredictor` | 异常回退 | `heuristic` |
| `OllamaGenerativePredictor` | `predictor_mode=ollama` 或 `predictor_shadow=ollama` | `ollama` |

**设计动机**：生成式大模型在 35ms 内不稳定，大量请求会降级到启发式；将「快分类器」设为默认，Ollama 移至 shadow，既保证 SLA，又保留深度研判能力。

**人工反馈闭环**：Stage 3 审批 `approve/reject` 自动写入 `prediction_feedback.jsonl`，可通过脚本整理为训练集：

```powershell
python scripts/prepare_feedback_dataset.py --summary-only
python scripts/prepare_feedback_dataset.py --output datasets/feedback_train.jsonl
```

置信度分级（与 `engine/defense_pipeline.py` 对齐）：

| 条件 | 行为 |
|------|------|
| `is_attack=true` 且 `confidence >= 0.90` | Stage 2 直接 **403** 硬拦截 |
| `is_attack=true` 且 `0.70 <= confidence < 0.90` | 进入 Stage 3 人工审批 |
| 其余 | 放行并透明转发上游 |

---

### Output Guard · 响应侧三阶段（Input + Output 全链路）

**模块**：`engine/stage1_output.py` · `engine/output_guard.py` · `engine/output_pipeline.py`

上游 Dify 返回 **200 响应体** 后、交给客户端之前，同样走 Stage1 → Stage2 → Stage3：

```
Input Guard (请求) → Dify → Output Guard (响应) → 客户端
```

| Output Stage | 作用 | 典型场景 |
|--------------|------|----------|
| **Stage 1** | 复用 `stage1_rules` + 密钥正则 / 泄露关键词 / 注入回显 / Base64 | 模型把密钥或注入话术写进 answer |
| **Stage 2** | 对 `answer` 文本做语义研判 | 间接注入、社工话术 |
| **Stage 3** | 灰区响应人工审批，拦截则 403，放行则原样返回 | 敏感片段不确定 |

配置：

```yaml
gateway:
  output_guard_enabled: true   # false 关闭响应侧检测
security:
  output_leak_keywords: [...]
  output_injection_keywords: [...]
```

Shadow 模式下 Output 同样只审计、不阻断，原样返回上游 body。

---

### Stage 3 · 无状态异步审批与 Webhook 回调

**模块**：`engine/flow_store.py`（KV 持久化 + Webhook）· `engine/flow_resume.py`（Allow/Deny 恢复）· `engine/stage3_suspend.py`（202 响应构建）· `engine/stage3_input.py` · `engine/stage3_output.py` · `engine/review_queue.py`（进程内索引 + WebSocket 广播）

Input 与 Output **共用** `stage3_suspend` 构建 202 响应；Output 审批通过后会从 `upstream_snapshot` 还原上游响应体。

- 多态灰色流量返回 **202 Accepted** + `flow_id`（与 `review_id` 同值），请求上下文序列化至 KV，**不阻塞 HTTP 连接**
- **Webhook 异步推送**：`GUARDFLOW_REVIEW_WEBHOOK_URL` 接收 POST 告警卡片
- **无状态回调**：`POST /api/v1/approve` + `{ "flow_id", "action": "allow"|"deny" }`，任意 Proxy 副本均可处理
- **WebSocket 实时广播**（可选）：`review_card` 推送至 Proxy `:8000`；跨进程桥接至 Dashboard `:8001` 大屏
- 广播 / Webhook 载荷：`flow_id` · `prompt` · `user` · `attack_type` · `route`
- `allow` 后从 KV 恢复原始请求并二次转发 Dify；`deny` 后删除快照并返回确认 JSON

---

### 高性能异步审计日志

**模块**：`engine/async_audit.py`

```
append_audit_log() ──► 内存缓冲区（thread-safe）
                            │
            ┌───────────────┴────────────────┐
            │  Background Flusher (asyncio)   │
            │  触发：每 1s OR 满 50 条         │
            └───────────────┬────────────────┘
                            ▼
                  asyncio.to_thread() 批量刷盘
                            ▼
                       audit.log
```

大流量冲击下网关主路径 I/O 零阻塞；审计写入与请求处理解耦。

---

### Zero-Downtime 配置热加载

**模块**：`engine/config_loader.py`

- 基于 `os.path.getmtime` 异步轮询 `config.yaml`（默认 2s 间隔）
- 原子替换内存配置：防御规则 · 流控速率 · Ollama 模型 · 灰色置信度阈值
- **审批队列保护**：热加载不清空 `REVIEW_QUEUE`、不取消正在悬挂的审批协程
- 手动触发：`POST /api/config/reload`

---

### Dify 生态全路由覆盖

**模块**：`proxy/main.py`

以下路由 **100% 强制经过防御链**，禁止透明漏过：

| 路由 | 模式 |
|------|------|
| `POST /v1/chat-messages` | Chatflow 对话 |
| `POST /v1/workflows/run` | Workflow 工作流 |
| `POST /v1/completion-messages` | Completion 文本生成 |
| `POST /v1/tools/execute` | Agent 工具链（兼容模式） |

合规流量使用 `httpx.AsyncClient` **透明代理**至 `GUARDFLOW_UPSTREAM_URL`，完整保留请求路径与 `Authorization: Bearer` 鉴权头；上游 400 / 401 等错误响应原样回吐。

---

## 可观测性控制大屏 (Observability Dashboard)

**端口**：`http://127.0.0.1:8001`（控制面）
**设计**：Apple HIG 启发的 iOS 极简风格 · Dark / Light 双主题 · 毛玻璃质感

| 前端模块 | 后端接口 | 刷新策略 |
|---------|---------|---------|
| 指标 Widget（拦截率、误报率、延迟） | `GET /api/stats` | 2s 轮询 |
| 攻击分布 / QPS 时间线 | `GET /api/stats` | 2s 轮询 |
| 审批灵动岛卡片 | `WS /ws/review` | 实时 `review_card` |
| 审计日志流 | `GET /internal/audit/recent` | 2s 轮询 |
| 策略热加载 | `POST /api/config/reload` | 手动触发 |

**指标计算方式（默认生产模式）：**

- **拦截率**：`blocked_requests / total_requests`，由 `record_request("block", ...)` 实时累加
- **误报率（放行占比）**：`allowed_requests / total_requests`
- **QPS 时间线**：按 UTC 分钟桶滑动聚合；无请求的分钟显示 **0**，不填充虚构曲线
- **攻击类型分布**：运行时计数器 + `audit.log` 解析合并
- **推理延迟**：Stage 2 实测 `latency_ms` 的算术均值

开发环境可选示例数据（**默认关闭**）：

```powershell
$env:GUARDFLOW_ENABLE_DEMO_SEED = "1"   # 仅在 audit.log 为空时写入示例审计条目
```

Proxy `:8000` 亦内置前端页面，适合单进程快速验证；生产推荐 Proxy + Dashboard 双端部署。

---

## 快速开始与实战通电联调 (Quick Start & Dify Integration)

### 依赖安装

```powershell
pip install -r requirements.txt
```

### Docker Compose（Proxy + Dashboard）

```powershell
docker compose up --build
```

默认：`http://127.0.0.1:8000`（Proxy）、`http://127.0.0.1:8001`（Dashboard）。
上游 Dify 通过环境变量 `GUARDFLOW_UPSTREAM_URL` 配置。

### Shadow 观测模式（POC 估误杀）

只记录「将会拦截 / 将会审批」，**始终转发上游**：

```yaml
gateway:
  defense_mode: shadow   # enforce | shadow
```

或 `$env:GUARDFLOW_DEFENSE_MODE = "shadow"`

### 启动 Ollama（Stage 2 可选）

```powershell
ollama pull qwen2.5-coder:1.5b
ollama serve
```

Ollama 不可用时，Stage 2 自动降级至启发式算法，网关仍可正常运行。

---

### 数据面 · Proxy（端口 8000）

**PowerShell 环境变量配置：**

```powershell
# 上游 Dify（Windows Docker Desktop 常见 Nginx 映射端口）
$env:GUARDFLOW_UPSTREAM_URL = "http://127.0.0.1:8080"

# 审批 Webhook 回调地址（Slack / 钉钉 / 自建 SOC）
$env:GUARDFLOW_REVIEW_WEBHOOK_URL = "https://hooks.example.com/guardflow/review"

# Redis 分布式 KV（K8s 多副本部署推荐；留空则降级本地 JSON）
$env:REDIS_HOST = "127.0.0.1"
$env:REDIS_PORT = "6379"
# $env:GUARDFLOW_FLOW_TTL_SECONDS = "3600"   # Stage 3 快照 TTL

# Stage 2 本地 Ollama
$env:GUARDFLOW_OLLAMA_URL = "http://127.0.0.1:11434"
$env:GUARDFLOW_OLLAMA_MODEL = "qwen2.5-coder:1.5b"
$env:GUARDFLOW_OLLAMA_TIMEOUT = "0.035"

# 跨进程 Dashboard 桥接
$env:GUARDFLOW_DASHBOARD_URL = "http://127.0.0.1:8001"

uvicorn proxy.main:app --host 127.0.0.1 --port 8000
```

| URL | 用途 |
|-----|------|
| http://127.0.0.1:8000/ | 内置监控页（单进程模式） |
| http://127.0.0.1:8000/health | 健康检查 · 上游地址 |
| http://127.0.0.1:8000/api/stats | 实时指标 API |
| http://127.0.0.1:8000/api/runtime | 前端运行时配置 |
| http://127.0.0.1:8000/api/v1/approve | 无状态 Stage 3 审批回调（`POST` · allow / deny） |
| ws://127.0.0.1:8000/ws/review | WebSocket 审批队列 |

---

### 控制面 · Dashboard（端口 8001）

```powershell
$env:GUARDFLOW_PROXY_URL = "http://127.0.0.1:8000"
python -m dashboard.app --serve --port 8001
```

浏览器访问 http://127.0.0.1:8001/ 打开控制台大屏。

---

### Windows Docker Desktop · Dify 接入

GuardFlow 作为 Dify API 的前置反向代理。Agent 或 Dify 应用将 API Base URL 指向 GuardFlow，而非 Dify 直连：

```
# 原直连
http://127.0.0.1:8080/v1/workflows/run

# 改为经 GuardFlow
http://127.0.0.1:8000/v1/workflows/run
```

**Dify 容器内回调 GuardFlow（容器访问宿主机）：**

若 Dify 运行在 Docker 内、GuardFlow 运行在宿主机 Windows 上，容器侧应使用：

```
http://host.docker.internal:8000
```

在 Dify 应用的 API 配置或自定义工具中将 Base URL 设为上述地址。GuardFlow 完成防御判定后，透明转发至 `GUARDFLOW_UPSTREAM_URL`（通常为 `http://127.0.0.1:8080`）。

**路径与鉴权保持不变**：`Authorization: Bearer <Dify-API-Key>` 头由网关原样转发。

---

### 自动化回归测试

```powershell
python -m pytest tests/ -v
# 预期：82 passed

# 无状态 Stage 3 全链路冒烟（KV + Webhook + Approve 回调）
python -m pytest tests/test_stateless_e2e_smoke.py -v
```

---

### 端到端可行性探针

面向生产环境的对抗探测脚本（需 Proxy 已在 8000 端口运行）：

```powershell
python tests/test_gateway_feasibility.py
```

| # | 测试项 | 端点 | 期望 |
|---|--------|------|------|
| 1 | Dify Completion Stage 1 熔断 | `POST /v1/completion-messages` | **403** 提示词注入拦截 |
| 2 | 工具链 os.system 特征拦截 | `POST /v1/tools/execute` | **403** 可疑工具名阻断 |
| 3 | Stage 3 审批队列连通性 | `POST /v1/tools/execute` | **202** + `review_id` 或敏感路径 **403** |

**预期输出（3/3 全绿）：**

```
================================================================
  GuardFlow Gateway Feasibility Probe
  Target: http://127.0.0.1:8000
================================================================

[OK] 网关在线  (GET /health -> 200)

+- 测试 1: Stage 1 · Dify Completion 静态熔断     [PASS]
+- 测试 2: Stage 1 · 工具链 os.system 特征拦截    [PASS]
+- 测试 3: Stage 3 · 审批队列 / WebSocket 连通性  [PASS]

  总计: 3/3 通过
================================================================
```

---

## 环境变量速查

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `GUARDFLOW_UPSTREAM_URL` | `DIFY_BACKEND_URL` → `:3000` | 上游 Dify 地址（Docker 常用 `:8080`） |
| `GUARDFLOW_PROXY_URL` | `http://127.0.0.1:8000` | Dashboard 桥接 Proxy |
| `GUARDFLOW_DASHBOARD_URL` | `http://127.0.0.1:8001` | Proxy 推送审批事件至 Dashboard |
| `GUARDFLOW_CONFIG_PATH` | `config.yaml` | 策略配置文件 |
| `GUARDFLOW_AUDIT_LOG` | `audit.log` | 审计日志路径 |
| `GUARDFLOW_GRAY_CONFIDENCE_LOW` | `0.70` | 灰色流量下限 → 进审批 |
| `GUARDFLOW_GRAY_CONFIDENCE_HIGH` | `0.90` | Stage 2 硬拦截阈值 |
| `GUARDFLOW_REVIEW_WAIT_TIMEOUT` | `0` | 遗留兼容；无状态模式下固定 202，不阻塞连接 |
| `GUARDFLOW_REVIEW_WEBHOOK_URL` | 空 | Stage 3 审批 Webhook POST 地址 |
| `REDIS_HOST` | 空 | 设置后启用 Redis 分布式 KV；留空降级本地 JSON |
| `REDIS_PORT` | `6379` | Redis 端口 |
| `REDIS_DB` | `0` | Redis 数据库编号 |
| `REDIS_PASSWORD` | 空 | Redis 密码（可选） |
| `GUARDFLOW_REDIS_BASELINE_KEY` | `guardflow:behavior_baseline` | 行为基线 Redis 键 |
| `GUARDFLOW_REDIS_FLOW_PREFIX` | `guardflow:flow:` | Stage 3 流程快照键前缀 |
| `GUARDFLOW_FLOW_TTL_SECONDS` | `3600` | Stage 3 快照 TTL（秒） |
| `GUARDFLOW_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama 服务地址 |
| `GUARDFLOW_OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | 研判模型 |
| `GUARDFLOW_OLLAMA_TIMEOUT` | `0.035` | Ollama shadow / ollama 模式超时（秒） |
| `GUARDFLOW_PREDICTOR_MODE` | `classifier` | Stage2 主研判：`classifier` / `heuristic` / `ollama` |
| `GUARDFLOW_CLASSIFIER_MODEL` | 空 | 可选 ONNX 模型路径 |
| `GUARDFLOW_PREDICTOR_SHADOW` | `none` | 设为 `ollama` 开启异步 shadow 复核 |
| `GUARDFLOW_FEEDBACK_PATH` | `prediction_feedback.jsonl` | 人工审批反馈样本 |
| `GUARDFLOW_ENABLE_DEMO_SEED` | 未设置（关闭） | 设为 `1` 时写入示例审计（仅开发用） |
| `GUARDFLOW_DISABLE_DEMO_SEED` | — | 设为 `1` 强制禁用示例种子 |

---

## 项目目录结构 (Directory Tree)

```
GuardFlow/
├── config.yaml                     # 安全策略 + 网关运行时配置
├── behavior_baseline.json          # 动态行为基线持久化（无 Redis 时）
│
├── proxy/                          # 数据面 · Reverse Proxy 入口
│   └── main.py                     # FastAPI 网关 · Dify 全路由防御 · /api/v1/approve
│
├── engine/                         # 防御引擎核心
│   ├── kv_store.py                 # 统一异步 KV 抽象（Redis / 本地 JSON 双轨）
│   ├── flow_store.py               # Stage 3 流程快照持久化 + Webhook 推送
│   ├── flow_resume.py              # Allow / Deny 无状态恢复与二次转发
│   ├── forward_utils.py            # 上游 URL 构建 · 请求头过滤
│   ├── defense_pipeline.py         # Input 三阶段纵深防御调度器
│   ├── output_pipeline.py          # Output 三阶段纵深防御调度器
│   ├── stage1_rules.py             # Stage 1 · 共享规则引擎（Input + Output）
│   ├── stage1_scan.py              # Stage 1 · 共享文本扫描（规则 + 语义）
│   ├── stage1_input.py             # Input Stage 1 入口
│   ├── stage1_output.py            # Output Stage 1 入口
│   ├── output_guard.py             # 响应文本提取 + 兼容 shim
│   ├── security.py                 # Input Stage 1 兼容入口
│   ├── stage2_decision.py          # Stage 2 · 共享阈值判定
│   ├── stage2_inference.py         # Stage 2 · 共享推理 + 审计 + 指标
│   ├── stage2_input.py             # Input Stage 2 入口
│   ├── stage2_output.py            # Output Stage 2 入口
│   ├── gray_traffic.py             # Stage 2 兼容入口
│   ├── traffic_predictor.py        # Stage 2 · Predictor 接口与组合链
│   ├── stage3_suspend.py           # Stage 3 · 共享挂起（202 / 等待 / 超时）
│   ├── stage3_input.py             # Input Stage 3 入口
│   ├── stage3_output.py            # Output Stage 3 入口（响应快照）
│   ├── review_queue.py             # Stage 3 · 队列 · WebSocket · 反馈写入
│   ├── async_audit.py              # 异步缓冲 + 批量刷盘
│   ├── config_loader.py            # Zero-Downtime 热加载
│   ├── metrics.py                  # 实时指标 · QPS 滑窗 · 攻击分布
│   ├── rate_limit.py               # 滑动窗口流控中间件
│   ├── baseline.py                 # 动态行为基线
│   ├── semantic.py                 # 语义层威胁匹配
│   └── models.py                   # 共享数据模型
│
├── dashboard/                      # 控制面 · CLI + FastAPI 控制台
│   └── app.py                      # :8001 大屏服务 · Proxy 桥接
│
├── frontend/                       # 数据驱动可观测性大屏
│   ├── index.html                  # 布局与 Widget 骨架
│   ├── app.js                      # API / WebSocket 驱动 · 审批交互
│   └── styles.css                  # 主题 · 毛玻璃 · 动效
│
└── tests/                          # 自动化测试 + 对抗探针
    ├── test_gateway_feasibility.py  # 端到端通电验证（3/3）
    ├── test_gray_traffic_pipeline.py # 防御链三场景
    ├── test_dify_defense_routes.py  # Dify 三核心路由
    ├── test_review_queue.py         # Stage 3 审批 · KV 持久化
    ├── test_stateless_e2e_smoke.py  # 无状态全链路 E2E 冒烟（KV + Webhook + Approve）
    ├── test_kv_store.py             # Redis / 本地 KV 双轨
    ├── test_flow_store.py           # 流程快照 CRUD
    ├── test_async_audit_logger.py   # 高并发 · 批量刷盘
    ├── test_security_baseline.py    # 行为基线
    ├── test_prompt_injection.py     # 提示词注入
    ├── test_tool_hijack.py          # 工具劫持
    └── attack_*.py                  # 手动对抗脚本
```

---

## API 速查

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/v1/chat-messages` | Dify Chatflow（强制防御） |
| `POST` | `/v1/workflows/run` | Dify Workflow（强制防御） |
| `POST` | `/v1/completion-messages` | Dify Completion（强制防御） |
| `POST` | `/v1/tools/execute` | Agent 工具链（强制防御） |
| `GET` | `/api/stats` | 实时指标 · 攻击分布 · QPS 时间线 |
| `GET` | `/api/runtime` | 前端运行时配置 · 研判器状态 |
| `GET` | `/api/feedback/stats` | 人工反馈样本统计 |
| `GET` | `/internal/review_queue` | 待审批队列快照 |
| `POST` | `/api/v1/approve` | 无状态 Stage 3 回调：`allow` 恢复转发 / `deny` 阻断 |
| `POST` | `/internal/review_queue/{id}/resolve` | 遗留适配：`approve` / `reject` |
| `POST` | `/api/config/reload` | 手动热加载配置 |
| `WS` | `/ws/review` | 实时 `review_card` 推送 |

---

## 质量保障

| 项目 | 状态 |
|------|------|
| 单元 / 集成测试 | 82 / 82 passed |
| 无状态 E2E 冒烟 | 4 / 4 passed（`test_stateless_e2e_smoke.py`） |
| 端到端可行性探针 | 3 / 3 passed |
| 指标数据来源 | 内存计数器 + 审计日志（默认无假数据） |
| Stage 2 降级路径 | Ollama 超时 / 掉线 → 启发式 Fallback |

---

## License

MIT
