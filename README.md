# google-ip-reanchor

极其轻量、非常安全、严格双栈隔离的 **Google IP 养护**、拉回**送中**或其他**地址漂移**

本项目在借鉴 [alexliyu7352/google_ip](https://github.com/alexliyu7352/google_ip)（及其上游 `hotyue/IP-Sentinel` 的 Google 模块）单机轻量设计的基础上进行了模块重写，重点修补了原版在**探针误判、Cookie 混用与跨站泄漏、无 CAPTCHA 熔断、依赖缺失静默串流 IPv4** 等方面的缺陷。

---

## 原理：为什么会送中，又为什么能尝试拉回？

### 1. Google 如何判断一个 IP 的归属地区？

多数普通网站依赖 MaxMind / IPinfo / ARIN WHOIS 等第三方离线 IP 库；而 Google 在此之外，维护了一套实时更新的**自有地理定位与行为画像系统**，综合两类权重不同的信号动态修正 IP 归属：

- **高权重信号（遥测）**：当身处中国大陆的设备（尤其是安装 GMS 的 Android 手机）经由某个海外 VPS 静态 IP 访问 Google 时，系统后台上报的 **GPS 坐标、周边 Wi-Fi MAC（BSSID）、蜂窝基站 ID、Google 位置记录（Timeline / `locationhistory-pa.googleapis.com`）** 会与该出口 IP 强关联。持续 1~3 周后，Google 就会推翻 ARIN/机房注册地，将该 IP（甚至整个 `/64` 或 `/24`）标记为中国大陆（`CN`）——即俗称的 **IP 送中**。
- **中低权重信号（持续访问画像与官方纠错）**：来自该 IP 的长期访问语境（搜索/新闻/地图语言、区域参数、坐标上下文、持久 Cookie 的连续行为），以及用户通过 Google 官方 IP 纠错通道提交的地理修正请求。

> 这也是为什么很多送中 IP 在 `ipinfo.io`、`ip-api.com`、Cloudflare Trace 上依然显示美国洛杉矶，唯独在 Google 搜索、Gemini、NotebookLM、YouTube Premium/Music、Antigravity 等 Google 全家桶上被**拒访（CN）**或**跳港（HK）**。

### 2. 拉回思路与能力边界

既然 Google 的判定是**动态加权画像**而非永久静态写死，拉回的核心逻辑就是**隔离污染源 + 持续注入正向本土居民信号。**

**相信聪明的你一定会发问：既然 VPS 的 IP 已经在谷歌的地理数据库中被判作了 CN/HK、禁止访问，那岂不是和保养思路相悖吗？（用 vps 装作外国本地人进行正常 Google 访问拉回）**

其实不然：

VPS IP 即便被谷歌送中后，连 Google 的网络仍然是完全通畅的，因为没有被 GFW 阻断，VPS 的物理位置就在外面（比如美西），Google 服务器并不是把你的 IPv6 拒之门外，而是正常收到了你的每一个请求。

被判 CN 后，Google 对不同服务的处理完全不同：

- 被拦截/不可用的（让人感觉无法访问的）：主要是对地区合规有强限制的产品——Antigravity、Gemini、NotebookLM、YouTube Premium、YouTube Music，以及 Google 搜索的 302 跳港重定向。这些服务收到你的请求后，看了一眼 IP 标签是 CN，就在应用层返回“所在地区不支持”。
- 依然正常接收并响应 HTTP 200 的：Google 的基础公开服务——Google News、Google Maps、YouTube 普通浏览、Google Trends、Google Play/Support/About 等，并不会因为 IP 标着 CN 就拒绝连接。

**类似于贵宾区与公共大厅，送中相当于把你从贵宾区踢出来**

**所以养护工具正是通过持续在“公共大厅”用洛杉矶（以我为例）居民的身份活动（同时避免重度依赖易跳港/弹 JS 挑战的 google.com/search），慢慢把 IP 标签从 CN 拉回 US，从而重新解锁前面那些受限服务**

**一些注意的点：**

1. **在此之前也可以尝试官方通道（虽然希望渺茫）**：先提交 [Google 官方 IP 问题报告表单](https://support.google.com/websearch/workflow/9308722)（权重高，但审核周期通常数周）。
2. **尽量切断污染源**：先停止让国内定位设备（尤其是开启定位/位置记录的手机）经由该待修复 IP 访问 Google（例如双栈 VPS 中已将代理出站锁到干净 IPv4，把已送中的 IPv6 彻底空置出来单独养护）。
3. **持续低噪本土流量覆盖**：由本工具严格绑定到目标协议栈/源 IP，按真实家庭用户的节奏，持续发出带目标城市语言、坐标、当天热搜与一致浏览器指纹的访问请求，并用五路探针长期跟踪漂移趋势，直至恢复目标区后自动降频保养/退出保养。

**能力边界（本工具做不到的事）：**
- 无法伪造 Android GMS 底层硬件 GPS / Wi-Fi BSSID 遥测，也无法压过正在同时挂该 IP 的大量国内真人代理流量。
- 如果机房上游整段（如共享 `/24` IPv4 或相邻 `/48` IPv6）正被同机房大量邻居持续送中，单机低频脚本的信号量很难覆盖整段污染；此类情况建议更换 IP 或机房。

---

## 流程

每次定时任务唤醒 `reanchor.py run` 时，内部按以下链路执行（任一守卫未通过即安全退出，避免误操作或触发风控）：

```text
cron / systemd timer 唤醒（推荐每 30 分钟，太长了既没必要、还会提高风控风险）
  │
  ├─► 1. 网络安全校验 (transport.py)
  │       校验 --bind 与 --ip-version 地址族一致 + curl_cffi 可用（不满足则 Fail-Fast 退出）
  │
  ├─► 2. 非阻塞文件锁 (scheduler.py)
  │       按 (region, ip_version) 上锁，防止上一轮未结束导致并发重叠
  │
  ├─► 3. CAPTCHA 冷却检查 (scheduler.py)
  │       若此前触发过 /sorry/ 或 HTTP 429 且仍在冷却窗口（6h/12h/24h），直接跳过
  │
  ├─► 4. 保养降频决策 (scheduler.py)
  │       若探针连续严格 OK 满 3 天（≥6 次）：每 6h 仅跑 2 个轻动作、每 24h 跑 1 轮全量，其余跳过
  │
  ├─► 5. 目标城市作息节律 (scheduler.py)
  │       目标时区凌晨 01:00–06:00 约 75% 概率跳过，模拟当地真实住户夜间休眠
  │
  ├─► 6. 后台随机错峰（0–180s）
  │       避免整点/固定分钟的机械化流量尖峰
  │
  ├─► 7. 养护会话执行 (session.py)
  │       ├─ 多源核验出口 IP 并校验协议族一致
  │       ├─ 按出口 IP 哈希选择固定 3 台家庭设备之一 + 固定虚拟住址（±1.3km）
  │       ├─ 加载该设备专属的 DomainCookieJar 与当地热搜词库（24h 缓存）
  │       └─ 执行 5–8 个随机加权动作（间隔 40–75s）；遇 CAPTCHA/429 立即中止并记入熔断
  │
  └─► 8. 五路高精度探针体检 (probe.py)
          与养护解耦（默认每 4 小时最多 1 次，探针之间随机间隔 2–5s），遇 CAPTCHA 立即止损
          ─► 追加记录到 probe_history.jsonl；若触发 CAPTCHA 则置入冷却期，否则清零冷却计数
```

---

## 核心模块与实现细节

### 1. 传输层与双栈防串流守卫（`google_ip_reanchor/transport.py`）

- **真实浏览器指纹模拟（`curl_cffi`）**：直接用标准 `curl` 或 Python `urllib` / `requests` 访问 Google 时，TLS 握手指纹（JA3/JA4）和 HTTP/2 Frame 特征与伪造的 Chrome User-Agent 明显冲突，极易被识别为脚本。本工具使用 `curl_cffi` 的 `impersonate` 机制使底层 TLS/H2 指纹与 UA 对齐，并对每个设备配置**候选版本降级链**（如 `chrome136 → chrome131 → chrome`），兼容不同版本的 `curl_cffi` 预编译轮子。
- **双栈隔离与 Fail-Fast 硬拦截**：
  - 传入 `--ipv6`（`--ip-version 6`）时，底层对所有请求（含词库 RSS、出口 IP 探测、养护动作、五路探针）统一设置 `CurlOpt.IPRESOLVE = CurlIpResolve.V6`；配合 `--bind <IPv6>` 进一步锁定源地址。
  - 若 `--bind` 的 IP 地址族与 `--ip-version` 矛盾（例如传了 IPv4 地址却配了 `--ipv6`），**直接抛 `ConfigError` 退出**，不会带病继续运行。
  - 若指定了 `--ip-version` 或 `--bind` 但未安装 `curl_cffi`，**拒绝静默降级到 `urllib`**（因为 `urllib` 无法绑定协议族，降级会悄悄走系统默认的干净 IPv4）。
- **多源出口 IP 核验（`detect_public_ip`）**：按顺序查询 `cloudflare.com/cdn-cgi/trace` → `api64.ipify.org` → `api.ip.sb/ip`，要求 HTTP 200、通过 `ipaddress.ip_address()` 语法校验，且**严格匹配请求的 IPv4/IPv6 版本**；若强制指定了 `--ipv6` 却核实不到合法 IPv6，直接中止本轮。

### 2. 固定家庭人设与住址锚定（`google_ip_reanchor/personas.py`）

- **按 IP 固定的 3 台家庭设备**：内置 6 种贴近真实居民构成的人设（Windows Chrome 34%、macOS Chrome 22%、Android Chrome 16%、iPhone Safari 12%、Windows Firefox 10%、macOS Safari 6%），按 `SHA-256(ip + persona)` 固定为每个出口 IP 选出 3 台「家庭设备」，每轮按权重抽取一台使用。
- **精细化请求头一致性**：Chromium 系人设会自动携带版本一致的 `Sec-CH-UA`、`Sec-CH-UA-Mobile`、`Sec-CH-UA-Platform` 客户端提示头；Firefox 与 Safari 人设则刻意不发送这些 Chromium 专属头。
- **固定虚拟住址 + 微幅漂移**：按 `SHA-256(ip + region)` 在目标城市中心 `±0.012°`（约 `±1.3 km`）内确定一个跨轮不变的固定「住址」，每次地图检索再叠加 `±0.0001°`（约 `±11 m`）的微小坐标抖动，避免每 20 分钟在全城瞬移。

### 3. 按设备 + 域名隔离的 `DomainCookieJar`（`google_ip_reanchor/cookies.py`）

原版将所有 Cookie 存成一份按 IP 共享的扁平字典，存在两个问题：一是 3 台不同系统设备共用同一份 Google `NID`/`AEC` Cookie，每 20 分钟在 Windows/Android/iOS 间切换；二是请求 `captive.apple.com` / `msftconnecttest.com` 时会把 Google Cookie 一并带出去。

本工具的 `DomainCookieJar` 做了两层隔离：
1. **按设备分文件持久化**：存盘路径为 `cookies_<ip哈希>_<设备名>.json`（权限 `0600`，原子写 `.tmp` + `os.replace`），每台虚拟设备各自保持长期身份连续性。
2. **按 RFC 规则做域名/路径/安全属性匹配**：解析响应的 `Set-Cookie`（提取 `Domain`、`Path`、`Secure`、`Max-Age`、`Expires`），发请求前仅匹配与当前 URL 域名、路径、HTTPS 协议相符且未过期的 Cookie，杜绝跨站 Cookie 泄漏；若底层仅提供扁平字典兜底，则强制记为 `host_only=True` 锁死在当前主机名。

### 4. 动作轮盘与词库策略（`google_ip_reanchor/session.py`、`config.py`）

- **降低非 JS `google.com/search` 比重**：自 2025 年起，Google 搜索对不执行 JavaScript 的 HTTP 客户端普遍下发 JS 挑战跳转页，且搜索接口最容易触发 `/sorry/` 验证码。因此本工具将 `search` 权重压低至 10%~12%，将主要信号分散到真实返回有效内容的低风控页面：
  - **Google News（~28%）**：`news.google.com/home` 与 `news.google.com/rss/search`（携带 `hl`、`gl`、`ceid` 完整区域三元组，无需 JS 即可完整响应）
  - **Google Maps（~26%–28%）**：75% 使用当地语言的真实生活检索词（如 `coffee near me`、`pharmacy near me`）+ 固定住址坐标 `@lat,lon,17z`
  - **YouTube（~18%）**：`www.youtube.com/?hl=...&gl=...`
  - **Google 生态页（~8%–11%）**：`about.google`、`safety.google`、`support.google.com`、`store.google.com`、`play.google.com/store`
  - **平台连通性探针（~5%–8%）**：按当前设备平台请求对应系统探针（Android 走 `connectivitycheck.gstatic.com/generate_204`，Apple 走 `captive.apple.com`，Windows 走 `msftconnecttest.com`）
- **站内跳转模拟**：同一轮内连续命中同类动作时，70% 概率附带上一跳的 `Referer`。
- **词库刷新优先级**：24 小时内本地缓存（`kw_<国家>.json`） > 经同一隔离传输层实时拉取 `trends.google.com/trending/rss?geo=<国家>` 并与种子词库去重合并（保留前 100 条） > 离线种子词库（`data/seed_keywords/kw_*.txt`）。

### 5. 五路高精度 Google 地区探针与严格共识引擎（`google_ip_reanchor/probe.py`）

每次探针均使用**无 Cookie 的干净桌面 Chrome 人设**（不携带养护 Cookie，避免被本地 Cookie 污染误导），依次探测 5 类互相印证的 Google 服务：

| 探针 | 目标端点 | 实测 CN 送中典型特征 | 实测 US 正常典型特征 | 修复的原版盲区 |
| :--- | :--- | :--- | :--- | :--- |
| **`google_jump`** | `https://www.google.com/`（禁重定向） | 302 跳转 `google.com.hk/...&hl=zh-CN&pref=hkredirect` 或 `.google.cn` | `200 OK` 无跳港重定向 | 原版未识别 `pref=hkredirect`，会把中国送中误判为 `HK` |
| **`google_terms`** | `https://policies.google.com/terms`（`en-US`） | `Country version:</a> China` | `Country version:</a> United States` | 新增的高置信度探针，纯 HTML 渲染、无 JS 干扰、极少歧义 |
| **`yt_premium`** | `https://www.youtube.com/premium` | 含 `www.google.cn` 或 `not available in your country` | 无地区受限提示，返回 `"US"` 及美元价格 | 优先识别地区不可用文本，避免被页面内 `INNERTUBE_CONTEXT_GL: "US"` 误导 |
| **`yt_music`** | `https://music.youtube.com/` | 返回 `not available in your area` | 返回 `"US"` 区域码 | 原版在不可用页返回空字符串，现显式标为 `UNAVAILABLE` |
| **`google_ai`** | `notebooklm.google.com` + `gemini.google.com/app` | NotebookLM 跳 `?location=unsupported`；Gemini `WIZ_global_data` 为 `vXmutd="ZZ"`, `rtQCxc=-480`（UTC+8）, `nGHF0e=false` | NotebookLM 正常进 `notebook.google.com/`；Gemini 为 `vXmutd="US"`, `rtQCxc=300`, `nGHF0e=true` | 直接覆盖用户最关心的 Google AI 产品线真实可用性 |

**严格共识状态码（`verdict_code`）：**
- `CAPTCHA_BACKOFF`：任一探针撞到 `/sorry/` 或 `HTTP 429`（最高优先级，触发冷却）。
- `CN_LOCKED`：任一探针明确判 `CN`，或 YouTube 两路均 `UNAVAILABLE` 且伴随 Gemini 时区 `-480` / NotebookLM `UNSUPPORTED`。
- `OK`：**严禁单一探针 `or` 过关**，要求零 `CN` / 零 `UNAVAILABLE` / 零 `UNSUPPORTED`，且 Terms、Google 跳转、YouTube 与 AI 探针达成一致。
- `PARTIAL`：部分探针已恢复目标国、但仍有探针受限或未同步（继续保持治疗频，不提前降频）。
- `DRIFT`：无 `CN` 标记，但稳定偏移到其他非目标国家（如目标 `US` 却判 `JP`/`HK`）。
- `PROBE_FAIL`：五路探针均请求失败（网络异常）。

### 6. 自保护与长期运维调度（`google_ip_reanchor/scheduler.py`、`config.py`）

- **CAPTCHA / 429 指数退避熔断（`CaptchaCircuitBreaker`）**：养护会话中任一动作或末尾探针触发 CAPTCHA/429，立即中止当前剩余动作并写入 `cooldown_state.json`，按连续触发次数指数退避：**第 1 次冷却 6 小时 → 第 2 次 12 小时 → 第 3 次及以上 24 小时**；只要后续恢复一轮无 CAPTCHA 的正常探针即清零计数。
- **自动降频保养模式（`decide_maintain`）**：仅当 `probe_history.jsonl` 尾部**连续严格 `OK` 满 3 天且至少 6 条记录**时进入保养期：每 6 小时执行 1 次轻动作（2 个动作 + 探针），每 24 小时执行 1 次全量压舱，其余定时唤醒直接跳过；一旦出现任何非 `OK` 探针，立即中断连续计数并切回全量治疗频。
- **目标城市作息节律（`should_skip_quiet_hours`）**：基于目标城市的 IANA 时区（如 `America/Los_Angeles`），在当地时间 `01:00–05:59` 期间以 75% 概率跳过后台定时任务（终端手动调试或加 `--no-quiet-hours` 时不受限制）。
- **防并发锁与日志轮转**：Linux 用 `fcntl.flock`、Windows 用 `msvcrt.locking` 按 `(region, ip_version)` 加非阻塞独占锁；`reanchor.log` 超过 2 MiB 自动轮转，最多保留 3 份历史归档（`reanchor.log.1..3`），防止小盘 VPS 磁盘打满。

---

## 改进对照（相较于 alexliyu7352/google_ip）

| 维度 | 原版问题 | 本项目改进 |
| :--- | :--- | :--- |
| **地区探针** | `pref=hkredirect&hl=zh-CN` 误判 `HK`；YT Music 不可用返空；`or` 逻辑易提前误判 `OK` | 升级为**五路高精度探针** + 严格共识判定（区分 `OK` / `PARTIAL` / `CN_LOCKED` / `DRIFT` / `CAPTCHA_BACKOFF`） |
| **Cookie 隔离** | 3 台设备共用单份 Cookie；Google Cookie 跨站泄漏给 Apple / Microsoft | **按设备独立建档** + **按域名/路径/Secure 严格匹配**的 `DomainCookieJar` |
| **防串流守卫** | 缺 `curl_cffi` 时仅 WARN 并退回 `urllib`（漏走默认 IPv4）；`--bind` 与 `--ipv6` 冲突仍继续 | **Fail-Fast 硬拦截**；出口 IP 多源校验并强制验证协议族一致 |
| **风控熔断** | 无 CAPTCHA / 429 冷却，撞墙后继续按 20 分钟轰炸 | **指数退避熔断**（`6h → 12h → 24h`）+ 会话中途遇 CAPTCHA 立即止损 |
| **流量拟真** | 非 JS `search` 占比偏高；24 小时机械等频 | 下调 `search` 比重、补强 News RSS / YouTube / 生态页；加入目标时区夜间作息降频 |
| **运维工具** | 无并发锁、日志无限增长、无趋势查看命令 | 非阻塞文件锁、2 MB 日志轮转、内置 `status` 趋势与状态面板 |

---

## 目录

```text
google-ip-reanchor/
├── pyproject.toml
├── reanchor.py                  # CLI 入口
├── google_ip_reanchor/
│   ├── cli.py                   # regions / probe / run / status / fingerprint / web
│   ├── config.py                # 区域加载、热搜词库缓存、轮转日志
│   ├── cookies.py               # 按设备 + 域名隔离的持久化 CookieJar
│   ├── dashboard.py             # 只读数据聚合后端与 localhost HTTP 服务（纯标准库）
│   ├── personas.py              # 居民设备人设（含 Sec-CH-UA 与指纹版本降级链）
│   ├── probe.py                 # 五路 Google 地区探针与严格共识引擎
│   ├── scheduler.py             # 文件锁、CAPTCHA 熔断、作息节律、保养降频
│   ├── session.py               # 养护会话动作轮盘
│   ├── transport.py             # curl_cffi 传输层与 IPv4/IPv6 防串流校验
│   └── web/index.html           # 零外部依赖只读趋势看板单页前端
├── data/
│   ├── regions.json             # 24 个常见 VPS 城市锚点（含经纬度、语言、ceid、时区）
│   └── seed_keywords/           # 离线兜底本土词库
├── deploy/                      # systemd service / timer 示例
└── tests/
    └── test_reanchor.py         # 标准库单元测试（零外部依赖可运行）
```

运行期状态文件默认存放在 `~/.google-ip-reanchor/`（可通过环境变量 `REANCHOR_HOME` 修改）：

| 文件 | 作用 |
| :--- | :--- |
| `reanchor.log`（及 `.1..3`） | 运行日志，单文件满 2 MiB 自动轮转 |
| `probe_history.jsonl` | 每次五路探针的结构化历史记录（供 `status` 与保养判定读取） |
| `cookies_<ip哈希>_<设备>.json` | 每台模拟设备的域名隔离 Cookie（权限 `0600`） |
| `kw_<国家>.json` | 当天 Google Trends 热搜 + 种子词库合并缓存（24 小时有效期） |
| `maintain_state.json` | 保养模式的上次轻动作 / 全量压舱时间戳 |
| `cooldown_state.json` | CAPTCHA / 429 熔断计数与冷却截止时间 |
| `run_<区域>_<协议族>.lock` | 防 cron 并发重叠的文件锁 |

---

## 使用

要求 Python `>= 3.10`，仅需一个第三方依赖 `curl_cffi>=0.7`：

```bash
# 方式 A：使用 uv（推荐）
uv sync
uv run python reanchor.py regions

# 方式 B：使用标准 python3 venv
python3 -m venv .venv
.venv/bin/pip install "curl_cffi>=0.7"
.venv/bin/python reanchor.py regions
```

### 常用命令（以锁定洛杉矶 IPv6 为例）

```bash
# 1. 查看内置区域代码
python reanchor.py regions

# 2. 核实出口 IP 与 TLS 指纹（严格走 IPv6）
python reanchor.py fingerprint --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d

# 3. 单独运行五路探针，检查当前 Google 地区判定
python reanchor.py probe --region US-LosAngeles --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d

# 4. 干跑（只打印计划动作，不发实际业务请求）
python reanchor.py run --region US-LosAngeles --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d --dry-run

# 5. 快速调试一轮（动作间隔缩至 1-3 秒、不错峰）
python reanchor.py run --region US-LosAngeles --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d --fast --actions 3

# 6. 正式运行一轮养护 + 五路探针
python reanchor.py run --region US-LosAngeles --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d

# 7. 查看历史探针趋势、连续 OK 天数与冷却状态
python reanchor.py status --region US-LosAngeles --ipv6

# 8. 启动仅监听本机的只读可视化趋势看板（配合 Cloudflare Tunnel + Access）
python reanchor.py web --host 127.0.0.1 --port 25775

# 自定义经纬度模式（当内置列表没有目标城市时）
python reanchor.py run --lat 34.0522 --lon -118.2437 --gl US --hl en-US --tz America/Los_Angeles --ipv6
```

### 定时调度

- 推荐使用 `deploy/` 目录下的 `systemd` timer 模板（带 `MemoryMax=256M` 与 `Nice=10` 限制，适合 1 GB 内存 VPS）；
- 或使用 `crontab -e`：

```cron
*/30 * * * * cd /opt/google-ip-reanchor && /opt/google-ip-reanchor/.venv/bin/python reanchor.py run --region US-LosAngeles --ipv6 --bind 2607:9d00:2000:0291::5556:5c6d --probe-interval-hours 4 >/dev/null 2>&1
```

---

## 测试

无需安装 `curl_cffi` 或联网，直接用 Python 标准库即可运行全部单元测试：

```bash
python -m unittest discover -s tests -v
```

---

## 补充内容