# P2P 打洞策略与时序优化设计说明（v2.6.19）

## 背景与目标

在跨运营商、双层 NAT、移动 4G/5G CGNAT 等真实公网环境下，原有 P2P 打洞存在以下几类隐蔽缺陷：

1. **TCP `hard/symm (RSP)` vs `easy (RDP)` 抢跑错相**：公网 TCP 打洞端口约定 `+100`，Passive（`easy`，RDP）需等待 `activeDialDelay = 2s` 才开门发包；但 Active（`hard/symm`，RSP）在发出首个试探连接后仅等待 `1.5s`（且首包若提前收到 RST 失败还会通过 `<-done` 直接跳过等待），导致第 1 轮 600~800 个 RSP SYN 提前 0.5~2 秒撞在 Passive 未开启的 NAT 上，并且因为双方单连接超时均为 `6s`，三轮全部错相，总是第 1 轮全灭、第 2 轮勉强踩中 Passive 第 1 轮最后 `0.5s` 尾巴才建连。
2. **600 并发突发无节拍**：UDP 与 TCP 的随机端口碰撞在 1ms 内瞬发 600 个包/连接，易触发家用路由器、光猫或运营商 CGNAT 的微突发丢包与 SYN Flood 限速；同时 UDP RDP 多批次之间未做目标端口去重。
3. **公网 TCP `easy vs easy` 失败后拖延过久**：直连失败后仍打满 3 轮随机端口，拉长了切换到 UDP 轮次的等待时间。

本次优化在**不改变 UDP/TCP 握手报文格式、向后兼容旧版 `gonc`** 的前提下，统一修复上述问题并将版本升级至 `v2.6.19`。UDP 短 TTL 策略同步调整为双端预开洞，并新增一个协商能力位 `udp-easy-port-shift`，详见第 1 节。

---

## 修改详情

### 1. UDP 短 TTL 与双端拉黑防护策略

- **策略 1（所有公网非 Relay UDP：双端对称小 TTL 预开洞，零协议变更、100% 兼容旧版）**：
  - 涉及 `easyp2p/udp_punch.go`（`udpEasyEasyPreOpenTTL`）、`easyp2p/p2p.go`
  - **公网 `easy vs easy`**：Server 不再前 2 秒静默关门，而是与 Client 同时在 `t=0s` 发 `TTL=min(baseTTL, 3)`、`t=1s` 发 `TTL=baseTTL`（默认 `5`），双端各自先打开本地防火墙且不触碰对端；`t=2s` Server 切至 `TTL=64`（Client 仍发 `baseTTL`），`t=3s+` 双端均发 `TTL=64`。
  - **公网非 `easy`（`hard / symm` 组合）**：当 `baseTTL < 64` 时，Server 在前 2 秒等待期内同步在主端口发 2 包短 TTL（`t=0s: min(baseTTL, 3)`、`t=1s: baseTTL`）预开本端防火墙，然后在 `t=2s` 恢复 `TTL=64` 进入原主循环（保持 `t=5s` 启动 RDP/RSP 的原有节奏不变）；Client `t=0s` 同样用 `min(baseTTL, 3)`、`t=1..2s` 用 `baseTTL`、`t>=3s` 保持原有 `min(ttl+2, 64)` 递增逻辑（如 RSP 批次 `7, 9`）。
  - **`baseTTL` 取值（`udpPreOpenBaseTTL`）**：Client 沿用原有取值（默认 `5`，多公网 IPv4 出口默认 `10`，因其 NAT 可能在更远跳数）；Server 取 `PunchingShortTTL` 但上限为 `10`，避免较大的 `-punch-short-ttl` 提前打到对端。Server 设为 `>= 64` 时不发短 TTL 包：主端口前 2 秒（`+100` 端口为 `t=4s, 5s`）保持静默，之后直接发 `TTL=64`。
  - **同局域网与 Relay**：保持原有行为不变。
  - **IPv6 Hop Limit 支持**：`netx.SetUDPTTL` 同步补齐 IPv6 的 `IPPROTO_IPV6 / IPV6_UNICAST_HOPS`（Windows 与 Unix 均支持），且在短 TTL（`< 64`）设置失败时跳过发送，避免意外发满跳数包。
- **策略 2（公网 `easy vs easy`：`t=4s` 切换 `+100` 干净端口逃生舱，通过能力位 `udp-easy-port-shift` 协商）**：
  - 涉及 `easyp2p/udp_punch.go`（`udpEasyShiftTTL`、`canUseEasyUDPPortShift`）、`easyp2p/p2p.go`（`CapUDPEasyPortShift`）
  - 仅在双端同时支持 `udp-bidi-punch` 与 `udp-easy-port-shift`、且双方均为端口保真型 `easy`（`LAN 端口 == NAT 端口`）时启用；启用时该轮总超时由 `8s` 放宽至 `10s`（正常 2 秒直连成功无感知）。
  - 前 4 秒（`t=0..3s`）原端口直连成功时**完全不触发**（零额外开销）；
  - 若 `t=4s` 原 5 元组仍未建连（疑似被严格防火墙拉黑或映射失效），双端在保留原 socket 的同时，并行打开全新的 `localPort+100 -> remotePort+100` 端口对（含端口匹配的 `RemoteUDP4NATAlternative`）：`t=4s, 5s` 双端拥有完整 2 秒预开洞窗口发 `TTL=max(baseTTL+2, 7)`（与主端口同样可容忍 1.5s+ 启动时差），`t=6s` Server 切 `TTL=64`，`t=7s+` 双端发 `TTL=64`，复用同一套双向 `PING/PONG/ACK` 仲裁机制，建连日志标记 `(port-shift)`。

### 2. UDP 与 TCP 并发突发微节拍（Micro-pacing）

- **涉及文件**：`easyp2p/udp_punch.go`（`paceUDPPunchBurst`）、`easyp2p/p2p.go`
- **参数与行为**：
  - `udpPunchPaceBatch = 25`、`udpPunchPaceDelay = 10ms`：每发出 25 个探测包/连接暂停 10ms（默认 600 端口在约 `240ms` 内均匀发出）。
  - 暂停过程监听取消上下文（UDP 为 `ctxStopPunching`，TCP 为 `attemptCtx`）：一旦提前打通或本轮取消，立即中断后续发包，不会继续等待，也不会额外创建多余 socket 污染 NAT 表。
- **覆盖路径**：
  - UDP `sendRDPPing`、UDP `sendRSPPing`
  - TCP `randomDstPort`（RDP）、TCP `randomSrcPort`（RSP）
- **对总耗时与时序的影响**：
  - UDP 整轮总超时不变（`easy vs easy` / LAN 仍为 `8s`，含 `hard/symm` 仍为 `18s`；仅启用 `+100` 端口逃生时为 `10s`，见第 1 节）；RSP 的节拍被包含在 `7s` 的 `ctxRSP` 窗口内，RDP 的批次等待通过 `udpRDPBatchWait` 扣除本批 `sendRDPPing()` 实际耗时（避免在 Windows 15.6ms 时钟粒度下累积延迟把第 4 批挤出 `18s` 窗口），两者的总批次数与发包量均不变。
  - TCP Passive 在 `t = 2.0s` 启动，`~2.24s` 发完 600 个 RDP，距离 Active `t = 2.8s` 启动仍有 `~0.56s` 余量，不影响相位对齐。

### 3. UDP RDP 跨批次目标端口去重

- **涉及文件**：`easyp2p/udp_punch.go`（`generateUniqueRandomPorts`）、`easyp2p/p2p.go`
- **行为**：在 UDP 写协程内维护按远端 IP 分组的 `usedDstPorts`，预填入初始 `remoteAddr` 与 `RemoteUDP4NATAlternative` 端口，跨多轮 RDP 批次避免重复探测同一目标端口；若端口空间耗尽则自动清空重置。

### 4. 公网 TCP `easy vs easy` 随机端口重试上限收紧为 2 轮

- **涉及文件**：`easyp2p/udp_punch.go`（`tcpRandomPunchMaxRounds`）、`easyp2p/p2p.go`
- **规则**：
  - `!inSameLAN && localNATType == "easy" && remoteNATType == "easy"`：最多 **2 轮**随机端口尝试，直连失败时更快切入 UDP 轮次。
  - 其余场景（特别是依赖生日悖论碰撞的 `hard/symm vs easy`）：保留 **3 轮**，兜底偶发网络微突发丢包。

### 5. TCP `hard/symm (RSP)` vs `easy (RDP)` 并发起跑延迟与三轮相位对齐

- **涉及文件**：`easyp2p/p2p.go`（`tcpRSPBurstDelay`、`Auto_P2P_TCP_NAT_Traversal`）、`easyp2p/p2p_tcp_delay_test.go`
- **原逻辑为何在此场景失效**：
  - 原先“Active 先发、Passive 等 2s 后发”的策略适用于双方瞄准同一固定端口的场景（如 `easy vs easy` 或 UDP 短 TTL）。
  - 但在 TCP `hard/symm (RSP)` vs `easy (RDP)` 中，Active 是把 600 个 `TTL=64` SYN 集中打向 Passive 唯一未开启的 `port+100`；而 Passive 是盲打 Active 的 600 个随机端口（几乎不会毒化 Active 尚未分配的随机外网端口），且移动网络 CGNAT 往往放行出站 `SYN` 换回的 `SYN+ACK`、却拦截对端主动打进来的裸 `SYN`。
- **修复**：
  - 保留 Passive 的 `tcpActiveDialDelay = 2s` 不变（保障与旧版 `gonc` 100% 兼容，同时保留同局域网 `inSameLAN` 和 `LANProbeOnly` 零延迟逻辑）。
  - 新增 `tcpRSPBurstDelay = 2800ms`（通过 `tcpRSPBurstWait(activeDialDelay)` 扣除已等待的 `activeDialDelay`，避免在 `ROLE_DEBUG` 等调试场景下与 Passive 2s 延迟叠加）：Active 在 `t = 0s` 发出首个 `"dial"` 试探连接后，使用 `netx.WaitContext(attemptCtx, wait)` 等待：
    - 若对端是公网 IP / 无防火墙，首包直连成功会通过 `tryCommit` 取消 `attemptCtx` 并立即退出（零额外延迟，无需并发 600 端口）；
    - 若首包失败（含提前收到 RST）或超时，不再提前抢跑，严格等到 `t = 2.8s`（Passive 已在 `t = 2.0s` 开好 RDP 映射）再发起并发 RSP。
- **修复后三轮相位对齐**（两端 `timeoutPerconn = 6s`）：

```text
第 1 轮：Passive RDP  2.0s ~  8.0s ｜ Active RSP  2.8s ~  8.8s（晚 0.8s，重叠 5.2s）
第 2 轮：Passive RDP  8.0s ~ 14.0s ｜ Active RSP  8.8s ~ 14.8s（晚 0.8s，重叠 5.2s）
第 3 轮：Passive RDP 14.0s ~ 20.0s ｜ Active RSP 14.8s ~ 20.8s（晚 0.8s，重叠 5.2s）
```

实测 `Android (4G/5G CGNAT hard)` 与 `Windows (easy)` 互连，由原先 800 端口需 2 轮约 8 秒，缩短为默认 600 端口第 1 轮约 3 秒完成 TCP + TLS 建连。

### 6. 版本号

- `apps/nc.go`：`VERSION` 由 `v2.6.18` 升级至 `v2.6.19`。

---

## 兼容性与测试覆盖

- **向后兼容**：不修改 MQTT 信令流程或 UDP/TCP 握手报文格式；仅新增能力位 `udp-easy-port-shift`，旧版对端不声明该能力时不启用 `+100` 端口逃生。与旧版对端互通时，双端短 TTL 预开洞、微节拍与 `2800ms` 相位等待均可直接生效。
- **同局域网行为不变**：`inSameLAN == true` 时 `activeDialDelay == 0` 且不进入 `randomSrcPort` / `randomDstPort`。
- **新增 / 更新单元测试**：
  - `easyp2p/udp_punch_test.go`：`TestGenerateUniqueRandomPortsDeduplicatesAcrossBatches`、`TestTCPRandomPunchMaxRounds`、`TestPaceUDPPunchBurstCancelsPromptly`、`TestUDPRDPBatchWaitAbsorbsPacingDuration`、`TestUDPPunchRetainsEarlierBatchAndPreservesLogs`、`TestUDPEasyEasyPreOpenAndShiftTTL`、`TestUDPPreOpenBaseTTL`、`TestAutoP2PUDPEasyPreOpenSchedule`、`TestCanUseEasyUDPPortShift`、`TestAutoP2PUDPEasyPortShiftRecoversWhenPrimaryBlacklisted`
  - `easyp2p/p2p_tcp_delay_test.go`：`TestTCPRSPBurstDelayFollowsPassiveStagger`
  - `netx/control_ttl_test.go`：`TestSetUDPTTLSupportsIPv4AndIPv6`
