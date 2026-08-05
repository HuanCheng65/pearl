# 端口映射的代码实现

`pearl-core/src/portmap.rs` 全流程,以及它和 `probe.rs` / `session.rs` 的接口。
行号对应 `a558280`。

## 0. 三个数据类型

```rust
// 网关说了什么,还没判断值不值钱
pub struct Grant {
    pub external_port: u16,
    pub reported: Option<IpAddr>,   // 协议报告的外部地址;NAT-PMP 没有
    pub protocol: Protocol,         // Pcp | NatPmp | Upnp
}

// 判断之后
pub enum Verdict {
    Reachable(Mapped),   // 地址可用,建候选
    Inner(Protocol),     // 地址不可用,映射仍在
    Nothing,             // 无从判断
}

pub struct Mapped { pub external: SocketAddr, pub protocol: Protocol }
```

`Grant` 和 `Mapped` 分开,是因为要网关和查网关发生在不同时刻:发请求不需要
STUN 的任何东西,所以它和 STUN 并行跑,`accept()` 在两边都回来之后才裁决。

## 1. 谁发起

`probe.rs:368`,在 STUN 查询**之前**:

```rust
let mapping = options
    .port_mapping
    .then(|| tokio::spawn(portmap::request(listen_addr.port())));
```

无条件(`--port-mapping` 默认开),端口就是 socket 的监听端口
(`DEFAULT_UDP_PORT = 25585`)。放在 STUN 前是因为在没有映射协议的网络上,
它要耗光自己的预算才能确认"没人在家",那段时间不该叠加到房间码出现之前。

## 2. `request(local_port)` — portmap.rs:169

```
HELD.lock()
  ├─ 已有同端口的 Held → 直接 return *grants.borrow()   // 不碰网络
  └─ 否则:
       watch::channel(None)                            // 接收端当场丢弃
       spawn(timeout(ATTEMPT_BUDGET=12s, attempt(port)))
       timeout(FIRST_REPORT=1s, &mut running)
         ├─ Ok  → grants.send(grant); spawn(renew_forever)
         └─ Err → spawn { running.await; late.send; renew_forever }
                  return None                          // 首次汇报说"没有"
       *held = Some(Held { port, grants })
```

进程级单例 `static HELD: LazyLock<Mutex<Option<Held>>>`(:153)。映射是挂在网关上
的东西,不是可以重复做的测量;问两次会让第一份自生自灭,同时跑两个租约。

**两级预算是关键**:`FIRST_REPORT = 1s` 只管首次汇报,`ATTEMPT_BUDGET = 12s` 是
尝试本身。超过 1 秒的授权不丢弃,通过 watch 通道晚点送达。

原因在 `UPNP_SEARCH = 5s` 的注释里(:77):SSDP M-SEARCH 带 `MX:3`,规范要求设备
**随机等 0~MX 秒**再回复,所以一台完全正常的路由器合法地沉默三秒。以前用 1 秒
统一预算,结果是三个协议全开的路由器每次都报告"什么都没有"。

## 3. `attempt(port)` — portmap.rs:332

```rust
let (gateway, upnp) = tokio::join!(gateway_protocols(port), upnp(port));
if let Some(mapping) = gateway { return Some(grant_of(&mapping)); }
match upnp { Ok((external_port, reported)) => Some(Grant{..}), Err(_) => None }
```

两族并行,不是串行——否则预算变成两次沉默之和。PCP/NAT-PMP 优先:它们只花一次
UDP 往返,而且**回报租约和 epoch**,这是能续期的前提。

### 3a. `gateway_protocols` — :364

一次 `PortMapping::new` 同时试 PCP 和 NAT-PMP(两者请求相同、只有回复不同),
`external_port: Some(port)`,`lifetime = LIFETIME = 7200s`,
重试 `initial 200ms × max 2 次`,封顶 `FIRST_REPORT`。
返回 `PortMapping` 本体而不只是地址——续期任务需要里面的租约和 epoch。

### 3b. `upnp` — :475

```
search_gateway(timeout: UPNP_SEARCH=5s)
local_ipv4_towards(gateway.addr.ip())      // 连一个 UDP socket 问内核走哪个源地址
upnp_map(gateway, (local, port), port)
gateway.get_external_ip()
```

`local_ipv4_towards`(:574)用的是"connect 一个 UDP socket 再读 local_addr"。
之前是枚举网卡取第一个,在装了 mesh VPN 的机器上会挑到 VPN 地址,路由器回 718
(ConflictInMappingEntry)。

### 3c. `upnp_map` — :433

```rust
const LEASES: [u32; 2] = [LIFETIME.as_secs() as u32, 0];
for lease in LEASES {
    gateway.add_port(UDP, port.get(), local_addr, lease, "Pearl")  // external == internal
}
// 两次都被拒才退到:
gateway.add_any_port(UDP, local_addr, 0, "Pearl")
```

三次尝试,顺序有意义:

1. **自己的端口 + 有限租约** — 想要的形态
2. **自己的端口 + 永久租约** — 有些路由器回 725(OnlyPermanentLeasesSupported)
3. **任意端口** — 兜底

先要自己的端口,是因为最早的实现直接调 `add_any_port`,一台什么都没映射的家用
网关回了 728(NoPortMapsAvailable)——那是"没真正实现预留端口"的回答,不是
"没端口了",同一台设备对明确请求就给。而且固定端口本来就是想要的:
`DEFAULT_UDP_PORT` 定死就是为了转发能跨重启存活。

**注意**:走到第 3 步时 `external_port != port`,函数返回网关给的那个端口。
`Verdict::Inner` 不携带这一位。

## 4. `accept(grant, public_ip)` — portmap.rs:515

```rust
let Some(public_ip) = public_ip else { return Verdict::Nothing };   // 没有 STUN 观测
if let Some(reported) = reported && reported != IpAddr::V4(public_ip) {
    return Verdict::Inner(protocol);                                 // 双层 NAT
}
Verdict::Reachable(Mapped { external: (public_ip, external_port), protocol })
```

`public_ip` 是 STUN 看到的地址,同时是**建候选的地址来源**和**映射是否在最外层
NAT 上的检查**。网关报的地址和 STUN 看到的不一致 → 这个映射做在中间层网络上。

`Verdict::Inner` 只是不广播地址;**映射本身不撤销、不停止续期**。理由在模块头
注释(:18-38):`AddPortMapping` 除了给地址,还在内层路由器上装了一条
`WAN:p → host:p`,让那个端口对陌生源变成 endpoint-independent。

NAT-PMP 的 `reported` 是 `None`(:408),没有东西可以反驳,所以双层 NAT 下
NAT-PMP 的授权会被判成 `Reachable` 溜过去。PCP 和 UPnP 才抓得住。

## 5. `probe.rs:426-446` — 判决转成 `Forwarding`

```rust
let mut forwarded = Forwarding::Off;
if let Some(mapping) = mapping {
    forwarded = Forwarding::Declined;
    let public_ip = mapped_addresses.iter().find_map(...v4...);
    let granted = mapping.await...;
    match granted.map(|grant| portmap::accept(grant, public_ip)) {
        Some(Verdict::Reachable(mapped)) => {
            adopt_mapped_candidate(&mut candidates, mapped.external);
            forwarded = Forwarding::Granted { address, protocol };
        }
        Some(Verdict::Inner(protocol)) => forwarded = Forwarding::Inner { protocol },
        Some(Verdict::Nothing) | None => {}
    }
}
```

`Forwarding`(`probe.rs:164`)有四态:`Off` / `Declined` / `Inner { protocol }` /
`Granted { address, protocol }`。存在的理由是候选列表本身说不清楚:少一个 `Mapped`
候选,"没人应答"和"没人问过"长得一模一样。

`adopt_mapped_candidate`(:556)会**先删掉同地址的 STUN 候选再插入 `Mapped`**。
同一个地址,`Mapped` 是更真的描述——它接受任何人的包,而 STUN 观测只描述了
朝一个目的地做的映射。

`Verdict::Inner` 不建任何候选,候选列表里留下的是普通的 STUN 候选。

## 6. `renew_forever(port, grants)` — portmap.rs:267

```
loop {
    sleep(renew_delay(mapping.expiration - now))
    if grants.is_closed() { return }
    kept = mapping.renew()                       // 只有 PCP/NAT-PMP 有
    if !kept { mapping = gateway_protocols(port) }
    grant = match mapping {
        Some(held) => { if epoch 倒退 → log "网关重启过"; Some(grant_of(held)) }
        None       => timeout(ATTEMPT_BUDGET, attempt(port))   // UPnP 走这条
    }
    grants.send_if_modified(|current| external_port 变了才算变)
}
```

`renew_delay`(:397):`(remaining/2).clamp(RENEW_FLOOR=15s, RENEW_CEILING=600s)`,
手上没东西时是 `RENEW_CEILING`。

- **一半租约**是 RFC 的建议,留出一次重试的余地。
- **600 秒天花板**和租约无关,它限制的是"网关重启了多久才被发现"。网关重启会
  丢掉所有映射且不声张。
- **15 秒地板**防止回极短租约的网关把这里变成忙循环。

UPnP 没有续期原语,所以走 `None` 分支重做整个 `attempt`,并且拿满预算——
这里没有人在等,截短才会丢掉本来还在的映射。

`grants.is_closed()` 是提前返回条件。tokio 的 watch 在**零接收端**时就报 closed,
而 `request` 里 `let (grants, _) = ...` 当场丢了接收端。它能活下来,靠的是
`session.rs:481` 的 `AddressWatch::new` 在 600 秒的第一个 tick 之前订阅了。
一次性的 `pearl probe` 没有订阅者,续期在 600 秒时静默结束——进程早退出了,
映射按路由器租期自己过期。

## 7. `subscribe()` / `subscribe_to()` — portmap.rs:230, 250

```rust
pub async fn subscribe() -> watch::Receiver<Option<Grant>> {
    match HELD.lock().await.as_ref() {
        Some(existing) => subscribe_to(&existing.grants),
        None => watch::channel(None).1,     // 无发送端,永不触发
    }
}

fn subscribe_to(grants: &watch::Sender<Option<Grant>>) -> watch::Receiver<Option<Grant>> {
    let mut receiver = grants.subscribe();
    let already_granted = receiver.borrow().is_some();
    if already_granted { receiver.mark_changed(); }   // 已在手的授权算作新消息
    receiver
}
```

`mark_changed` 那一行的原因:`changed()` 只报订阅之后发出的东西,而 UPnP 的授权
因为 MX:3 几乎必然走 `request` 的超时分支——发出时通道上还没有接收端,值进去了,
send 报告没有接收者,稍后订阅的会话看到的是一个安静的通道,会一直等下去。

`HELD` 为 `None` 时返回的是**空通道的接收端**:没有发送端,`changed()` 立刻返回
`Err`。会话侧靠这个区分"没人持有映射"和"持有但没变化"。

## 8. 会话侧 — session.rs

```rust
// AddressWatch::new(), :364
mapping: portmap::subscribe().await,

// mapping_changed(), :408 —— 通道关闭时永不返回,否则 select! 会空转
if mapping.changed().await.is_err() { std::future::pending::<()>().await; }

// run_established 的 select!, :759 和 :1995
() = mapping_changed(&mut addresses.mapping) => {
    tracing::info!("the forwarded port changed; re-publishing candidates");
    addresses.reprobe();
}
```

重新探测走 `publish_refresh`,重新发一次 `NetworkReady { forwarded, .. }`,
候选重新推给信令服务器。重探时 `request()` 命中 `HELD` 的快路径,
直接 `borrow()` 返回,不碰网络。

`AddressWatch` 另有一个 `ADDRESS_CHECK_INTERVAL = 15s` 的 tick,但那个只在
**本机地址列表变化**时才重探,地址没变不会重新 STUN。

## 9. CLI 显示 — pearl-cli/src/status.rs:417

```rust
Forwarding::Off      => "not asked for"
Forwarding::Declined => "none · no gateway answered"
Forwarding::Inner{p} => format!("{p} · router only · a second NAT is in the way")
Forwarding::Granted  => format!("{address} · {protocol}")
```

## 10. 打洞两侧用的 socket

| | 主 socket(被映射的那个)| 生日阶段的 socket |
|---|---|---|
| 端口 | `DEFAULT_UDP_PORT`,UPnP/PCP 映射的就是它 | `bind((UNSPECIFIED, 0))`,临时端口,`punch.rs:681` |
| 谁用 | EIM 侧发猜测(`birthday_eim_paced` 走 `puncher`)| EDM 侧持 256 个映射 |

**EDM 侧那 256 个 socket 不在任何端口映射的覆盖范围内。** 端口映射只作用于主
socket,也就是对端探测公布端点时的落点。

## 11. 相关常量一览

| 常量 | 值 | 位置 |
|---|---|---|
| `FIRST_REPORT` | 1s | portmap.rs:58 |
| `ATTEMPT_BUDGET` | 12s | :75 |
| `UPNP_SEARCH` | 5s | :79 |
| `GATEWAY_RETRIES` / `GATEWAY_FIRST_TIMEOUT` | 2 / 200ms | :87 |
| `LIFETIME` | 7200s | :93 |
| `RENEW_CEILING` / `RENEW_FLOOR` | 600s / 15s | :103 |
| `DEFAULT_UDP_PORT` | 25585 | probe.rs:35 |
| `ADDRESS_CHECK_INTERVAL` | 15s | session.rs:43 |

## 12. 测试 — portmap.rs:584 起

| 测试 | 守住什么 |
|---|---|
| `a_mapping_the_internet_agrees_with_is_announced` | 网关和 STUN 一致 → `Reachable` |
| `a_mapping_on_a_middle_network_is_kept_without_being_announced` | 报私网地址 → `Inner`,不是丢弃 |
| `nat_pmp_is_trusted_because_it_reports_no_address_to_check` | `reported: None` → `Reachable` |
| `a_mapping_is_useless_without_a_public_address` | 无 STUN 观测 → `Nothing` |
| `a_grant_that_landed_before_anyone_watched_still_reaches_them` | 订阅前到达的授权要唤醒 |
| `an_empty_channel_still_leaves_a_watcher_waiting` | 空通道不能唤醒,否则会话循环空转 |
| `watching_a_mapping_nobody_holds_never_fires` | `HELD` 为空时 `changed()` 报 `Err` |
| `a_lease_is_renewed_at_half_of_it_and_checked_regardless` | `renew_delay` 的三段行为 |
| `the_attempt_outlives_the_wait_for_it` | `UPNP_SEARCH ≥ 3s`,`ATTEMPT_BUDGET > 2×`,`FIRST_REPORT×3 < UPNP_SEARCH` |

## 13. 代码里已知没做的事

- `Verdict::Inner` 不区分 external 是否等于 internal。走到 `add_any_port` 兜底
  分支时两者不等,但状态一样。
- 没有为映射端口做独立保活。QUIC 的 20 秒 keepalive(`transport.rs:203`)只在连接
  建立后生效。
- NAT-PMP 在双层 NAT 下检测不出来(`reported` 恒为 `None`)。
