# 端口映射的代码实现

`pearl-core/src/portmap.rs` 全流程,以及它和 `probe.rs` / `session.rs` 的接口。
行号对应 `2edc8c7`。

## 0. 四个数据类型

```rust
// 网关说了什么,还没判断值不值钱
pub struct Grant {
    pub external_port: u16,
    pub internal_port: u16,         // 要的是哪个端口,用来判断给的是不是同一个
    pub reported: Option<IpAddr>,   // 协议报告的外部地址
    pub protocol: Protocol,         // Pcp | NatPmp | Upnp
}

// 判断之后
pub enum Verdict {
    Reachable(Mapped),    // 地址可用,建候选
    Inner(Protocol),      // 地址不可用,但装在我们自己的端口上,过滤仍被放宽
    Misplaced(Protocol),  // 地址不可用,且装在别的端口上,什么都不是
    Nothing,              // 无从判断
}

pub struct Mapped { pub external: SocketAddr, pub protocol: Protocol }

// 拆映射需要的东西(:202)
enum Keeper {
    Upnp { gateway: Box<UpnpGateway>, external_port: u16 },  // UPnP 没有句柄
    Gateway(Box<PortMapping>),                               // PCP/NAT-PMP 自带
}
```

`Grant` 和 `Mapped` 分开,是因为要网关和查网关发生在不同时刻:发请求不需要
STUN 的任何东西,所以它和 STUN 并行跑,`accept()` 在两边都回来之后才裁决。

`internal_port` 存在的原因:网关可能转发**另一个**端口(见 §3c 的兜底梯子)。
在最外层 NAT 上这没有代价——对端拨的就是公布的那个端口。在中间层 NAT 上代价
是全部,因为这种映射唯一还能做的事,就是把陌生源放进**本 socket 正在用的**那个
端口。

## 1. 谁发起

`probe.rs:377`,在 STUN 查询**之前**:

```rust
let mapping = options
    .port_mapping
    .then(|| tokio::spawn(portmap::request(listen_addr.port())));
```

无条件(`--port-mapping` 默认开),端口就是 socket 的监听端口
(`DEFAULT_UDP_PORT = 25585`)。放在 STUN 前是因为在没有映射协议的网络上,
它要耗光自己的预算才能确认"没人在家",那段时间不该叠加到房间码出现之前。

## 2. `request(local_port)` — portmap.rs:250

```
HELD.lock()
  ├─ 已有同端口的 Held → 直接 return *grants.borrow()   // 不碰网络
  └─ 否则:
       watch::channel(None)                            // 接收端当场丢弃
       keeping = Arc<Mutex<Keeping>>                   // 和续期、release 共享
       spawn(timeout(ATTEMPT_BUDGET=12s, attempt(port, tidy=true)))
       timeout(FIRST_REPORT=1s, &mut running)
         ├─ Ok  → take_hold(); grants.send(); spawn(renew_forever)
         └─ Err → spawn { running.await; take_hold(); late.send; renew_forever }
                  return None                          // 首次汇报说"没有"
       *held = Some(Held { port, grants, keeping })
```

进程级单例 `static HELD`(:172)。映射是挂在网关上的东西,不是可以重复做的测量;
问两次会让第一份自生自灭,同时跑两个租约。

**两级预算是关键**:`FIRST_REPORT = 1s` 只管首次汇报,`ATTEMPT_BUDGET = 12s` 是
尝试本身。超过 1 秒的授权不丢弃,通过 watch 通道晚点送达。

原因在 `UPNP_SEARCH = 5s` 的注释里(:77):SSDP M-SEARCH 带 `MX:3`,规范要求设备
**随机等 0~MX 秒**再回复,所以一台完全正常的路由器合法地沉默三秒。以前用 1 秒
统一预算,结果是三个协议全开的路由器每次都报告"什么都没有"。

`take_hold`(:317)把 `Keeper` 放进共享槽;若 `Keeping.released` 已被置位
(会话在网关回话之前就结束了),它当场把映射拆掉再返回 `None`。

## 3. `attempt(port, tidy)` — portmap.rs:478

```rust
let (gateway, upnp) = tokio::join!(gateway_protocols(port), upnp(port, tidy));
if let Some(mapping) = gateway {
    if let Ok((_, spare)) = upnp { spare.release().await; }   // 输家不能留在路由器上
    return Some((grant_of(&mapping).await, Keeper::Gateway(Box::new(mapping))));
}
match upnp { Ok(made) => Some(made), Err(_) => None }
```

两族并行,不是串行——否则预算变成两次沉默之和。PCP/NAT-PMP 优先:它们只花一次
UDP 往返,而且**回报租约和 epoch**,这是能续期的前提。

并行的代价是**两族可能都装上了映射**,而只有一个会被续期。输家当场拆掉。

### 3a. `gateway_protocols` — :514

一次 `PortMapping::new` 同时试 PCP 和 NAT-PMP(两者请求相同、只有回复不同),
`external_port: Some(port)`,`lifetime = LIFETIME = 7200s`,
重试 `initial 200ms × max 2 次`,封顶 `FIRST_REPORT`。
返回 `PortMapping` 本体而不只是地址——续期和拆除都需要它。

### 3b. `grant_of` + `natpmp_external_address` — :555, :580

```rust
PortMappingType::Pcp { external_ip, .. } => (Protocol::Pcp, Some(external_ip)),
PortMappingType::NatPmp => (Protocol::NatPmp, natpmp_external_address(mapping).await),
```

NAT-PMP 的**建映射回复**不带外部地址,但协议本身有一个专门的请求带:
RFC 6886 §3.2,opcode 0,对同一个网关再发一个数据报。不问的话,NAT-PMP 就是
唯一无法和 STUN 对质的协议——双层 NAT 下它的授权会被判成 `Reachable`,
建出"公网 IP + 中间层端口"的假候选。网关不答时退回 `None`,和以前一样。

### 3c. `upnp` — :669

```
search_gateway(timeout: UPNP_SEARCH=5s)
local_ipv4_towards(gateway.addr.ip())      // 连一个 UDP socket 问内核走哪个源地址
clear_stale(&gateway, local)               // 仅首次尝试
upnp_map(gateway, (local, port), port)
gateway.get_external_ip()
```

`local_ipv4_towards`(:858)用的是"connect 一个 UDP socket 再读 local_addr"。
之前是枚举网卡取第一个,在装了 mesh VPN 的机器上会挑到 VPN 地址,路由器回 718
(ConflictInMappingEntry)。

### 3d. `clear_stale` — :719,`MAX_MAPPING_SCAN = 64`

`get_generic_port_mapping_entry(index)` 从 0 枚举到出错为止。**先读完整张表再动手**
——条目按下标寻址,删一条后面全部重编号。

对 description 为 `"Pearl"` 且协议为 UDP 的条目:

- `internal_client` == 本机地址 → 删。这是自己上次运行留下的。
- 否则 → **只记日志,不删**。那是同网段另一台机器的 Pearl,很可能正在运行,
  删掉会切断对方的会话——两台机器会整晚互相删映射。而且这条日志本身有用:
  它正是网关即将拒绝这个端口的原因。

只在**首次**尝试时跑(`tidy` 参数)。续期时重跑会把自己刚建好的删掉再建一遍。

### 3e. `upnp_map` — :616

```rust
const LEASES: [u32; 2] = [LIFETIME.as_secs() as u32, 0];
for lease in LEASES {
    gateway.add_port(UDP, port.get(), local_addr, lease, DESCRIPTION)  // external == internal
}
// 两次都被拒才退到:
gateway.add_any_port(UDP, local_addr, 0, DESCRIPTION)
```

三级梯子:

1. **自己的端口 + 有限租约** — 想要的形态
2. **自己的端口 + 永久租约** — 有些路由器回 725(OnlyPermanentLeasesSupported)
3. **任意端口** — 兜底,此时 `external_port != internal_port`

先要自己的端口,是因为最早的实现直接调 `add_any_port`,一台什么都没映射的家用
网关回了 728(NoPortMapsAvailable)——那是"没真正实现预留端口"的回答,不是
"没端口了",同一台设备对明确请求就给。

**每一级失败都当场落日志**,不只是三级全败时。被跨过去的那一级才是关键信息:
718 之后第二级成功,读起来和一次普通成功完全一样,除非把拒绝写下来。

## 4. `accept(grant, public_ip)` — portmap.rs:787

```rust
let Some(public_ip) = public_ip else { return Verdict::Nothing };
if let Some(reported) = reported && reported != IpAddr::V4(public_ip) {
    if !grant.forwards_our_port() { return Verdict::Misplaced(protocol); }
    return Verdict::Inner(protocol);
}
Verdict::Reachable(Mapped { external: (public_ip, external_port), protocol })
```

`public_ip` 是 STUN 看到的地址,同时是**建候选的地址来源**和**映射是否在最外层
NAT 上的检查**。

`Inner` 只是不广播地址,**映射本身不撤销、不停止续期**。理由在模块头注释
(:18-38):`AddPortMapping` 在内层路由器上装了一条 `WAN:p → host:p`,
让那个端口对陌生源变成 endpoint-independent。

`Misplaced` 是 `Inner` 减掉这个理由:门装在一个没人从那里发包的端口上。

注意 `Reachable` 分支**不看**端口是否一致——地址可拨时,对端拨的就是网关选的
那个端口,选哪个都无所谓。

## 5. `release()` — portmap.rs:337

```rust
let mut keeping = existing.keeping.lock().await;
keeping.released = true;             // 挡住续期把它再建回来
let Some(keeper) = keeping.keeper.take() else { return };
drop(keeping);
keeper.release().await;              // remove_port / PortMapping::try_drop
```

之前完全没有这个。租约是 7200 秒、兜底那级是**永久**,所以每次运行都在路由器上
留下一条指向"本机当时的内网地址"的转发。下次运行要同一个端口时被拒(718),
撞的是自己上次留下的映射,而且那台机器可能已经关了。一次性的 `pearl probe` 最糟:
它和会话一样申请转发,然后带着没人监听的端口退出。

调用点在 `pearl-cli/src/main.rs`:`with_status` 结束时,以及 `Command::Probe`
打印完报告之后。都套 `RELEASE_BUDGET = 1.5s` 的超时——网关不答不能拖住按了 q 的人。

`released` 标志是必需的:`renew_forever` 醒来后会检查它,否则一次在途的续期会把
刚拆掉的映射重新建起来,而那时已经没有东西能再拆一次了。

## 6. `renew_forever(port, grants, keeping)` — portmap.rs:392

```
loop {
    sleep(renew_delay(Keeper::Gateway 的剩余租期))
    if grants.is_closed() { return }
    { lock keeping
      if released { return }
      Keeper::Gateway → mapping.renew()            // 只有 PCP/NAT-PMP 有
      成功 → grant_of(mapping).await               // epoch 倒退则记"网关重启过"
      失败/UPnP/空 → renewed = None }
    renewed 为 None → timeout(ATTEMPT_BUDGET, attempt(port, tidy=false)) + take_hold
    grants.send_if_modified(|current| external_port 变了才算变)
}
```

`renew_delay`(:547):`(remaining/2).clamp(RENEW_FLOOR=15s, RENEW_CEILING=600s)`,
手上没东西时是 `RENEW_CEILING`。

- **一半租约**是 RFC 的建议,留出一次重试的余地。
- **600 秒天花板**和租约无关,它限制的是"网关重启了多久才被发现"。
- **15 秒地板**防止回极短租约的网关把这里变成忙循环。

UPnP 没有续期原语,所以重做整个 `attempt`,并且拿满预算——这里没有人在等,
截短才会丢掉本来还在的映射。

`grants.is_closed()` 是提前返回条件。tokio 的 watch 在**零接收端**时就报 closed,
而 `request` 里 `let (grants, _) = ...` 当场丢了接收端。它能活下来,靠的是
`session.rs:528` 的 `AddressWatch::new` 在 600 秒的第一个 tick 之前订阅了。

## 7. `subscribe()` / `subscribe_to()` — portmap.rs:355, 375

```rust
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

`HELD` 为 `None` 时返回**空通道的接收端**:没有发送端,`changed()` 立刻返回 `Err`。
会话侧靠这个区分"没人持有映射"和"持有但没变化"。

## 8. `probe.rs:435-457` — 判决转成 `Forwarding`

```rust
let mut forwarded = Forwarding::Off;
if let Some(mapping) = mapping {
    forwarded = Forwarding::Declined;
    match granted.map(|grant| portmap::accept(grant, public_ip)) {
        Some(Verdict::Reachable(mapped)) => {
            adopt_mapped_candidate(&mut candidates, mapped.external);
            forwarded = Forwarding::Granted { address, protocol };
        }
        Some(Verdict::Inner(protocol))     => forwarded = Forwarding::Inner { protocol },
        Some(Verdict::Misplaced(protocol)) => forwarded = Forwarding::Misplaced { protocol },
        Some(Verdict::Nothing) | None => {}
    }
}
```

`Forwarding`(`probe.rs:164`)五态。存在的理由是候选列表本身说不清楚:少一个
`Mapped` 候选,"没人应答"和"没人问过"长得一模一样。

`adopt_mapped_candidate`(:568)会**先删掉同地址的 STUN 候选再插入 `Mapped`**。
同一个地址,`Mapped` 是更真的描述——它接受任何人的包,而 STUN 观测只描述了
朝一个目的地做的映射。注意只删**地址完全相同**的那一条。

`Inner` / `Misplaced` 不建任何候选。

## 9. 会话侧 — session.rs

```rust
// AddressWatch::new(socket, options, published), :528 / :1959
mapping: portmap::subscribe().await,     // :368

// tick(), :389 —— 每 15 秒重探一次,不管地址变没变
// reprobe(), :405 —— refresh 为空时才 spawn,一次只跑一个
// mapping_changed(), :426 —— 通道关闭时永不返回,否则 select! 会空转
// AddressWatch::publish(), :440 —— 只在结果和 published 不同时才发布并返回
// describes_the_same_network(), :475 —— 候选按集合比(排序后),因为收集顺序会变
```

**`tick()` 每 15 秒无条件重探**,而不是只在本机地址变化时。这些 STUN 查询本身
就是目的:NAT 只在持续看到流量时才保住映射,而运营商 NAT 的 UDP 计时器常压在
30–60 秒。此前唯一的保活是 QUIC 的 20 秒 keepalive(`transport.rs:203`),
**只在连接建立后生效**——而连接建立不了正是问题本身。房间码在屏幕上挂一分钟等人
念完,就超过了映射的存活期,对端拿到的是运营商已经收回并重发的端口。EIM 只保证
映射**存活期内**跨目的地一致,不保证过期重建后端口复现。

代价是不能每次都重新发布。`publish()` 只在 `describes_the_same_network` 为假时
才推给信令服务器并返回 `Some`,所以面板不会每 15 秒重画一次。

## 10. CLI 显示 — pearl-cli/src/status.rs

```rust
Forwarding::Off        => "not asked for"
Forwarding::Declined   => "none · no gateway answered"
Forwarding::Inner{p}   => "{p} · router only · a second NAT is in the way"
Forwarding::Misplaced{p} => "{p} · gave a port this socket does not use"
Forwarding::Granted    => "{address} · {protocol}"
```

## 11. 打洞两侧用的 socket

| | 主 socket(被映射的那个)| 生日阶段的 socket |
|---|---|---|
| 端口 | `DEFAULT_UDP_PORT`,UPnP/PCP 映射的就是它 | `bind((UNSPECIFIED, 0))`,临时端口,`punch.rs:681` |
| 谁用 | EIM 侧发猜测(`birthday_eim_paced` 走 `puncher`)| EDM 侧持 256 个映射 |

**EDM 侧那 256 个 socket 不在任何端口映射的覆盖范围内。**

## 12. 常量一览

| 常量 | 值 | 位置 |
|---|---|---|
| `FIRST_REPORT` | 1s | portmap.rs:58 |
| `ATTEMPT_BUDGET` | 12s | :75 |
| `UPNP_SEARCH` | 5s | :79 |
| `GATEWAY_RETRIES` / `GATEWAY_FIRST_TIMEOUT` | 2 / 200ms | :87 |
| `LIFETIME` | 7200s | :93 |
| `RENEW_CEILING` / `RENEW_FLOOR` | 600s / 15s | :103 |
| `MAX_MAPPING_SCAN` | 64 | :709 |
| `RELEASE_BUDGET` | 1.5s | pearl-cli/src/main.rs |
| `DEFAULT_UDP_PORT` | 25585 | probe.rs:35 |
| `ADDRESS_CHECK_INTERVAL` | 15s | session.rs:43 |

## 13. 测试 — portmap.rs:868 起

| 测试 | 守住什么 |
|---|---|
| `a_mapping_the_internet_agrees_with_is_announced` | 网关和 STUN 一致 → `Reachable` |
| `a_mapping_on_a_middle_network_is_kept_without_being_announced` | 报私网地址、端口一致 → `Inner` |
| `a_middle_network_mapping_on_the_wrong_port_does_nothing_at_all` | 报私网地址、端口不一致 → `Misplaced` |
| `a_reachable_mapping_may_sit_on_any_port_it_likes` | 地址可拨时端口不一致无所谓 → `Reachable` |
| `nat_pmp_is_trusted_because_it_reports_no_address_to_check` | 连 opcode 0 都不答 → `Reachable` |
| `a_mapping_is_useless_without_a_public_address` | 无 STUN 观测 → `Nothing` |
| `a_grant_that_landed_before_anyone_watched_still_reaches_them` | 订阅前到达的授权要唤醒 |
| `an_empty_channel_still_leaves_a_watcher_waiting` | 空通道不能唤醒 |
| `watching_a_mapping_nobody_holds_never_fires` | `HELD` 为空时 `changed()` 报 `Err` |
| `a_lease_is_renewed_at_half_of_it_and_checked_regardless` | `renew_delay` 三段行为 |
| `the_attempt_outlives_the_wait_for_it` | 三个预算之间的关系 |

session.rs 侧:`a_refresh_that_found_the_same_network_is_not_news`、
`a_public_port_that_moved_is_the_whole_reason_to_keep_looking`、
`a_forwarded_port_appearing_is_news_even_with_the_same_addresses`。

## 14. 每台机器自己的端口

`probe::preferred_port()`:首次运行在 `DEFAULT_UDP_PORT ..+PORT_SPREAD(1024)`
里随机抽一个,写进配置目录的 `udp-port` 文件,以后每次读它。写不了文件就退回
共享的 25585,也就是旧行为。`--port` / `--udp-port` 仍可显式指定。

**为什么是抽签而不是从机器特征算**:能标识一台机器的东西——网卡地址、哪块网卡
是默认路由——正好是从 Wi-Fi 换到网线时会变的东西,而这个端口必须活过那种变化
才有意义。

范围上下界在**编译期**断言(probe.rs:54):上界要低于三个桌面平台里最低的临时
端口范围(Linux 从 32768 起),下界要避开 25565(服务端)和 25575(RCON)。

配套的前置修复在 `portmap::request`:端口和上次不同时,先 `give_up` 旧的那份。
否则 `renew_forever` 持有的是 sender 的 clone、旧订阅者还握着 receiver,旧循环
不会退出——两个续期循环并存,其中一个指向没人监听的端口,而且再没有东西能把它
拆掉。端口固定时这条路够不着,派生之后就够得着了。

## 15. 代码里已知没做的事

- **`clear_stale` 只在 UPnP 路径上跑。** PCP/NAT-PMP 没有等价的枚举。
- **同一台机器上两个 Pearl 进程会抢同一个 `udp-port`。** 第二个本地 bind 就失败,
  退到临时端口(`port_taken`),那个端口不持久。
- **抽签有碰撞概率。** 1024 个槽位,五台机器约 1%。碰上了就退回今天的行为,
  但现在至少会显示成 `Misplaced` 而不是伪装成成功。
