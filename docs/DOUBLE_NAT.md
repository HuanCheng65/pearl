# 双层 NAT 下的端口映射:现在的实现

面向 review。描述的是代码现状(`8998a38`、`72466e8` 之后),不是设想。

## 1. 场景

```
B 端(家庭)                                A 端(服务器)
192.168.123.x:p                            Linux
      │                                    NAT444
   家用路由器  WAN 10.0.69.217                 │
      │       (RFC1918 → 双层 NAT 确认)      出口 36.112.3.90
   运营商 CGNAT                              mapping = EDM(对称)
      │
   公网 113.201.17.105:q
```

B 侧实测 endpoint-independent mapping(两台 STUN 服务器看到同一外部端口)。
路由器支持 UPnP IGD,`AddPortMapping` 成功,但 `GetExternalIPAddress` 返回
`10.0.69.217`——映射只在中间层。

历史上这个环境的入站可达性严格跟随路由器的 DMZ 指向,而路由器同时只能设一台
DMZ 主机。

## 2. 端口映射在这里的价值,不是地址

`GetExternalIPAddress` 返回私网地址,只说明这个映射**不能替代 STUN 做地址发现**。
但 `AddPortMapping` 还做了第二件事,和地址无关:

> 它在内层路由器上装了一条 `WAN:p → host:p` 的 DNAT,**对该端口而言,内层过滤
> 变成 endpoint-independent**。

这正是打洞需要内层路由器做的事——对端 NAT 分配的源端口不可预测,而路由器默认
只放行这个 socket 已经发过的目的地。这也正是 DMZ 在做的事,区别是**按端口粒度,
所以每台机器可以各持一份**,不再争抢路由器唯一的 DMZ 位。

## 3. 完整链路,以及每一环由什么保证

A 的探测包要走到 B:

```
36.112.3.90:随机 → 113.201.17.105:q → CGNAT → 10.0.69.217:p → 路由器 → 192.168.123.x:p
```

需要同时成立:

| # | 条件 | 由什么保证 |
|---|---|---|
| ① | 内层路由器接受发往 `WAN:p` 的陌生源包 | **UPnP `AddPortMapping`**,`portmap.rs:442-457` |
| ② | 外层 CGNAT 把 `113.201.17.105:q` 转发到 `10.0.69.217:p`,且不因源陌生而丢弃 | **未知,代码管不到** |
| ③ | `q` 是 B 通过 STUN 观测到、并广播给对端的那个端口,且打洞时仍有效 | STUN 候选,`probe.rs` |
| ④ | `p` 同时是 socket 本地端口、UPnP 的 internal 与 external 端口、以及**内层路由器出站 SNAT 保留的端口** | 部分保证,见下 |

### 关于 ①

`portmap::request(listen_addr.port())` 在 STUN 之前无条件发起
(`probe.rs:368`,`--port-mapping` 默认开)。链路
`request → attempt → upnp → upnp_map → add_port` 中没有提前退出,
所以 SOAP 调用**一定发生**,与后续判定无关。

### 关于 ④ —— 这是最主要的未验证假设

`upnp_map` 先用**我们自己的端口**申请 external=internal:

```rust
gateway.add_port(PROTOCOL, port.get(), local_addr, lease, "Pearl")
```

若成功,DNAT 是 `WAN:p → host:p`。但链路要成立,还需要 CGNAT 上存在
`113.201.17.105:q → 10.0.69.217:p` 这条映射,而它是由 B 的**出站**流量建立的——
也就是说**内层路由器出站 SNAT 必须也用 p**。

多数消费级路由器在端口空闲时做端口保留(port preservation),但这一条
**我们没有测量,也无法从 B 侧观测**。B 只能看到 CGNAT 给的 `q`,看不到中间的
`p`。如果路由器 SNAT 选了别的端口 `p'`,那么 CGNAT 映射指向 `10.0.69.217:p'`,
陌生源包落在 `WAN:p'`——UPnP 的 DNAT 在 `p` 上,救不了。

**这一条整条路径成不成立,就压在它上面。**

## 4. 已知会过度声称的地方(未修)

`upnp_map` 在自有端口被拒时会退到:

```rust
gateway.add_any_port(PROTOCOL, local_addr, 0, "Pearl")
```

此时 external ≠ internal,DNAT 是 `WAN:其他 → host:p`。上面 ④ 的推理立刻不成立:
出站流量走的是 `p`,而 DNAT 装在另一个端口上,陌生源包不会到那里。

**但代码此刻仍然记为 `Verdict::Inner`,面板照样显示"路由器已转发"。**
`Verdict::Inner(Protocol)` 没有携带 external 是否等于 internal 这个信息,
所以这个状态在 `add_any_port` 分支下是不诚实的。

修法是让 `Inner` 带上这一位,或在 external ≠ internal 时降级为 `Declined`。
尚未做,等 review 意见。

## 5. 哪一侧受益

| | B(家庭,EIM,猜测方)| A(服务器,EDM,持映射方)|
|---|---|---|
| 打洞角色 | 朝 A 喷 3072 个猜测 | 开 256 个 socket 持有映射 |
| 用的 socket | **主 socket**(`p`,被 UPnP 覆盖)| 256 个临时 socket,`bind(0)`,**不被任何映射覆盖**(`punch.rs:681`)|
| 需要 UPnP 吗 | **是**——A 的探测打向 B 公布的端点,源端口陌生 | 否——A 的回包沿 B 出站建立的五元组精确匹配 |

所以这条路径**只对 B 这一侧有意义**,替代的正是 B 的 DMZ。

## 6. 代码不能回答的问题

- **② 外层 CGNAT 的过滤行为。** 一次观测里 B 在自己的直连窗口内、一个猜测都没发时,
  收到了来自 `36.112.3.90` 三个不同陌生源端口的探测(`:10166 / :10619 / :10652`,
  100ms 内)。这说明**那一刻**链路是通的,但当时 DMZ 是开着的,所以它只证明了
  CGNAT 放行,没有证明去掉 DMZ 后 UPnP 能顶上。
- **④ 路由器的 SNAT 端口保留行为。**
- **CGNAT 映射的老化。** 我们没有为 `p` 做独立的保活。QUIC 的 20 秒 keepalive
  (`transport.rs:203`)只在连接建立后生效;`AddressWatch` 每 15 秒只检查本机地址
  是否变化,地址没变**不会**重新 STUN。所以空闲期 `q` 可能悄悄失效。

## 7. 怎么验(不需要公网机器)

同一对机器,同一网络,**把 DMZ 关掉**,各跑两次:

1. 正常运行 — `Forwarded` 应显示
   `UPnP IGD · router only · a second NAT is in the way`
2. `--no-port-mapping`

两者的直连成功率之差,就是 ①+④ 这条路径的全部效果。若 (1) 能连而 (2) 不能,
说明 UPnP 确实顶替了 DMZ;若两者都不能,说明卡在 ② 或 ④。

## 8. 这两个 commit 改了什么

- `8998a38` — `portmap::accept` 从 `Option<Mapped>` 改为三态 `Verdict`
  (`Reachable` / `Inner` / `Nothing`)。此前双层 NAT 的授权被整个丢弃并报告成
  "没有网关应答",而**映射其实一直在路由器上**——只有汇报是错的。
- `72466e8` — 迟到的授权此前可能永远送不到会话。`changed()` 只报订阅之后的变更,
  而 UPnP 的授权因为 MX:3 几乎必然迟到,发出时通道上还没有接收端。是否被收到
  取决于路由器 SSDP 回复和会话进入主循环之间的赛跑。现在订阅时会把手上已有的
  授权算作新消息。
