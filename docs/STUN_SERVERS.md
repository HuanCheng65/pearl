# STUN Server Policy

Pearl uses public STUN servers only for RFC 5389 Binding requests. Each probe reuses one UDP socket so mapped-address differences reveal endpoint-dependent NAT behavior.

## Default Pool

| Priority | Address | Operator/region | 2026-08-03 UDP check |
|---:|---|---|---|
| 1 | `stun.miwifi.com:3478` | Xiaomi, mainland China | Passed |
| 2 | `stun.chat.bilibili.com:3478` | Bilibili, mainland China | Passed |
| 3 | `stun.douyucdn.cn:18000` | Douyu, mainland China | Passed |
| 4 | `stun.hitv.com:3478` | Mango TV, mainland China | Passed |
| 5 | `stun.cloudflare.com:3478` | Cloudflare, global fallback | Passed |

Runtime probing stops after two successful responses. A 1.5-second total deadline covers DNS resolution and the UDP response for each server.

The following mainland candidates timed out during the same 1.2-second comparative check: `stun.cdnbye.com:3478`, `stun.yy.com:3478`, and `stun.qq.com:3478`. They remain useful for later cross-network rechecks.

## Sources

- [always-online-stun TCP list](https://github.com/pradt2/always-online-stun/blob/master/valid_hosts_tcp.txt): candidate discovery and TCP reachability reference.
- [NATMap public STUN discussion](https://github.com/heiher/natmap/issues/18): UDP-specific mainland candidates and operator notes.

TCP reachability and UDP Binding reachability are separate measurements. Pearl promotes a candidate into the default pool after UDP checks from multiple mainland networks.

## Maintenance

1. Run `pearl probe` from China Telecom, China Unicom, China Mobile, campus networks, and mobile hotspots before each release.
2. Keep at least two operators in the first four entries and one global fallback.
3. Remove a server after repeated failure across three network providers.
4. Keep the list configurable through repeated `--stun` flags and future launcher settings.
5. Send only compact Binding requests and stop after two valid responses to limit public-service load.

