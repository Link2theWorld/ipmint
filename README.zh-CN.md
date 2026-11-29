# ipmint：IP 质量检测、原生 IP 判断、流媒体与 AI 解锁检测

[![Release](https://img.shields.io/github/v/release/Link2theWorld/ipmint)](https://github.com/Link2theWorld/ipmint/releases/latest)
[![Build](https://github.com/Link2theWorld/ipmint/actions/workflows/release.yml/badge.svg)](https://github.com/Link2theWorld/ipmint/actions/workflows/release.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

`ipmint` 是一个用 Go 写的命令行 IP 质量检测工具。它能告诉你一个 IP 是**原生住宅 IP**、**机房 IP** 还是**广播 IP**，信誉怎么样，能不能用 **Netflix、Disney+、YouTube、TikTok、Spotify、ChatGPT、Claude、Gemini**。可以检测本机出口，也可以检测任意远程 IP，或者检测一个 HTTP / SOCKS5 代理节点的落地 IP。

只有一个静态二进制文件，支持 Linux、macOS、Windows。不需要 root，不需要装依赖，不需要 API key。

## 它解决什么问题

商业 IP 库的标签可以用 geofeed 改，机房段被包装成“住宅 IP”“原生 IP”卖的情况很常见。ipmint 不信单一来源的标签，它的**运营商真实性裁决**会拿五层互相独立的数据交叉比对，并把对不上的地方列出来：

| 层 | 回答的问题 |
|---|---|
| 注册信息（RDAP / WHOIS） | 这段 IP 注册给谁，注册在哪个国家 |
| BGP（RIPEstat） | 全球路由表里实际是哪个前缀、哪个 ASN 在宣告 |
| PeeringDB | 这个 ASN 自己登记的类型：宽带接入、内容、骨干、企业 |
| 反向解析（rDNS / PTR） | PTR 名字像家宽用户线路，还是像服务器 |
| 商业 IP 库 | 各家 IP 情报库把它标成什么 |

```
━━ IPv4  8.8.8.8 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

▌ CARRIER REALITY VERDICT
   Native Datacenter / Hosting
  class: hosting · native: yes · confidence: high

  Layer           Observed                                                        Reads as
  Registry        GOGL · Google LLC · US                                          -
  BGP             8.8.8.0/24 ← AS15169 · GOOGLE - Google LLC · US                 -
  PeeringDB       Google LLC · Content · Global · 152 IX / 135 fac                hosting
  rDNS            dns.google                                                      -
  Commercial DBs  ip-api.com=hosting, ipquery.io=hosting, proxycheck.io=business  hosting
  Geolocation     US (5/5 sources)                                                -

  ✓ Commercial databases label the address HOSTING and PeeringDB lists AS15169 as "Content"
  ✓ Registration country US matches geolocation consensus
```

## 安装

从 [最新 Release](https://github.com/Link2theWorld/ipmint/releases/latest) 下载对应平台的文件：

```sh
# Linux x86-64（ARM 机器换成 ipmint-linux-arm64）
curl -fsSL -o ipmint https://github.com/Link2theWorld/ipmint/releases/latest/download/ipmint-linux-amd64
chmod +x ipmint && ./ipmint
```

```sh
# macOS Apple Silicon（Intel 换成 ipmint-darwin-amd64）
curl -fsSL -o ipmint https://github.com/Link2theWorld/ipmint/releases/latest/download/ipmint-darwin-arm64
chmod +x ipmint && ./ipmint
```

```powershell
# Windows
iwr https://github.com/Link2theWorld/ipmint/releases/latest/download/ipmint-windows-amd64.exe -OutFile ipmint.exe; .\ipmint.exe
```

也可以用 Go 从源码安装：

```sh
go install github.com/Link2theWorld/ipmint/cmd/ipmint@latest
```

每个 Release 都附带 `SHA256SUMS`。

## 用法

```sh
ipmint                                  # 检测本机 IPv4 和 IPv6 出口
ipmint -4                               # 只检测 IPv4
ipmint -t 8.8.8.8                       # 检测一个远程 IP
ipmint -x socks5://user:pass@host:1080  # 检测代理节点的落地 IP
ipmint -i eth1                          # 指定出口网卡
ipmint --json | jq '.results[0].carrier_verdict'
```

| 参数 | 说明 |
|---|---|
| `-4` / `-6` | 只检测 IPv4 或 IPv6 出口。默认两个都测。 |
| `-t, --target <IP>` | 检测远程 IP。25 端口和流媒体这类出站检测会跳过，因为它们反映的是运行工具的这台机器。加上 `--proxy` 才会经目标出口去测。 |
| `-x, --proxy <URL>` | 所有探测走 `http://`、`https://` 或 `socks5://` 代理，可带 `user:pass@`。 |
| `-i, --interface <name>` | 把出站连接绑定到指定网卡。 |
| `--abuseipdb-key` | AbuseIPDB v2 的 key。环境变量 `ABUSEIPDB_API_KEY`。 |
| `--cleantalk-key` | CleanTalk 的 key。环境变量 `CLEANTALK_API_KEY`。 |
| `--ipapiis-key` | 可选的 ipapi.is key，用来拿用途类型和风险字段。环境变量 `IPAPIIS_API_KEY`。 |
| `--json` | 输出完整的 JSON 报告，方便脚本处理。 |
| `--no-color` | 关闭颜色。也支持 `NO_COLOR`，输出不是终端时自动关闭。 |
| `--timeout <时长>` | 每个探测的超时，默认 `8s`。 |

程序里不内置任何 key。没给 key 时，AbuseIPDB 和 CleanTalk 显示为 `Skipped (set …)` 并给出手动查询链接，不会去抓它们的网页。

## 检测项目

| 部分 | 数据来源 |
|---|---|
| IP 归属地、ASN、运营商 | ipinfo.io、ip-api.com、ipapi.is、proxycheck.io、ipquery.io |
| WHOIS / RDAP | `rdap.org`（跳转到 ARIN、RIPE、APNIC、LACNIC、AFRINIC）。RDAP 失败或缺字段时，回退到 43 端口的原始 WHOIS。 |
| BGP 路由 | RIPEstat 的 `network-info`、`as-overview`、`rir-stats-country`、`asn-neighbours` |
| ASN 身份 | PeeringDB 的 `info_type`、`info_scope`、`ix_count`、`fac_count` |
| 反向解析 | PTR 记录，按命名特征分类 |
| IP 类型与风险 | ISP、机房、企业、教育、移动网络，以及代理、VPN、Tor、数据中心、滥用标记，多源汇总，另查 Tor 官方出口列表 |
| IP 信誉 | AbuseIPDB v2、CleanTalk `spam_check` |
| AI 服务 | OpenAI / ChatGPT、Anthropic / Claude、Google Gemini |
| 流媒体解锁 | Netflix（完整解锁或仅自制剧）、Disney+、YouTube Premium、TikTok、Spotify |
| 邮件 | 出站 25 端口（Gmail、QQ、Outlook 的 MX），DNSBL 黑名单（Spamhaus ZEN、Barracuda、SpamCop、UCEPROTECT、PSBL、DroneBL、Mailspike） |

所有探测并发执行，各有独立超时。某个来源失败、被限流或没有 key，只会让它自己的字段变成 `N/A (原因)` 或 `Skipped (原因)`，不会中断整次检测。

## 裁决结果

网络类型来自商业库标签和两层基础设施数据（PeeringDB、rDNS）的比对。是否原生来自注册国家和实际使用国家的比对。

| 裁决 | 出现条件 |
|---|---|
| `Native Residential ISP`、`Native Mobile Carrier` | 商业库标为 ISP 或移动网络，基础设施层没有反证。只有 PeeringDB 或 rDNS 也确认时才给高置信度。 |
| `Native Datacenter / Hosting` | 商业库标为机房。 |
| `Suspected Geofeed-Washed Hosting` | 商业库标为 ISP，但 PeeringDB 把这个 ASN 登记为 `Content`，或 PTR 是机房命名，而且两层都没有指向接入网。也就是疑似洗白的机房 IP。 |
| `Broadcast / Swapped IP (RDAP ≠ BGP)` | 注册国家和实际使用、宣告的国家不一致，也就是广播 IP。 |
| `Likely Residential ISP` | 商业库标为机房，但基础设施层指向接入网。 |
| `Not Announced in BGP` | 路由表里没有覆盖这个地址的前缀。 |
| `Inconclusive` | 独立证据不够。 |

PeeringDB 的 `NSP` 按中性处理，因为骨干运营商既卖给宽带也卖给机房。每个裁决都会列出支持和反对的证据。规则在 `internal/audit/verdict.go`，有表驱动测试覆盖。

## 常见问题

**怎么判断一台 VPS 的 IP 是原生 IP 还是广播 IP？**
在 VPS 上直接运行 `ipmint`，或者在任意机器上运行 `ipmint -t <IP>`。注册国家和使用国家一致时裁决以 `Native` 开头，不一致时是 `Broadcast / Swapped IP`。

**怎么识别被包装成住宅 IP 的机房 IP？**
看裁决是不是 `Suspected Geofeed-Washed Hosting`。IP 库说是 ISP，而 PeeringDB 或 PTR 显示是机房网络时会出现这个结果。

**能检测代理节点或落地机的 IP 吗？**
能。`ipmint -x socks5://host:port` 或 `ipmint -x http://host:port`，报告描述的就是代理的出口 IP，包括流媒体和 AI 的可用性。

**需要 root、Python、curl、jq 吗？**
不需要。它是 `CGO_ENABLED=0` 编译的单个静态文件。

**需要 API key 吗？**
不需要。AbuseIPDB、CleanTalk、ipapi.is 的 key 是可选的，有了信息更全。

**能在脚本里用吗？**
能。`--json` 输出结构化的完整报告。

## 需要知道的限制

- **流媒体和 AI 检测是启发式判断**，基于公开页面，服务商改版后可能失效。Disney+ 只判断首页是否可达，精确判断需要内嵌它的客户端 key，ipmint 不这么做。
- **25 端口只有收到 SMTP `220` 问候才算开放。** 只完成 TCP 握手不算，因为透明代理会在本地接受所有连接。
- **DNSBL 需要干净的 DNS。** 解析结果不在 `127.0.0.0/8` 内（fake-IP 代理、强制门户）会显示 `N/A (unexpected answer …)`。Spamhaus 的 `127.255.255.252/254/255` 显示为 `query refused`，不算上榜。只命中 PBL 显示为 `policy listing`，住宅段命中 PBL 是正常的。
- **不查 SORBS**，它在 2024 年 6 月已经关停。
- **使用代理时**，双栈目标走 IPv4 还是 IPv6 由代理决定。25 端口和 WHOIS 需要原始 TCP，只能走 SOCKS5，HTTP 代理下显示 `N/A`。不读取代理环境变量，只认 `--proxy`。
- **Linux 上的 `-i`** 用 `SO_BINDTODEVICE`，没有权限时退回到绑定网卡的源地址。DNS 查询始终用系统解析器。
- 免 key 的接口有频率限制，查多了会出现 `N/A (rate limited)`。
- ipmint 会把被检测的 IP 发给上面列出的第三方服务。除此之外不发送任何数据，也不向作者发送任何数据。

## 编译与开发

```sh
make build    # 编译当前平台
make cross    # 交叉编译六个平台到 dist/，并生成 SHA256SUMS
make check    # go vet + go test
```

测试用 `httptest`、本地 TCP 监听和假解析器模拟所有外部服务，可以离线运行。推送 `v*` 标签会触发 `.github/workflows/release.yml`，自动测试、交叉编译并发布。

## 许可证

[GPL-3.0-or-later](LICENSE)。ipmint 是从零独立实现的，不包含其他 IP 检测脚本的代码。
