# cdt

自部署的加密隧道。像 hysteria2 / shadowsocks / trojan 一样，自己的机器跑服务端，自己的设备跑客户端。

不同之处：它不发明新的握手，而是**借用别人的 TLS 身份**——未通过认证的连接会被原样转发到 SNI 指向的真实站点，所以主动探测看到的是那家真实服务器，不是你的。

零第三方协议依赖。传输层只用 RFC 标准：TLS 1.3、HTTP/2、HTTP/1.1、WebSocket。

## 特性

- 三种传输形态：`h2`（HTTP/2 数据流）、`flv`（HTTP chunked 长连接）、`ws`（WebSocket）
- 可选的**自实现 TLS 1.3 服务端**，握手字节完全可控（`-owntls`，实验性，见下方限制）
- 借 SNI 身份：不需要域名、不需要证书签发，未认证流量透传到真站
- 双身份：一个 TCP 连接的上下行拆到两条独立隧道，可落在不同 IP
- 客户端多端点、健康探测、自动降权、按体积/时长轮换
- 端到端 AEAD：X25519 + ChaCha20-Poly1305，CDN 和服务端都读不到内容
- 流量塑形：四种包长分布（live / video / chat / api）+ 令牌桶限速
- 零共享默认值：路径、API 前缀、伪装页全部从 secret 派生，每个部署唯一

## 快速开始

服务端：

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout srv.key -out srv.pem -subj '/CN=node'

openssl rand -hex 32 > /etc/cdt/secret

./cdt_srv -listen :443 -cert srv.pem -key srv.key \
  -secret-file /etc/cdt/secret \
  -sni-allow <你要借的域名> \
  -h2 -owntls
```

客户端：

```bash
./cdt_cli -listen 127.0.0.1:1080 \
  -server <服务器IP>:443 \
  -sni <同一个域名> \
  -transport h2 \
  -secret-file /etc/cdt/secret \
  -tofu /etc/cdt/pin \
  -conns 4 -profile live -rate 6000000 \
  -strict
```

`-tofu` 会在首次连接时记录服务器证书指纹，之后每次校验。也可以直接用 `-pin <sha256>` 写死。

不传 `-path` / `-flv-path` 时，路径由 secret 派生，两端自动一致——**不要配死路径**，那是共享指纹。

## 域名怎么选

可以手动配置，也可以使用[在线域名候选发现](SNI_DISCOVERY.md)。`cdt_cli -sni-list -sni-probe-alpn h2` 会从可配置的公开榜单取得候选，验证证书与 ALPN 后输出结果；不再内置第三方域名池，不抓取其他用户通信。发现结果仍需与服务端白名单、证书信任配置协调。

SNI 随机化不等于匿名，也不意味着封锁必然影响该域名的真实服务。域名、目标 IP、协议行为和流量统计可以联合分析；以下项目只是兼容性参考，不是抗识别保证。

要求：

1. 日活大，封它代价高
2. 你机房所在的 ASN 里也有它的节点（一致性更好）
3. A 记录数量多（被抽检时“某个 IP 不在列表里”相对不显眼）
4. 支持 TLS 1.3 + HTTP/2

查法：

```bash
dig +short <候选域名> | head -5
whois -h whois.cymru.com " -v <上面返回的某个IP>"
```

**不要照抄任何文档里的示例域名。** 所有人用同一个域名，那个域名就成了可枚举的目标。

## 传输形态

| 形态 | 外形 | 适合 |
|---|---|---|
| `h2` | HTTP/2 请求，`:path` 为媒体文件 | 默认推荐 |
| `flv` | `GET` + chunked，`Content-Type: video/x-flv` | 直播类身份 |
| `ws` | WebSocket 升级 | 通用兜底 |

服务端同时支持三种，客户端用 `-transport` 选。开 `-h2` 后服务端接受 `h2`；客户端 ALPN 恒为 `h2,http/1.1`，具体传输由首字节判定。

## 双身份

上下行分别走两条隧道：

```bash
./cdt_cli ... \
  -server <A机>:443 -sni <下行域名> -transport h2 -profile live -rate 6000000 \
  -up-server <B机>:443 -up-sni-pool <上行域名> -up-transport ws -up-profile chat -up-rate 500000
```

A 机需要开中继口：

```bash
./cdt_srv -listen :443 ... -relay 10.0.0.2:9443 -relay-secret <另一个随机串>
```

B 机指向 A：

```bash
./cdt_srv -listen :443 ... -peer 10.0.0.1:9443 -relay-secret <同一个串>
```

中继链路是 AEAD 加密 + 时间戳 + 一次性 nonce。上下行落在不同 ASN，各自符合真实比例。

## 安全模型

| 项 | 实现 |
|---|---|
| 内容机密性 | X25519 ECDH + ChaCha20-Poly1305 逐帧 |
| 服务器认证 | 证书 pin / TOFU，不匹配即断 |
| 抗重放 | SID 150s、token 330s 一次性缓存，绑定客户端 IP |
| 传输版本 | 仅 TLS 1.3 |
| 中继滥用 | SNI 白名单，默认拒绝；拒 IP 字面量；单连接 64 KB 上限 |
| 不可用性 | 每 IP 并发上限、2.5s 握手超时 |
| 密钥管理 | 支持 `-secret-file`，不出现在进程列表 |

不写 `-pin` 也不写 `-tofu` 时客户端**拒绝启动**——不允许“默认信任任何人”。

## 隐蔽性

已对齐：TLS ClientHello 指纹（uTLS Chrome + GREASE）、ServerHello（`-owntls` 自实现）、ALPN、HTTP/2 帧节奏、请求头、内容类型、包长分布、速率曲线、连接寿命、握手与探测的时间抖动、路径与伪装页。

未对齐，也无法用代码解决：

- **ASN 一致性**：服务器 IP 属于哪家，改不了。只能靠选机房。
- **DNS 记录成员**：对方解析你借的域名，你的 IP 不在 A 记录里。这条永远为假，只能靠选 A 记录多的域名降低抽检概率。

## 全局代理

两种方式，都只在有 root 的设备上用：

```bash
# TUN（覆盖 TCP + UDP + ICMP），需要 /dev/net/tun
cd cdt-tun && go build ./cmd/cdt-tun
./cdt-tun -tun tun0 -gateway 10.7.0.1 -socks 127.0.0.1:1080 -setup

# REDIRECT（仅 TCP，零依赖）
./cdt_redir -listen 127.0.0.1:7891 -socks 127.0.0.1:1080
./cdt_redir -rules    # 打印需要的 iptables 命令
```

TUN 部分在独立模块里，需要 Go 1.27+（gvisor 依赖）。主模块只需 Go 1.24。

## 构建

```bash
go build -o cdt_srv ./cmd/server
go build -o cdt_cli ./cmd/client
go build -o cdt_redir ./cmd/redir
```

交叉编译到 arm64：

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o cdt_srv ./cmd/server
```

仓库里的 GitHub Actions 会跑 vet + 全部测试，并产出 arm64 二进制。

## 项目结构

```
cdt/
├── ws.go          RFC 6455 手写实现
├── h2.go          最小 HTTP/2 帧层
├── flv.go         HTTP chunked 传输
├── tls13.go       自实现 TLS 1.3 服务端（-owntls）
├── crypto.go      X25519 + HKDF + ChaCha20-Poly1305
├── session.go     多路复用、信用流控、数据报模式
├── frame.go       帧编解码、包长分布、令牌桶
├── sniff.go       ClientHello 解析
├── pair.go        双身份配对
├── peer.go        跨机中继（AEAD + 防重放）
├── replay.go      SID / token 一次性缓存
├── camopage.go    伪装页派生
├── path.go        路径与 API 前缀派生
└── cmd/
    ├── server/    双面 443、白名单、限流
    ├── client/    SOCKS5、连接池、探测、双身份
    └── redir/     REDIRECT 透明代理
```

## 已知限制

- 自实现 TLS 1.3 的 ServerHello 已按真实站点逐字段对齐：legacy_version、32 字节 session_id 回显、扩展顺序 key_share 在 supported_versions 之前、扩展数量与长度、密码套件**按客户端列表协商，优先 TLS_AES_256_GCM_SHA384**，与 OpenSSL / nginx 默认一致
- 自实现 TLS 1.3 有 RFC 5869 HKDF 向量、ServerHello 结构、Go 客户端与 OpenSSL 客户端完整握手四组测试，但没有 KeyUpdate / session ticket / 0-RTT，也没有 RFC 8448 全流程向量
- 客户端 ALPN 恒为 `h2, http/1.1`，与 Chrome 一致；服务端不靠 ALPN 分流，改为读取首字节判定（HTTP/2 preface），因此 `ws` / `flv` / `h2` 三种传输在开 `-h2` 的服务端上都能用
- SOCKS5 只支持 CONNECT 和 UDP ASSOCIATE，没有 BIND
- 单条 TCP 连接内仍有队头阻塞（靠多连接缓解）
- QUIC 传输已实现（`-quic`），但按丢包率自动切换尚未做，需手动选 `-transport quic`

包长分布中的 `live` profile 来自实测：在一台 VPS 上抓取真实 HLS 直播与 1080p 点播的下行分段，1080p 中 99.6% 的分段为满 MSS（1424 字节），据此把 `live` 的满尺寸权重从 86% 提到 97%。

包长分布（`live` / `video` / `bulk` / `api`）全部来自实测抓包，不是估算值。方法：在 VPS 上关闭 GRO 后用原始套接字抓下行 TCP 分段，按 MSS 还原被合并的包，统计满包/中间尺寸/碎包比例。

| 场景 | 满包(>=1300) | 中间(200-1300) | 碎包(<200) | 均值 |
|---|---|---|---|---|
| 25MB 大文件下载 | 99.03% | 0.44% | 0.52% | 1414 |
| 1080p 点播(HLS) | 99.59% | 0.18% | 0.22% | 1420 |
| 1Mbps 直播(HLS) | 66.58% | 16.26% | 17.16% | 1054 |
| HTTPS JSON API | 28.91% | 26.53% | 44.56% | 604 |

对应的 profile 权重即由这张表推导。`chat` 仍未实测。

### 端到端实测

profile 校准只保证"参考数据"，不保证"我们真的发成这样"。验证方法：CI 额外产出 linux/amd64 二进制，在 VPS 上以 `lo` 为链路（先关 GSO/TSO/GRO，否则内核会把多个 TLS 记录合成超 MTU 的大包），用原始套接字抓下行 TCP 分段。

修复前后的 `-profile video` 下行分布：

| 指标 | 真实 1080p | 修复前 | 最终 |
|---|---|---|---|
| >=1300 | 99.59% | 89.4% | 98.27% |
| 200-1300 | 0.18% | 6.2% | 1.50% |
| <200 | 0.22% | 4.4% | 0.23% |

修复前数据帧是 32 KB，远大于 profile 的主尺寸，shaper 只会把小帧补大、不会切大帧，结果每个 32 KB 写入被 TCP 切成若干个满包加一个余数包，余数包占比约 4~6%，与真实视频的 0.2% 差一个数量级。修法是让分片尺寸跟随 profile 主尺寸并预留信封与 TLS 开销，使一次写入正好落在一个 MSS 内。


统一帧尺寸的做法：relay 每次写入 32 KB，会被切成 23 个满块加一个残块，残块若按 profile 目标填充就会产生第二峰。改为把残块也补到"满块的加密后尺寸"（分片 + 帧头 7 + 封套 8 + AEAD 16），所有帧输出同一尺寸，链路层也就只剩单峰。

可用 `CDT_TRACE=1` 启动并在进程上发 `SIGUSR1`，导出按帧类型统计的整形后尺寸。

### QUIC 传输的实测状态

在真实链路上（手机 ⇄ 香港 VPS，20 MB 文件）测得：

| 传输 | 无丢包 | 3% 丢包 |
|---|---|---|
| h2（TCP） | 2.81 MB/s | 2.10 MB/s |
| quic（UDP） | 0.26 MB/s | 0.23 MB/s |

在服务器上用同一份二进制做环回测量，QUIC 能跑到 **4.11 MB/s**，说明实现本身没有致命缺陷。但同一二进制在真实链路上只有 0.26 MB/s，把流控窗口放大到 8/64 MB 后也只提升到 0.36 MB/s —— 说明瓶颈不是流控，而是链路上 UDP 被限速或丢弃（该路径上 TCP 能跑 2.81 MB/s，QUIC 只有它的 1/8，且与丢包率几乎无关）。

结论：**在当前状态下不要用 `-transport quic`**，弱网场景直接用 h2，TCP 在 3% 丢包下仍有 QUIC 的 9 倍速度。

## 合规

企业内部穿透、跨境合规业务、红队评估、隐私保护都是正当用途。各国对加密隧道与规避网络管控的规定差异很大，部署前确认所在环境的授权与法律边界。作者不对使用者的行为负责。
