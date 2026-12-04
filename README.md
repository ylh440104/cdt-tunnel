# CDT

自部署的加密隧道工具。服务端运行在自己的服务器上，客户端提供本地 SOCKS5 入口，并可配合 Linux TUN 或 TCP REDIRECT 接入应用流量。

CDT 不要求项目作者提供域名、账号、节点或中继服务。基础连接只需要双方可达的网络、共享密钥和明确的服务器信任配置；在线域名候选发现是可选功能，不是建立隧道的前置依赖。

[下载预发布产物](https://github.com/ylh440104/cdt-tunnel/releases) · [构建与测试](https://github.com/ylh440104/cdt-tunnel/actions/workflows/build.yml) · [在线 SNI 发现说明](SNI_DISCOVERY.md)

## 功能概览

- 本地 SOCKS5：支持 TCP CONNECT、UDP ASSOCIATE，可选用户名和密码认证。
- 多种承载：HTTP/2、HTTP chunked、WebSocket、QUIC，以及实验性的自研可靠 UDP。
- 会话多路复用：信用流控、连接池、多端点健康检测与失败退避。
- 会话加密：X25519 密钥交换、基于共享密钥的握手校验、HKDF 派生、ChaCha20-Poly1305 逐帧保护。
- 服务器信任：TLS 承载支持证书 SHA-256 固定校验和首次使用信任（TOFU）。
- 流量整形：分片、填充、预设 profile 和字节速率控制。
- 路径派生：未显式配置时，由共享密钥派生 HTTP 路径等参数。
- 可选 TCP 透传：对未通过前置认证的连接，根据 SNI 白名单及回落目标决定是否转发。
- 在线域名候选发现：公开榜单交集、证书与协议验证、独立缓存，不内置第三方站点域名池。
- 高级接入：上下行分离、跨机加密中继、Linux TUN 和 TCP REDIRECT。

这些功能不构成匿名、不可探测、不可封禁或抗 DDoS 保证。协议兼容性、流量统计、目标 IP 和部署配置需要分别验证。

## 传输选择

客户端 `-transport` 默认 `auto`：按 quic → udp2 → h2 的顺序逐个探测，用第一个能连上的。探测只做一次并缓存结果，每个进程只付一次往返。

| 客户端 `-transport` | 底层承载 | 服务端配置 | 适用场景 |
| --- | --- | --- | --- |
| `auto`（默认） | 探测后选 `quic` / `udp2` / `h2` | `-listen` + `-h2`，可选 `-quic` 与 `-udp2` | 不确定网络状况时用这个 |
| `quic` | QUIC + 固定速率 Brutal | `-quic` | **最快**，单连接即可跑满链路 |
| `h2` | TLS + HTTP/2 数据流 | `-listen` + `-h2` | TCP 基线，可叠加 ECH |
| `flv` | TLS + HTTP/1.1 chunked 长连接 | `-listen` | 需要 HTTP/1.1 外观时使用 |
| `ws` | TLS + WebSocket | `-listen` | 通用长连接承载 |
| `udp2` | 自定义可靠 UDP + CDT 会话层 | `-udp2` | 外观为 WebRTC（STUN 握手 + RTP 媒体） |

`auto` 要优先用 quic 时需要告诉它 QUIC 地址，因为 QUIC 通常监听在与 TCP 不同的端口：

```bash
cdt_cli -server 5.180.98.79:443 -quic-server 5.180.98.79:8446 -transport auto ...
```

服务端的 `-listen` 是 TCP，`-udp2` 是 UDP，两者可以绑同一个端口号，互不冲突。常见的部署形态是 TCP 443 与 UDP 443 同时监听：支持 UDP 的网络走 `udp2`，不支持的回退 `h2`。

```bash
# 服务端：同一端口提供两种承载
cdt_srv -listen 0.0.0.0:443 -udp2 0.0.0.0:443 \
        -cert le.pem -key le.key -secret-file sec.txt \
        -sni-allow 5-180-98-79.sslip.io -h2 -serve-camo
```

### 端口跳跃

`udp2` 支持每个包换目的端口。服务端在端口段内监听并共享一张连接表，客户端发每个包时从端口池里随机取一个目的端口：

```bash
# 服务端：443 为主端口，8445-8454 作为跳跃池
cdt_srv -listen 0.0.0.0:443 -udp2 0.0.0.0:443 -udp2-hop 8445-8454 \
        -cert le.pem -key le.key -secret-file sec.txt -h2

# 客户端：每包在 8445-8454 之间跳
cdt_cli -server 5.180.98.79:443 -port-hop 8445-8454 -transport udp2 \
        -sni 5-180-98-79.sslip.io -secret-file sec.txt -pin 17CE8C95...
```

三个前提：

1. 服务端防火墙与云安全组要放行整个端口段，只放行主端口时，跳到其他端口的包会被丢弃。
2. 客户端 `-port-hop` 对 TCP 承载的含义是「每个连接换一次端口」，对 `udp2` 是「每个包换一次端口」，两者行为不同。
3. 每包换端口会引入额外乱序：不同端口可能走不同队列或不同路径，接收端要等更久才能补齐顺序。同一台机器、同一份代码的环回对比是固定端口 5.84 MB/s、每包跳跃 1.98 MB/s，约 3 倍代价。默认不开就是为了保住吞吐，需要抗端口封锁时再开。

### 弱网下的 TCP 承载

`h2` 的吞吐最终受 TCP 拥塞控制支配，应用层改不了丢包时的降窗行为。服务端启用 BBR 可以显著改善，因为它不把丢包当作拥塞信号：

```bash
modprobe tcp_bbr
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.default_qdisc=fq
# 持久化
echo tcp_bbr > /etc/modules-load.d/bbr.conf
printf 'net.ipv4.tcp_congestion_control=bbr\nnet.core.default_qdisc=fq\n' >> /etc/sysctl.conf
```

客户端与服务端都会把 TCP 收发缓冲调大（客户端 4 MB 接收、服务端 4 MB 发送），接收窗口越大，BBR 越能填满长肥链路。这些调整只影响内核与 socket，不改变任何协议外观。

### 网络环境决定可用传输

`udp2` 与 `quic` 都要求**双向 UDP 可达**。实测中这一点比协议本身更容易成为阻塞点：

| 环境 | 出站 UDP | 结论 |
| --- | --- | --- |
| 国内部分移动网络 | 只放行 DNS 等常见端口，非标端口被丢弃 | UDP 承载不可用，必须走 `h2` |
| 云服务器安全组 | 默认不放行任何 UDP 入站 | 需在控制台显式放行，否则服务端收不到包 |
| 局域网 / 部分家宽 | UDP 正常 | `udp2` 可用 |

判断方法：先只跑 `h2` 确认隧道通，再用 `-transport udp2` 单独试。若客户端日志出现 `udp2 handshake failed` 而 `h2` 正常，基本就是 UDP 被拦。`auto` 会自动处理这种情况。

`quic` 的 ALPN 使用标准 `h3`，与浏览器一致。QUIC 的 Initial 包按 RFC 9001 用固定 salt 派生密钥，任何旁观者都能解出其中的 ClientHello；因此 QUIC 承载不提供 SNI 保密，需要 SNI 保密时用 `h2` + ECH。

`udp2` 不套 TLS，身份靠预共享密钥的 HMAC 与 X25519 派生密钥保证，证书 pin 对它不适用。它的 1316 字节分段是自定义格式，不声称与任何现成协议逐字节一致。

TCP 客户端使用 uTLS Chrome 模板，并宣告 `h2,http/1.1`。服务端开启 `-h2` 后，会检查应用层前缀，再交给对应承载处理；这是 CDT 的兼容逻辑，不代表完整浏览器行为复现。

## 环境要求

| 场景 | 要求 |
| --- | --- |
| 常规服务端与 SOCKS5 客户端 | 可运行对应 Linux 架构二进制，双方端口可达 |
| TLS / QUIC | 服务端证书和私钥；客户端配置 pin 或 TOFU |
| 低端口监听 | 绑定 443 等端口需要相应权限；也可使用 8443 等高端口 |
| QUIC / udp2 | 防火墙和上游网络允许对应 UDP 端口 |
| 在线候选发现 | DNS、系统 CA 证书、HTTPS 出站能力；h3 检测还需 UDP 出站 |
| TUN | Linux `/dev/net/tun`、网络管理权限，使用自动配置时还需 `ip` 命令 |
| REDIRECT | Linux netfilter 与规则配置权限 |
| 主模块源码构建 | Go 1.24 或更新的兼容版本，以 `go.mod` 为准 |
| TUN 模块源码构建 | 独立工具链要求，当前 `tun/go.mod` 声明 Go 1.27.4 |

普通 SOCKS5 模式不需要 root。Android 上的 Linux/proot 环境可以运行匹配架构的客户端，但 proot 中显示的 root 不等于获得 Android 的 TUN 或网络管理权限。

## 获取程序

[Releases](https://github.com/ylh440104/cdt-tunnel/releases) 提供已发布的验证版；[Actions](https://github.com/ylh440104/cdt-tunnel/actions/workflows/build.yml) 保留每次构建的 artifact。预发布版不会自动成为 GitHub 的 latest release。

当前 CI 产物：

| 名称 | 内容 |
| --- | --- |
| `cdt-core-linux-arm64` | `cdt_cli`、`cdt_srv`、`cdt_redir` |
| `cdt-core-linux-amd64` | `cdt_cli`、`cdt_srv` |
| `cdt-tun-linux-arm64` | `cdt-tun` |
| `cdt-test-results` | 完整常规测试日志 |

选择与设备架构一致的文件，解压后赋予执行权限：

```bash
unzip cdt-core-linux-arm64.zip
chmod +x cdt_cli cdt_srv cdt_redir
```

AMD64 核心包不包含 `cdt_redir`。Release 若附有 `SHA256SUMS`，应核对下载文件；Actions 的测试日志和构建结果可用于核对具体提交，不应把不同提交的程序混作同一轮测试。

## 快速开始：自签证书 + 固定指纹

下面使用 `h2`、TCP 8443 和自签证书建立直连，不依赖在线 SNI 发现或外部回落站点。

`node.invalid` 只用于这个固定指纹示例的本地证书名称。客户端连接的是 `-server` 指定的 IP，不要求这个名称能在公网解析，也不把它用作外部透传目标。

### 1. 在服务端准备证书与密钥

```bash
umask 077
mkdir -p "$HOME/.config/cdt"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$HOME/.config/cdt/server.key" \
  -out "$HOME/.config/cdt/server.pem" \
  -subj '/CN=node.invalid' \
  -addext 'subjectAltName=DNS:node.invalid'
openssl rand -hex 32 > "$HOME/.config/cdt/secret.txt"
openssl x509 -in "$HOME/.config/cdt/server.pem" -noout -fingerprint -sha256 \
  | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
```

最后一行输出客户端需要的 pin：叶证书 DER 内容的 SHA-256，小写十六进制，无冒号；不是公钥 SPKI 指纹。

通过可信渠道将 `secret.txt` 和证书指纹交给客户端。服务端私钥 `server.key` 不需要复制到客户端，也不要将这些文件提交到仓库。

### 2. 启动服务端

```bash
./cdt_srv \
  -listen 0.0.0.0:8443 \
  -cert "$HOME/.config/cdt/server.pem" \
  -key "$HOME/.config/cdt/server.key" \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -h2 \
  -profile bulk
```

放行服务器 TCP 8443。这个最小配置没有开启未认证 TCP 透传：空 SNI 白名单不会影响已经通过 CDT 前置认证的连接，但不会替普通浏览器请求建立外部回落连接。

### 3. 启动客户端

先在客户端创建 `$HOME/.config/cdt/`，将同一份 `secret.txt` 放入该目录并限制读取权限。下面的交互命令适用于 Bash：

```bash
read -r -p "服务器 IP: " SERVER_IP
read -r -p "证书 SHA-256: " CERT_PIN
./cdt_cli \
  -listen 127.0.0.1:1080 \
  -server "${SERVER_IP}:8443" \
  -sni node.invalid \
  -transport h2 \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -pin "$CERT_PIN" \
  -conns 1 \
  -profile bulk
```

IPv6 地址作为 `host:port` 使用时需要方括号。`bulk` 配合默认 `-rate 0` 不施加应用层速率上限，适合先检查连接；这不代表链路吞吐没有上限。

验证本地 SOCKS5：

```bash
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

`socks5h` 将目标域名交给代理端解析。这里的目标站点只用于演示请求，并非项目依赖。

### 4. 需要时改用 TOFU

将客户端 `-pin` 参数替换为：

```text
-tofu /path/to/cdt/pin.txt
```

TOFU 在第一次连接时保存服务器证书指纹，后续连接要求一致。首次连接必须处于可信环境；它不能单独证明第一次遇到的服务器身份。证书轮换会改变 pin，应先通过可信渠道确认新证书，而不是遇到 mismatch 就删除记录。

## 使用 QUIC

在上述服务端配置基础上增加 UDP 监听：

```bash
./cdt_srv \
  -listen 0.0.0.0:8443 \
  -quic 0.0.0.0:8445 \
  -cert "$HOME/.config/cdt/server.pem" \
  -key "$HOME/.config/cdt/server.key" \
  -secret-file "$HOME/.config/cdt/secret.txt" \
  -h2 \
  -profile bulk
```

客户端改用 `-server "${SERVER_IP}:8445" -transport quic`，保留相同 secret、SNI 和 pin。额外放行 UDP 8445；TCP 8443 与 UDP 8445 是独立监听。也可以由部署者选择让 TCP 和 UDP 共用 443 这个端口号。

当前实现包含：

- vendored quic-go v0.48.2，负责 QUIC 握手、流控与丢包恢复。
- 项目内的固定目标速率控制器，窗口按速率、平滑 RTT 和增益计算，配合 pacing。
- 应用请求的 8 MiB UDP 收发缓冲；实际值受系统限制，不保证操作系统授予全部大小。
- 启用路径 MTU 探测，不固定所有数据包为同一长度。

`CDT_RATE_BPS` 控制该控制器的目标参数，实际单位是字节/秒，默认 `6250000`，名义上对应 50 Mbps。它不是严格线速上限：pacer 存在增益和突发预算，重传、协议开销及多连接也会影响观测速率。它与应用层 `-rate` 是两套控制，不能混为一谈。

这不是对其他项目拥塞控制实现的完整复刻，也没有保证达到某个固定下载速度。当前初始化会自动启用该控制器；不要把 `CDT_BRUTAL=0` 当作关闭方法，源码判断的是环境变量是否非空。

QUIC 监听没有实现 TCP 路径中的未认证透传。它使用自定义应用层与自定义 ALPN，不能将“使用 QUIC/TLS”描述为“就是普通 HTTP/3”。

## 在线 SNI 候选发现

CDT 不再内置第三方站点域名池。需要自动取得候选时，可以显式启用在线发现：

```bash
./cdt_cli -sni-list -sni-probe-alpn h2
./cdt_cli -sni-list -sni-probe-alpn h3 -sni-refresh
```

该模式只输出 JSON，不要求 server、secret 或 pin，也不启动 SOCKS5 隧道。

发现流程：

1. 通过 HTTPS 读取 Tranco 和 Cisco Umbrella 的公开排名数据。
2. 只接受两个来源中完整主机名一致的条目，不自动拼接 `www` 或扩大到任意子域。
3. 使用 Public Suffix List 按注册域名去重。
4. 检查 DNS 地址，并验证候选服务器的证书链、证书域名和所选 ALPN。
5. 仅缓存本轮验证成功的结果；全部失败则明确报错，不退回硬编码列表。

这是公开数据源发现与有限握手检查，不是监听其他用户的通信。排名不是公司归属证明，双源交集也不等于可信认证。

### 选择与缓存

| 参数 | 行为 |
| --- | --- |
| `-sni discover` | 从当前已验证池中按 secret 和协议稳定选择一个名称 |
| `-sni auto` / `-sni probe` | 与 discover 使用同一在线发现流程 |
| `-sni random` | 每次客户端启动时随机选择一个已验证候选，不在连接中途切换 |
| `-sni-pool` | 使用手动填写的逗号分隔列表，连接池按轮转方式选择；不是在线发现开关 |
| `-sni-refresh` | 强制刷新，失败报错，不覆盖原有成功缓存 |
| `-sni-probe-alpn` | `auto`、`h2`、`h3`、`http/1.1` 或 `tls` |
| `-sni-source` / `-sni-check-source` | 替换两个兼容的 HTTPS ZIP/CSV 排名来源 |
| `-sni-cache-dir` | 自定义缓存目录 |
| `-sni-limit` | 候选数量，默认 120，上限 256 |
| `-sni-timeout` | 总超时，默认 75 秒 |

默认使用 4 个并发工作线程，握手阶段预算为 20 秒。自动协议筛选中，`-transport h2` 对应 h2，`quic` 对应 h3，其余对应 http/1.1；这只是候选筛选，不修改 CDT 的线协议。

缓存位于用户缓存目录的 `cdt/` 下，有效期七天，按来源、ALPN 和候选上限分别隔离。旧版 `cdt-sni-pool.json` 不再读取。不传 `-sni` 时，客户端保留连接端点默认行为，不自动选取第三方域名。

发现结果验证的是候选域名自己的服务器，不是你的 CDT 服务端。它不会赋予你的服务器该域名的证书，不会修改 pin，也不会自动放宽 TCP 透传白名单。配置在线选择时，应先核对两端实际行为。

完整参数、缓存格式和边界见 [SNI_DISCOVERY.md](SNI_DISCOVERY.md)。

## TCP 未认证透传与前置代理

直连 TCP 入口会读取 ClientHello 并检查 CDT 前置认证。未通过时，才进入可选的透传分支。

| 服务端参数 | 作用 |
| --- | --- |
| `-sni-allow` | 允许未认证透传的 SNI 名称，逗号分隔 |
| `-fallback` | 固定 TCP 回落目标 `host:port`；未指定时使用获准 SNI 的 443 端口 |
| `-pass-max` | 透传复制预算，当前默认每方向 1048576 字节 |
| `-handshake-ms` | 入口读取 ClientHello 的超时，默认 2500ms |
| `-max-conn-per-ip` | TCP 入口路由阶段的来源 IP 并发限制，默认 16 |
| `-allow-any-sni` | 放宽空白名单时的透传限制，不建议直接对公网开启 |

`-sni-allow` 不是所有传输的通用认证白名单，不能用它推断 QUIC 或 udp2 的行为。回落透传仍连接真实目标、消耗服务器资源；域名检查也不等于完整的目标地址访问控制。公网部署应保留明确白名单，并结合出站防火墙限制目标范围。

`-camo` 配置应用层展示内容，`-fronted` 用于受信任前置代理场景，`-plain` 用于由前置代理终止 TLS 的场景。这些选项不是最小直连部署所必需。开启前置模式后，应只允许可信代理访问后端，不能无条件信任来自公网的转发头；明文后端也不应直接暴露到不可信网络。

未认证连接的响应取决于具体路径和配置，并不保证每种请求都返回某个外部站点的证书或页面。当前没有通用 QUIC 透传、ECH 或“普通浏览器 HTTP/3 站点”模式。

## 常用客户端配置

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-listen` | `127.0.0.1:1080` | 本地 SOCKS5 监听地址 |
| `-server` | 必填 | 单个或逗号分隔的多个服务端点 |
| `-transport` | `flv` | 承载选择；建议首次部署显式指定 h2 |
| `-secret-file` | 空 | 从文件读取共享密钥，优先于命令行 secret |
| `-pin` / `-tofu` | 空 | TLS 承载的服务器证书信任配置 |
| `-conns` | `4` | 会话池大小；排障和单流测速建议先用 1 |
| `-probe` | `30` | 后台端点健康检测基准间隔，单位秒；非正值仍回到默认间隔 |
| `-dial-jitter` | `150` | 新建连接前的随机等待上限，单位毫秒 |
| `-socks-user` / `-socks-pass` | 空 | SOCKS5 用户名和密码认证 |
| `-budget` | `0` | 客户端会话发送字节预算，0 不启用 |
| `-max-age` | `0` | 会话轮换年龄，单位秒，0 不启用 |
| `-strict` | `false` | 将配置检查警告视为启动阻断条件 |

多端点会做健康检测和失败退避，但不是多个服务器同时给单个下载做条带化传输。增加 `-conns` 也不保证单个请求更快。

会话轮换不是透明连接迁移：旧会话关闭可能影响其承载的活动流，长连接业务应谨慎启用预算和最大年龄。

SOCKS5 默认只绑定本机。若改为局域网监听，应同时配置认证和防火墙。当前 UDP ASSOCIATE 返回的 UDP 入口绑定本机回环，不能据此宣称支持任意远程 SOCKS5 UDP 客户端；SOCKS5 UDP 分片也不支持。

`-cdn` 是 TCP 前置部署的特殊信任模式，不能用来跳过自签证书错误；不要将该选项当作 QUIC 的 pin/TOFU 替代品。

## 分片与速率控制

| profile | 设计用途 |
| --- | --- |
| `bulk` | 大块连续传输 |
| `video` | 以较大分片为主的传输 |
| `live` | 直播类参考分布 |
| `api` | 较多小消息的请求响应 |
| `chat` | 小消息交互，尚缺同等程度的真实样本校准 |

服务端与客户端均可配置 `-profile`、`-rate`、`-pad-min` 和 `-pad-max`。当前默认 profile 是 video。

`-rate` 的单位是字节/秒，不是 bit/s：`6250000` 名义上等于 50 Mbps，`0` 表示不启用该层限速。计量对象包含 CDT 内层封装，不是所有链路开销。客户端按会话建立整形器，多连接合计速度不能简单视为一个 rate；服务端的整形器由其会话共享。

profile 是分片和填充策略，不会生成真实视频内容，也不是完整的播放器 ABR 模型。较多填充和较小分片会增加开销；固定速率、随机填充或轮换本身都不保证流量不可分类。

## 上下行分离与跨机中继

客户端设置 `-up-server` 后，可把 TCP 流的上行与下行分配给独立会话。相关参数包括 `-up-sni-pool`、`-up-transport`、`-up-profile`、`-up-rate`。

跨机部署时：

- A 为目标连接的出口与下行节点，通过 `-relay` 开启中继监听。
- B 为上行节点，通过 `-peer` 指向 A 的中继地址。
- A、B 使用相同的独立 `-relay-secret`，不要留空或与公开示例共用。
- 客户端的主端点指向 A，`-up-server` 指向 B；两个入口均需配置匹配的 CDT 会话密钥和证书信任。

中继链路有单独的 AEAD 封装、时间戳和 nonce 校验。建议只在私网或受控防火墙范围内开放中继端口。此能力改变路由结构，不自动隐藏流量关联；当前也没有独立的上行 pin 参数，不同证书节点需要先解决信任配置兼容性。

## Linux 全局接入

先启动本地 SOCKS5 客户端，再选择一种接入方式。首次使用应准备带外管理或回滚手段，避免路由环路影响 SSH 和服务器连接。

### TUN

```bash
./cdt-tun -tun tun0 -gateway 10.7.0.1 -socks 127.0.0.1:1080
```

默认不自动修改系统路由。`-setup` 会配置 TUN 地址、接口状态和两条 IPv4 `/1` 路由；使用前必须为 CDT 服务端 IP 保留直连出口，避免隧道自身再被送回 TUN。

当前适配实现了 TCP/UDP 转发，不包含 ICMP 转发。自动配置不接管 DNS，也不提供完整 IPv6 路由与泄漏防护方案。进程异常退出后应检查残留路由，不把 `-setup` 当作可直接套用到所有机器的全局网络配置。

### TCP REDIRECT

```bash
./cdt_redir -listen 127.0.0.1:7891 -socks 127.0.0.1:1080
./cdt_redir -rules
```

`-rules` 只打印规则，不自动应用。输出需根据本机网络调整，特别是代理自身、服务端 IP、管理连接以及 IPv6 的绕过规则。REDIRECT 模式只处理 TCP；不要原样复制规则后再排查回环问题。

## 安全与信任边界

- CDT 会话加密保护客户端到 CDT 服务端之间的内容。出口服务端会解密并连接目标，因此能看到代理目标和未经应用层加密的数据；需要到目标站点的端到端机密性时，仍需 HTTPS 等应用层加密。
- 直连 TLS 承载默认要求 pin 或 TOFU。在线候选验证使用系统 CA 和域名校验，它与隧道的 pin/TOFU 是不同步骤。
- 共享密钥参与握手和派生，使用足够长的随机值，并通过可信渠道分发。`-secret-file` 避免把密钥直接写在命令行中，但仍需正确设置文件权限。
- TCP 前置 SID、HTTP token 和跨机中继有重放检查；不能据此推断所有模式都拥有相同前置认证机制。
- 自实现 TLS 服务端 `-owntls` 是实验功能，不是默认选项。部分握手与向量测试通过不等于完整 TLS 实现审计。
- 数据长度、方向、连接时间、目标地址和部分握手元数据仍可能可见。没有 ECH 时，QUIC Initial 也不能视为隐藏 ClientHello 的保密层。
- 使用第三方 SNI 不改变目标 IP 归属，不使封锁必然影响该公司的正常业务。没有“开源后绝不可能按特征封禁”的承诺。
- 进程级限流与白名单不能抵御链路容量型 DDoS；自部署端点的网络可用性由实际部署环境决定。

## 验证记录

### 在线发现验证版

[`afb37b7` 验证版](https://github.com/ylh440104/cdt-tunnel/releases/tag/sni-discovery-afb37b7) 已发布 ARM64、AMD64 核心包、测试日志、校验和及报告。

对应 [CI 记录](https://github.com/ylh440104/cdt-tunnel/actions/runs/46539195521)：54 项常规测试通过、0 项失败，SNI race 检测通过。QUIC 吞吐基准未在该轮启用，不能把 CI 成功当作最新公网速度验收。

北京时间 2026 年 12 月 1 日的手机 ARM64 实测：

| 项目 | 结果 | 耗时 |
| --- | --- | --- |
| h2 在线发现 | 120 个候选中 27 个通过验证 | 34.025 秒 |
| h2 缓存读取 | 27 个，结果一致 | 47ms |
| h3 在线发现 | 120 个候选中 10 个通过验证 | 36.335 秒 |
| h3 缓存读取 | 10 个，结果一致 | 64ms |
| 超时、非法来源、非法 ALPN、超额候选数 | 均返回错误 | — |

握手阶段设置了时间预算，未入选可能是未轮到、超时或校验失败，不能直接判为站点不支持协议。缓存测试使用不可用的 HTTP/HTTPS 代理检查其不依赖榜单下载，不是抓包意义上的完全离线证明。

### 真实链路实测（手机移动网络到香港 VPS）

同一条链路、同一时段、同一个 20 MB 目标，RTT 约 130–168 ms：

| 传输 | 速率 | 说明 |
| --- | --- | --- |
| **`quic`（Brutal，默认填充）** | **1.95–2.17 MB/s** | 单连接即可跑满，当前最快 |
| `quic`（Brutal，关填充） | 1.32–1.61 MB/s | 填充反而提升包利用率 |
| `udp2` 固定端口 | 401–533 KB/s | |
| `udp2` 加端口跳跃 | 348 KB/s | 比固定端口低约 13% |
| `h2`（TCP + BBR） | 150–241 KB/s | 单连接 |
| `h2` 四连接并行 | 818 KB/s | |

作为对照，在同一条链路上用官方 hysteria2（同样是 QUIC + Brutal）测得 2.0 MB/s。**`quic` 承载在恢复 Brutal 之后与它持平**，说明 CDT 的会话层开销在这个量级上不再是瓶颈。

这与环回测试的排序相反：环回里 `h2` 明显快于 `udp2`，但在这条移动网络链路上 `udp2` 反而快约 2 倍，而 `quic` 又比两者都快一个量级。移动网络对 TCP 的重传与队列处理更不利，再加上运营商按连接限速，最终排序只能实测。

结论：**传输选择必须按实际链路测，不能照搬环回数据。** `auto` 模式之所以先探测再决定，就是因为这个差异无法从代码或文档推断。

### 一个真实踩坑：Brutal 被误删

`quic` 一度掉到 105–213 KB/s，而 hysteria2 在同一链路有 2 MB/s。排查后确认：一次 `git checkout HEAD~1 -- vendor/` 的还原操作把新增的 `vendor/.../congestion/brutal.go` 一起删掉了，线上一直在用 CUBIC，真实链路一丢包就降速。

恢复 Brutal 后同一份代码从 0.2 MB/s 提升到 2.1 MB/s。教训有两条：

1. `vendor/` 里的本地补丁要用「重新应用补丁」而不是「整体还原目录」。
2. 性能问题先确认拥塞控制是否真的在生效，再怀疑架构。

### 借用域名透传（主动探测防护）

服务端内置一批可借用的域名。**未通过认证的连接如果 SNI 命中这些名字，会被原样 TCP 转发到那个真实站点**——探测者拿到的是对方的真证书、真页面，因为字节确实来自对方服务器。

默认使用**国内大厂域名**（复用种子池的 97 个），理由有两条：

1. 国际大厂在这里是负分：连接落在香港小机房，探测者一比对 SNI 与地址归属就会得出「代理」结论；而且大陆用户访问那些名字本身就需要代理，名字即信号。
2. 国内大厂域名对大陆客户端是**日常流量**，且大型国内 CDN 在香港有边缘节点，SNI 与地址不冲突。

```bash
# 内置域名默认启用；可用 -reality 追加
cdt_srv ... -reality "www.example.cn,dl.example.com"
```

实测（从公网直接探测本机 443，不带任何凭证）：

| 探测者发送的 SNI | 拿到的证书持有者 |
| --- | --- |
| `www.taobao.com` | Alibaba (China) Technology，`CN=*.tbcdn.cn` |
| `www.jd.com` | 北京京东尚科，`CN=*.jd.com` |
| `www.qq.com` | Tencent Technology (Shenzhen)，`CN=www.qq.com` |
| `www.bilibili.com` | 上海幻电信息科技，`CN=*.bilibili.com` |
| `www.zhihu.com` | 智者四海（北京）技术，`CN=*.zhihu.com` |

而**认证客户端**（ClientHello 里带正确 SID）走本地 TLS + CDT 隧道，速度不受影响：

```bash
cdt_cli -server 5.180.98.79:443 -quic-server 5.180.98.79:8446 \
        -sni www.qq.com -transport quic \
        -secret-file sec.txt -pin 17ce8c951212874a20cd846f09d1681d7f933ba17d7cc77eb6629bf7c808969a
# 实测 2.05–2.06 MB/s，40 MB 完整传输
```

注意三点：

1. **必须用 `-pin`**，不能依赖证书名校验——认证客户端拿到的是本机自己的证书，名字与借用的 SNI 不一致。
2. **借用的名字必须是服务端自己能访问的站点**，否则转发失败，看起来比没有 fallback 更糟。种子里都是实测可达的域名。
3. 与 REALITY 相同的取舍：SNI 与目标 IP 不一致，靠「转发真流量」把这个矛盾消化掉。

### 单流多路径（`-multipath`）

TCP 的队头阻塞来自「可靠有序字节流」这个语义：一个段丢失，它后面的数据全部堵在内核缓冲区，拥塞窗口再大也交付不了。`-multipath` 的做法是给 CDT 帧加上序号，把同一个会话的帧轮转分发到多条彼此独立的承载连接上，接收端按序号重组——于是单条连接的丢包只阻塞它承载的那部分帧。

```bash
cdt_cli ... -transport h2 -multipath 8
```

服务端无需额外参数：它读取连接的第一帧，收到 `tAttach` 就把这条连接挂到已有会话，收到别的帧就按普通会话处理。**不使用 `-multipath` 时线上格式与旧版本完全一致**，帧头只多了 4 字节序号。

实测（同一条移动网络链路，`h2` 单流）：

| `-multipath` | 单流速度 | 相对 |
| --- | --- | --- |
| 1 | 132 KB/s | 基准 |
| 4 | 418 KB/s | 3.2× |
| 8 | 791 KB/s | 6× |

价值在于**隐蔽性不降**：并发的每条 TCP 都是完整合法的 HTTPS + ECH，不像底层 TCP bonding 那样把 TLS 记录切开，导致单条连接看起来是乱码。浏览器本身也会开 6–12 条连接，`-multipath 8` 在特征上并不异常。

**QUIC 上的多流更划算**：一条 QUIC 连接本身就允许开多条 stream，所以 `-transport quic -multipath N` 是在**同一个五元组**内开 N 条独立有序的车道，外部看到的始终是一条 QUIC 流，连接数不增加。

```bash
cdt_cli -listen 127.0.0.1:1080 -server 5.180.98.79:443 -secret-file sec.txt \
  -sni 5-180-98-79.sslip.io -transport quic -quic-server 5.180.98.79:8446 \
  -multipath 4 -pin 17CE8C951212874A20CD846F09D1681D7F933BA17D7CC77EB6629BF7C808969A
```

实测（本机环回，8.75 MB 目标，同一时段）：

| 配置 | 速率 | 相对单流 |
| --- | --- | --- |
| quic 单流 | 1.66–2.06 MB/s | 基准 |
| **quic `-multipath 4`** | **3.17–3.56 MB/s** | **1.7×** |

这条路径上修过三个真实缺陷，记录下来避免回退：服务端必须用 `NewSessionBonded` 而不是 `NewSessionSet`（否则 `tAttach` 找不到会话）；`quicConn.Close` 要按车道引用计数（否则关一条车道会拆掉整条连接）；服务端读到 `tHello` 后**不能**再同步读一帧（那会与客户端正在建立的车道互相等待，形成死锁）。

已知问题：多路径下偶尔有单次连接完全失败（实测 h2 4 条时 2 次里 1 次、8 条时 2 次里 1 次速度偏低），重连即可恢复。原因尚未定位，暂时按「实验性功能」使用，不要用于长连接的关键任务。

### Brutal 速率与 pacing

Brutal 不靠探测带宽，它按你给的速率固定发送，窗口 = `rate × max(RTT, 200ms) × 1.5`。这带来一个反直觉的结果：**速率设得过高反而更慢**。

按真实链路（RTT 130 ms，VPS 出口约 20 Mbps，BDP 约 325 KB）算：默认 100 Mbps 会给出 2.4 MB 的窗口，是实际需求量的 7 倍，多出的包只能堆在瓶颈队列里被丢掉再重传；而它又不为丢包降窗，于是持续过载。把速率设到接近链路容量才是这个控制器期待的状态。

```bash
# 两端都可以设：下载方向由服务端决定，上载方向由客户端决定
cdt_srv -listen 0.0.0.0:443 -cert le.pem -key le.key -secret-file sec.txt \
  -quic 0.0.0.0:8446 -brutal-rate 25
cdt_cli -listen 127.0.0.1:1080 -server 5.180.98.79:443 -secret-file sec.txt \
  -sni 5-180-98-79.sslip.io -transport quic -quic-server 5.180.98.79:8446 \
  -brutal-rate 25 -pin 17CE8C951212874A20CD846F09D1681D7F933BA17D7CC77EB6629BF7C808969A
```

环回实测（40 MB 目标，同一时段）：

| 速率设置 | 单流 | 4 lanes |
| --- | --- | --- |
| 默认 100 Mbps | 1.22 / 1.83 MB/s | **3.76 / 2.92 MB/s** |
| 200 Mbps | 2.21 / 1.87 MB/s | 2.52 MB/s |
| 1000 Mbps | 1.59 / 2.08 MB/s | — |

同时给发送路径加了令牌桶 pacing：原先 `HasPacingBudget` 恒为真，整窗数据一次性放出，这本身就是过载的一个来源。现在是按配置速率均匀铺开，突发上限取速率的 5%。

建议取值：**链路总带宽的 1.0–1.3 倍**。不知道带宽就先留空（默认 100 Mbps），再用实际下载速度反推。

### SCTP 承载（IP 协议 132）

SCTP 是 TCP 和 UDP 之外的第三条 IP 传输路径。它自带多流、消息边界和心跳，**不经过 TCP 的拥塞控制与队列管理**，因此在 TCP 被运营商 QoS 压制的链路上是一条独立的通道。

服务端监听：

```bash
cdt_srv -listen :8443 -cert crt.pem -key key.pem -secret-file sec.txt \
  -sctp 0.0.0.0:8448
```

客户端连接：

```bash
cdt_cli -listen 127.0.0.1:1080 -server 5.180.98.79:8443 -secret-file sec.txt \
  -sni 5-180-98-79.sslip.io -transport sctp -sctp-server 5.180.98.79:8448 \
  -pin 17CE8C951212874A20CD846F09D1681D7F933BA17D7CC77EB6629BF7C808969A
```

实现说明：Linux 内核用普通 socket API 暴露 SCTP（`socket(AF_INET, SOCK_STREAM, 132)`），所以没有 cgo、没有外部库，交叉编译照常。连接用非阻塞 `connect` 加 `select` 超时，之后交给 `net.FileConn` 包装以获得 deadline 与 netpoll 支持。

**平台要求**：

| 平台 | 原生 SCTP | 说明 |
|---|---|---|
| Linux 服务器 | 可用 | 内核模块 `sctp`，多数发行版随包提供 |
| Linux 桌面 | 可用 | 同上 |
| OpenWrt 路由器 | 可用 | 需安装 `kmod-sctp` |
| **Android** | **不可用** | 内核未编译该协议，加载模块需要 root、且绕过 SELinux 与模块签名 |

客户端在缺少协议栈时返回明确的错误而不是挂起，`-transport auto` 也不会选 SCTP，因此移动端行为不受影响。

**UDP 封装（RFC 6951）**：只有 TCP/UDP 能穿过 NAT 与安全组，所以裸 SCTP 在公网上通常不可达。内核支持把 SCTP 装进 UDP：

```bash
# 服务端：接收方向的封装端口是命名空间级 sysctl，没有对应的 socket 选项
cdt_srv ... -sctp 0.0.0.0:8448 -sctp-udp-encap 8449
# 客户端：告诉内核把 SCTP 发往远端的封装端口
cdt_cli ... -transport sctp -sctp-server 5.180.98.79:8448 -sctp-udp-encap 8449
```

服务端会写 `net.sctp.udp_port` 并把改动前后的值打进日志，客户端用 `SCTP_REMOTE_UDP_ENCAPS_PORT`（选项号 132，参数是 144 字节的 `struct sctp_udpencaps`，传 int 会被拒绝并报 EINVAL）。

限制要说清楚：`net.sctp.udp_port` 是**整个网络命名空间一个值**，因此单机环回无法同时满足两端的封装端口，双向封装只能在真实双机环境验证。本机环回可以验证的两件事都已确认：服务端确实把 SCTP 封装进 UDP 发出（抓包 `udp port 18449` 有包），以及原生协议 132 的完整传输。

**实测（本机环回，40 MB 目标）**：

| 配置 | 速率 | 备注 |
|---|---|---|
| 内核默认缓冲（约 208 KB） | 1.00–1.29 MB/s | 抓包可见 INIT / INIT ACK / COOKIE ECHO 与 DATA 分块 |
| **socket 缓冲 8 MB + policy=1** | **5.02–7.73 MB/s** | 提升约 5 倍 |

SCTP 没有内核自动调优，接收窗口直接由 socket 缓冲决定，所以默认值会把长肥链路的上限压到几百 KB。服务端在启用 `-sctp` 时会自动打开两个 sysctl（`net.sctp.rcvbuf_policy`、`net.sctp.sndbuf_policy`），并给两侧 socket 申请 8 MB 缓冲；这一步是可测的最大单项收益，比协议层改动都有效。

跨公网的真实速率受带宽与丢包影响，需要在双机环境实测。

### TCP Brutal 内核模块（可选）

`kernel/tcpbrutal/` 提供一个可加载的 TCP 拥塞控制模块，把 Brutal 的思路搬到 TCP 上：`ssthresh` 回调返回当前窗口而不是减半，丢包不回退；同时把 cwnd 稳定在 `rate × RTT × gain` 的目标值。

编译与加载（需要 `gcc`、`make` 与匹配内核的 `linux-headers`）：

```bash
cd kernel/tcpbrutal
make
insmod tcp_brutal.ko rate_mbps=30 gain_pct=150
cat /proc/sys/net/ipv4/tcp_available_congestion_control   # 应出现 brutal
```

服务端会对每个隧道连接单独设置 `TCP_CONGESTION=brutal`，**不改机器全局默认**，因此同机其它服务仍用系统默认控制器。模块不存在时该调用失败并被忽略，连接退回默认控制器，不影响可用性。

参数在运行时可变：

```bash
echo 50 > /sys/module/tcp_brutal/parameters/rate_mbps
```

实测（同一条移动网络链路，`h2` 单连接）：

| 拥塞控制 | 单连接速率 |
| --- | --- |
| cubic（默认） | 105–213 KB/s |
| bbr | 150–241 KB/s |
| **brutal（本模块）** | **最高 736 KB/s，常见 376–428 KB/s** |

它确实把 TCP 单连接提升了 2–4 倍，但**波动明显大于 QUIC**：有序字节流意味着丢失的段会阻塞后续数据交付，链路丢包率一变，有效吞吐就跟着跳。想稳定跑满带宽仍然要用 `quic` 承载。

建议的 `rate_mbps`：设为略高于链路实测容量的值（本例 30），设得过大（如 200）会因 cwnd 过大引发重传风暴，部分连接直接失败。

模块需要在内核升级后重新编译；重启后需重新 `insmod`。是否长期启用按实际网络决定，它不是默认部署的一部分。

这条移动网络链路对**单个连接**限速，约 100–350 KB/s，但总带宽随连接数线性叠加。同样的 20 MB 目标、同一时段：

| 并行连接数 | 总速率 | 备注 |
| --- | --- | --- |
| 1 | 121–533 KB/s | 单文件下载看到的通常是这个数 |
| 4（默认） | 818 KB/s | 与直连 4 并行的 816 KB/s 持平 |
| 8 | 1033 KB/s | |
| 16 | 1923 KB/s | 边际递减，每连接约 120 KB/s |

两个重要结论：

1. **隧道不是瓶颈**。`h2` 在 4 连接下 818 KB/s，直连 4 并行是 816 KB/s，几乎完全一致——加密与封装的额外开销在这个量级上测不出来。
2. **单连接看到的低速率来自链路策略**，不是隧道实现。浏览器、下载器本身是多连接并发，实际体验会接近上表的多连接数值。

因此想跑满链路时提高 `-conns`：

```bash
cdt_cli ... -conns 8      # 约 1 MB/s
cdt_cli ... -conns 16     # 约 1.9 MB/s，代价是更多并发 TLS 连接
```

连接数越多，握手次数与并发连接数也越多。浏览器通常会开 6–12 个连接，因此 `-conns 8` 在特征上并不显眼；把连接数堆到几十则是可见的异常。

### 传输调优历史

以下是开发期间约 20 MB 文件测试的历史记录，不是当前版本在所有环境下的保证值，也不是同一时段的完整横向对照：

| 实现与场景 | 记录 |
| --- | --- |
| h2，未额外注入丢包 | 约 2.81 MB/s |
| h2，注入 3% 丢包 | 约 2.10 MB/s |
| 早期 QUIC 控制器版本 | 约 0.26–0.36 MB/s |
| 后续 QUIC 固定目标速率版本，两次连续下载 | 约 1.68 / 1.76 MB/s |
| udp2 环回，无丢包 | 约 1.18–1.39 MB/s |
| udp2 环回，注入 250ms RTT + 3% 丢包 | 约 0.50 MB/s |
| udp2 环回，注入 250ms RTT + 10% 丢包 | 约 0.35 MB/s |

网络时段、端口、系统调度和负载均会影响结果。环回数字来自单机注入，受运行环境的包处理能力限制：当接收端处理速度跟不上到达速率时，ACK 会滞后，实测 srtt 会明显高于注入值，此时的吞吐数字偏低，不能代表协议上限。

### udp2 的加密与外观

| 层 | 处理 | 旁观者能否还原 |
| --- | --- | --- |
| 载荷 | CDT 会话层 X25519 + AEAD | 不能 |
| 包头类型、ACK、SACK 位图 | ChaCha20，密钥由 X25519 与预共享密钥派生 | 不能 |
| 连接 id 与序号 | 明文，仅用于分流与排序 | 可见，但无语义 |
| 握手 | STUN Binding，携带 X25519 公钥与 HMAC | 可见公钥，无密钥无法冒充 |
| 数据帧 | RTP，PT=96，timestamp 按 90 kHz 时钟推进 | 看起来是视频流 |

两个方向使用不同标签派生的密钥，避免同一个 nonce 在双向上复用。握手校验失败时服务端不应答，与 ICE 检查无法验证时的行为一致。

### 网络可达性诊断

2026 年 12 月 4 日对一台自建服务器做的分层诊断，记录在此以便日后排查同类问题：

| 测试 | 结果 |
| --- | --- |
| 服务端本地回环 UDP 443 | STUN 应答 92 字节，2ms |
| 第三方主机发起、服务端 iptables 计数 | 5 个包全部到达 |
| 服务端向第三方主机发起 | 未到达（对端云安全组未放行 UDP 入站） |
| 手机移动网络向服务端 UDP 443 | 未到达（出站非标端口被丢弃） |
| 手机移动网络向 8.8.8.8:53 | 通（36ms） |
| 手机 → 服务端 TCP 443 | 200 |

结论：服务端侧正常，阻塞点在客户端网络与服务端安全组两侧。这类问题只能靠分层计数定位，不能靠看客户端报错猜。

历史 video profile 抓包中，大分段占比为 98.27%，小于 200 字节的分段占比为 0.23%。这些是特定环境下的包长统计，不是“98.27% 的隐蔽性”，更不是完整指纹一致性证明。

## 构建与测试

建议使用仓库 GitHub Actions 构建：主模块测试、SNI race 检测和二进制产物由同一提交产生，TUN 模块独立构建。当前 workflow 会上传 artifact；Release 则只在显式发布版本时提供，不是每次 push 都自动发布。

本地或 CI 的主模块构建命令：

```bash
go build -mod=vendor -trimpath -o cdt_srv ./cmd/server
go build -mod=vendor -trimpath -o cdt_cli ./cmd/client
go build -mod=vendor -trimpath -o cdt_redir ./cmd/redir
```

交叉构建示例：

```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -mod=vendor -trimpath -ldflags '-s -w' -o cdt_cli ./cmd/client
```

主模块的 `vendor/` 包含 quic-go 的本地修改，不要无审查地重新生成 vendor 或绕过它，否则可能丢失控制器补丁、改变性能行为。依赖更新应同时复核补丁与回归测试。

TUN 位于独立 Go 模块：

```bash
cd tun
go build -trimpath -o cdt-tun ./cmd/cdt-tun
```

测试命令：

```bash
go vet ./...
CDT_UDP2=1 go test -timeout 3m -count=1 -v ./...
go test -race -timeout 60s -count=1 -run '^TestSNI' .
CDT_BENCH=1 go test -timeout 2m -count=1 -run '^TestQUICRawThroughput$' .
```

race 检测需要支持的平台及相应 C 工具链，项目 CI 在 Linux AMD64 上执行。在线发现回归测试使用受控输入，不依赖公共站点实时可用性；真实网络测试另用 `-sni-list` 验证。

## 日志与排障

| 现象 | 优先检查 |
| --- | --- |
| 提示必须提供 pin 或 TOFU | 确认信任参数；不要使用特殊前置选项绕过校验 |
| `pin mismatch` | 是否更换证书、连接了错误端点，或混用了节点证书 |
| TCP 可达但隧道失败 | secret、传输选择、服务端 `-h2`、派生路径是否一致 |
| QUIC 无法连接 | UDP 监听、防火墙、路径可达性、两端 secret 与证书 pin |
| 普通浏览器请求被断开 | 最小直连配置默认不提供未认证透传，不代表隧道不可用 |
| 没有候选通过验证 | 系统 CA、DNS、榜单下载、总超时和协议筛选；h2 与 h3 能力不能互相代替 |
| 在线发现与预期名单不同 | 榜单、地点与网络状态会变化；可检查 JSON 来源、时间和缓存状态 |
| 使用多连接后更慢 | 回到 `-conns 1` 做同时间段对照，不先假设 CPU 或网络限速 |
| TUN 启动后失联 | 服务端 IP 是否绕过 TUN、路由是否回环、是否误接管管理连接 |
| udp2 握手失败 | 客户端网络是否放行出站 UDP；服务端安全组是否放行 UDP 入站；两端 secret 是否一致 |
| udp2 重传多或内存增长 | 结合 `CDT_U2STATS=1` 看 `inflight` 与 `lost`；排障结束后回到 h2 基线 |

`CDT_TRACE=1` 可启用会话帧统计；服务端安装了 `SIGUSR1` 导出处理器，对服务端发送该信号可输出统计。不要把这条操作直接用于未安装处理器的客户端。

`CDT_U2STATS=1` 开启 udp2 调试统计，只建议短时排障。日志可能包含目标、连接元数据和配置线索，分享日志前先检查敏感信息。

## 已知限制

- QUIC 是自定义应用层，不是完整 HTTP/3；没有 QUIC 未认证透传、端口跳跃或 ECH 的已完成实现。QUIC 的 Initial 包可被旁观者解密，因此它不提供 SNI 保密。
- `udp2` 的连接回收、缓存上界和错误恢复仍需完善。它的真实链路速率尚未在双向 UDP 可达的环境中验收，环回数字受测试机包处理能力限制。
- `udp2` 与 `quic` 都依赖双向 UDP 可达。客户端网络或服务端安全组任一环节拦截 UDP，这两条承载就不可用；此时只能走 `h2`。
- 自实现 TLS 缺少 KeyUpdate、session ticket、0-RTT 等能力，不能替代完整 TLS 栈。
- SOCKS5 不支持 BIND；UDP ASSOCIATE 的回环地址和分片限制需结合使用场景评估。
- 单个有序承载流内仍可能发生队头阻塞；多路复用或 QUIC 的存在不自动消除 CDT 单流中的阻塞。
- 不提供跨协议自动无损迁移、完整系统 DNS 接管或所有平台的全局代理安装器。
- 未认证透传、前置代理、TCP/QUIC/udp2 的认证路径不同，不能只看一个选项就推断全部安全行为。
- 当前没有完整的独立安全审计或覆盖所有网络条件的性能验收。

## 项目结构

```text
.
├── cmd/
│   ├── client/          SOCKS5、端点选择、连接池与双向分离
│   ├── server/          TCP 入口、TLS、透传和各传输监听
│   └── redir/           Linux TCP REDIRECT 入口
├── tun/                独立 TUN 模块与用户态网络栈适配
├── ws.go               WebSocket 承载
├── h2.go               HTTP/2 帧层
├── flv.go              HTTP chunked 承载
├── quic.go             QUIC 连接封装
├── udp2.go             实验性可靠 UDP
├── crypto.go           会话握手、密钥派生与 AEAD
├── session.go          多路复用与信用流控
├── frame.go            帧编码、分片、填充与限速
├── sniff.go            TCP ClientHello 解析
├── tls13.go            实验性 TLS 1.3 服务端
├── sni_pool.go         域名规范化、选择与握手验证
├── sni_discover.go     在线候选交集与缓存
├── pair.go             上下行配对
├── peer.go             跨机加密中继
├── replay.go           重放检查
├── vendor/             主模块依赖及 quic-go 本地补丁
├── SNI_DISCOVERY.md     在线发现详细说明
└── .github/workflows/  构建、测试与 artifact 上传
```

## 参与开发

提交问题时请附上提交号或 Release 名称、系统架构、所用传输、已脱敏参数和复现步骤。性能报告应同时记录文件大小、完成校验、总耗时、速率单位、并发数和网络条件；对照测试尽量在同一时间段、同一链路完成。

不要在 issue、日志、截图或提交中公开共享密钥、服务器私钥、访问 token 和真实用户数据。协议、身份验证或限速行为的修改应附回归测试，并明确是否影响旧版本兼容性。
