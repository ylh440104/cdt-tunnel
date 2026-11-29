# cdt

WebSocket over TLS 的隧道参考实现。零第三方依赖，只用 Go 标准库。

不是 VPN，不引入任何已知隧道协议：链路上看到的就是一次普通网站发起的 `GET /api/v1/ws` 升级请求，之后是二进制的 WebSocket 消息流。

## 设计

```
本地应用
   │  SOCKS5
   ▼
cdt client ── TLS(443) ──►  cdt server ── TCP ──► 目标
             │
             └ WebSocket 二进制帧
                └ 封套(8B头 + 随机 padding)
                   └ 隧道帧(1B类型 + 2B流ID + 4B长度)
```

四层结构，每层只解决一件事：

1. **传输层**：手写 RFC6455（握手 + 帧编解码 + ping/pong/close），不引 gorilla。
2. **封套层**：`padLen(4) | frameLen(4) | 随机填充 | 帧`。这一层负责把长度分布打散，让记录长度不再暴露业务负载形状。
3. **帧层**：`type(1) | streamID(2) | len(4) | payload`，四种类型 OPEN / DATA / CLOSE / WIN。
4. **流层**：单条 WebSocket 连接上跑多路复用，每流 512 KiB 信用窗口，消费一半回补一次，避免高速下载把内存打爆。

## 反检测相关的三件事

**鉴权不产生额外往返。** 客户端把 `HMAC-SHA256(secret, ts:nonce)` 塞进 `Sec-WebSocket-Protocol` 请求头，格式 `ts.nonce.sig`。服务端校验时间窗 ±300 秒。这是 WebSocket 子协议协商的合法用法，DPI 看到的只是一串正常的 subprotocol 列表，没有自定义头，没有额外握手机器人。

**未授权请求退化成普通站点。** 路径不对、没带 token、token 过期，一律返回那台机器上"本来就在跑"的 nginx 风格页面或 404。主动探测拿不到任何区分信号：`curl -k https://host/api/v1/ws` 和一个不存在的路径表现完全一致。

**长度与时序由 Shaper 控制。** `-pad-min/-pad-max` 给每条消息加随机填充，`-jitter` 给每条消息加 0..N 毫秒随机延时。实测的副作用是吞吐下降约 30%，代价换长度分布熵。

## 编译

```
go build -o cdt-server ./cmd/server
go build -o cdt-client ./cmd/client
```

## 部署

服务端需要一对真实证书（域名签发，不要自签）：

```
./cdt-server -listen :443 -cert /etc/letsencrypt/live/x/fullchain.pem \
  -key /etc/letsencrypt/live/x/privkey.pem \
  -secret "$(openssl rand -hex 32)" -mask /api/v1/ws \
  -camo https://127.0.0.1:8080 -pad-min 64 -pad-max 1400 -jitter 4
```

`-camo` 指向本机一个真实的 Web 服务时，所有非隧道请求会被反向代理过去，伪装度最高；不填则内置一个静态页面。端口建议直接占 443，让"这个域名在跑网站"这件事成立。

客户端：

```
./cdt-client -listen 127.0.0.1:1080 -server your.domain:443 -sni your.domain \
  -secret "$SECRET" -path /api/v1/ws -pad-min 64 -pad-max 1400 -jitter 4
```

之后 `curl -x socks5h://127.0.0.1:1080 https://example.com` 即可。`-insecure` 只用于自签证书的本机测试。

### 套 CDN

域名指向 Cloudflare，开启代理（橙云），源站用 Full (strict)。这样：

- 客户端看到的目的地 IP 是 Cloudflare 的，不再是孤零零的小 VPS
- TLS 终结在边缘，源站只需要接受 CF 回源
- 代价是客户端到 CF 之间不是端到端，且 CF 对 WebSocket 有空闲超时（约 100 秒），代码里 25~45 秒的随机心跳正好覆盖

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-listen` | `:8443` / `127.0.0.1:1080` | 监听地址 |
| `-server` | — | 服务端 `host:port` |
| `-sni` | 同 host | TLS SNI 与证书校验名 |
| `-path` | `/api/v1/ws` | 隧道路径，两端必须一致 |
| `-mask` | `/api/v1/ws` | 服务端识别的路径 |
| `-secret` | — | 预共享密钥，两端一致 |
| `-camo` | 空 | 非隧道请求的回源地址 |
| `-pad-min/-pad-max` | 0 / 0 | 每条消息的随机填充区间（字节） |
| `-jitter` | 0 | 每条消息 0..N 毫秒随机延时 |
| `-insecure` | false | 跳过证书校验，仅测试 |

## 实测

本机 arm64 环境，自签证书，`-pad-max 512 -jitter 3`：

- 5 MB 随机文件经隧道下载，MD5 一致（`637f3790bdeaf42d8e03d8ed08150d63`）
- 8 路并发各拉 5 MB，全部 200
- 单流吞吐约 7.6 MB/s
- kill 服务端后客户端首次请求失败，服务端重启后下一次请求自动重建连接、无需重启客户端
- 未带 token 的 Upgrade 请求返回 404，响应体是 nginx 风格页面，与不存在路径无差异

## 已知短板

- **TLS 指纹是 Go 标准库的。** 这是目前最大的破绽：Go 的 ClientHello 密码套件顺序、扩展集合、`supported_versions` 排布都和 Chrome 不同。要用的话把 `dial()` 里那三行换成 uTLS：

  ```go
  uconn := utls.UClient(raw, &utls.Config{ServerName: sni, NextProtos: []string{"http/1.1"}}, utls.HelloChrome_Auto)
  if err := uconn.Handshake(); err != nil { ... }
  ```

  之后其余代码不用动，`DialWS` 只依赖 `net.Conn`。
- **没有 ECH。** SNI 明文可见，只能靠"SNI 就是真域名"来过关。
- **没有 UDP。** SOCKS5 只处理 CONNECT，没有 UDP ASSOCIATE，DNS 走 socks5h 由服务端解析。
- **单连接多路复用是单点。** 连接断了上面所有流一起断，没有跨连接的流迁移。
- **窗口更新粒度粗。** 消费一半才回补，高延迟长肥管道下吞吐不如 BBR 之类。
- **长度塑形只做了 padding，没做速率曲线。** 真正的"看起来像在看视频"需要按码率塑形，现在只做了抖动。

## 合规

企业内部穿透、跨境合规业务、红队评估、隐私保护都是正当用途。各国对加密隧道与规避网络管控的规定差异很大，用之前先确认你所在环境的授权与法律边界。
