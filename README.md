# tproxy

Linux 透明代理客户端。一个进程提供 TPROXY TCP/UDP 转发、SOCKS5 或 AnyTLS 出站、UDP/TCP DNS 服务、域名分流和 IPSet 管理。Padavan 配套脚本负责策略路由、客户端白名单和防火墙。无需 SmartDNS。

## 构建

在 Linux 上使用 GNU Make、C99 编译器和 Linux UAPI 头文件。默认启用 AnyTLS，需 OpenSSL 1.1.1 或 3.x 的开发文件。DoH 可选，需带 TLS 支持的 libcurl。Debian 或 Ubuntu 可安装 `build-essential libssl-dev libcurl4-openssl-dev ca-certificates`。运行测试另需 Python 3 和 openssl 命令。

```sh
make -j2 DOH=1
./build/release-doh/tproxy --help
```

| 构建 | 输出与用途 |
|---|---|
| `make` | `build/release/tproxy`，SOCKS5、AnyTLS、TCP/UDP DNS |
| `make DOH=1` | `build/release-doh/tproxy`，增加 HTTPS DNS |
| `make ANYTLS=0` | `build/release-noanytls/tproxy`，仅 SOCKS5，无需 OpenSSL |
| `make IPSET_CLI=1` | 构建目录追加 `-cli`，动态登记改用 ipset 命令 |
| `make install DOH=1 PREFIX=/usr` | 安装对应构建到 `/usr/bin/tproxy` |

交叉编译时设置 `CC`、`OPENSSL_CFLAGS`、`OPENSSL_LIBS`、`CURL_CFLAGS` 和 `CURL_LIBS`，指向目标架构的头文件及库。旧 GCC 可加 `LTO_FLAGS=`。使用 `STATIC=1` 时需提供完整静态依赖。IPSet 程序默认位于 `/sbin/ipset`，其他路径通过 `IPSET_PATH` 指定，并同步调整脚本。

## 选择上游

`-t` 或 `--server-type` 决定透明代理的出站协议。默认是 `socks5`。两种协议共用 `-s` 指定服务器 IP、`-p` 指定端口。示例使用文档保留地址，请替换为实际配置。单独运行程序前应先准备规则文件，并按环境安装 TPROXY 防火墙和策略路由。可直接使用下文 Padavan 脚本完成这些步骤。

```sh
# SOCKS5，无认证时省略 -a 和 -k。需要认证时必须同时提供。
tproxy -t socks5 -s 192.0.2.120 -p 7890 -4 -b 127.0.0.1 -l 7892 \
  -d tcp://192.0.2.120:53 --dns-listen 127.0.0.1:5353 \
  -i proxy.ip -m proxy.domain --dns-no-aaaa

# AnyTLS，从受保护的启动环境读取 ANYTLS_PASSWORD
tproxy -t anytls -s 192.0.2.120 -p 8443 --anytls-sni proxy.example.org \
  -4 -b 127.0.0.1 -l 7892 -d tcp://192.0.2.120:53 \
  --dns-listen 127.0.0.1:5353 -i proxy.ip -m proxy.domain \
  --dns-no-aaaa --enable-fakedns --fakedns-cache /tmp/tproxy.fake
```

- SOCKS5 默认端口为 1080。UDP 需要服务端支持 UDP ASSOCIATE。
- AnyTLS 默认端口为 443。请以实际监听端口为准。只使用密码，优先读取 `-k`，其次读取 `ANYTLS_PASSWORD`。命令行参数可能出现在进程列表中。AnyTLS 拒绝 SOCKS 用户名 `-a` 和 SOCKS 快速打开参数 `-W`。
- TLS 最低版本为 1.2。默认校验证书链与服务器身份。使用 `--anytls-sni` 指定证书域名，未指定时校验服务器 IP。私有 CA 可加 `--anytls-ca /path/to/ca.pem`。仅在隔离的临时证书测试中使用 `--anytls-insecure`，该参数会关闭服务器身份校验。
- 可用 `-T` 仅转发 TCP，`-U` 仅转发 UDP。透明代理协议开关不影响 DNS 的两种监听方式。

### AnyTLS 互通范围

按 [AnyTLS 协议](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md) 与 [geekip/anytls](https://github.com/geekip/anytls) 服务端实现对接。客户端使用标准 TLS、密码摘要、v2 设置协商、SYN/SYNACK、心跳和 UDP over TCP v2。FakeIP 命中后优先传递原域名。Mihomo 需配置 AnyTLS 入站，单独的 mixed-port 通常用于 SOCKS5 或 HTTP。anytls-go 原版示例服务端自动生成临时证书。

每个活动连接或 UDP 关联使用一个工作线程和一条 TLS 会话。进程内通过私有 socketpair 与原事件循环交换数据，未额外监听 SOCKS 服务。可顺序复用已结束流的空闲 v2 会话，保留约 20 秒。每条会话同时处理一条流。默认上限为 32 个会话，可用 `EXTRA_CPPFLAGS=-DAT_MAX_SESSIONS=64` 调整。上限应结合内存和服务端容量选择。任何认证或建连失败均不会自动切换为直连。

## DNS 与 IPSet

| 参数 | 说明 |
|---|---|
| `-d, --dns-server` | 启用 DNS。可重复指定或逗号分隔，最多 16 个上游 |
| `--dns-listen` | IPv4 地址和端口，默认 `127.0.0.1:5353`，同时监听 UDP、TCP |
| `--dns-workers` | 1 至 16，默认 4。至少两个线程时保留一个处理 UDP |
| `--dns-timeout` | 单次上游查询总预算 100 至 10000 毫秒，默认 3000 |
| `--dns-no-aaaa` | 对所有 AAAA 查询返回 NODATA |
| `-i, --proxy-ips` | IPv4/CIDR 文件，导入静态集合 `tp_proxy`，可独立使用 |
| `-m, --proxy-domains` | 域名文件，需要 `-d`，与 FakeDNS 开关配合使用 |
| `--enable-fakedns` | 与 `-d` 合用时必须指定 `-m`，仅列表命中使用 FakeIP |
| `--dns-ready-file` | 监听器启动后独占创建 PID 文件，正常退出时删除 |

```sh
# 仅为语法示例。多上游按顺序故障切换。
-d 223.5.5.5,192.0.2.120:53 -d udp://192.0.2.53:53 -d tcp://192.0.2.53:53
-d 'https://dns.example.org/dns-query#192.0.2.53'
```

裸 IPv4 使用 UDP，省略端口时使用 53。UDP 应答截断后先向同一个地址发起 TCP 查询。上游失败、响应无效、SERVFAIL 或 REFUSED 时按剩余预算尝试下一个，NXDOMAIN 作为有效回答。DoH 使用 HTTPS POST，校验证书与主机名，可通过 `ND_DOH_CA_FILE` 指定 CA。URL 末尾的 `#IPv4` 指定引导地址，避免上游域名解析又回到本机。启用备用公网 DNS 会使故障时的查询到达该服务。

DNS 上游与代理上游分别连接。普通 TCP/UDP DNS 本身没有加密。AnyTLS 只保护被选中流量的客户端到 AnyTLS 服务端这一段。仅把两个服务配置成同一 IP 无法保证域名不可见。DNS 服务器仍能看到转交给它的查询。客户端自带加密 DNS、已有缓存和未受控的 IPv6 也会影响域名分流。

`proxy.ip` 和 `proxy.domain` 可使用任意文件名，每行一条，支持空行和 `#` 注释。

```text
# proxy.ip
203.0.113.8
198.51.100.0/24
```

```text
# proxy.domain
example.org
*.child.example.net
-.exact.example.net
```

普通域名同时匹配本身和子域名，`*.` 仅匹配子域名，`-.` 与 `full:` 只匹配完整名称。也支持 `+.` 和 `domain:`。国际化域名使用 ASCII/Punycode。

| 查询或规则 | FakeDNS 开启 | FakeDNS 关闭 |
|---|---|---|
| 命中域名的 A 查询 | 原分配器返回 FakeIP，连接时反查域名 | 上游返回真实地址，按 CNAME 链写入 `tp_domain` 后应答 |
| 未命中的 A 查询 | 转发给上游 | 转发给上游 |
| 命中域名的 AAAA、SVCB、HTTPS、ANY | 返回 NODATA | 返回 NODATA |
| 静态 IPv4/CIDR | `tp_proxy` | `tp_proxy` |

静态列表先导入临时集合，再 swap。动态地址超时取 A 与 CNAME 链中的较小 TTL，限制在 30 至 2147483 秒。登记失败返回 SERVFAIL。共享 CDN 地址可能导致同 IP 的其他域名一起被代理。配套脚本中私网直连优先。原有 FakeDNS 映射可持久化，无 SmartDNS 测速、通用持久缓存、预取或过期应答。未提供 `-d` 时保留原独立 FakeDNS 模式。

## Padavan

使用 [padavan/tproxy.sh](padavan/tproxy.sh) 前备份旧配置，并用旧脚本停止原服务。检查 br0 的 5353 和本机 7892 端口、优先级 32765、fwmark 0x1、路由表 100 是否可用。内核需要 TPROXY、ip_set、xt_set 和对应集合类型。仅安装 ipset 命令无法补齐缺失的内核模块。

1. 修改脚本顶部的 `TPROXY_BIN`、`IPSET`、`PROXY_CLIENTS`、`SERVER_TYPE`、`SERVER_HOST`、`SERVER_PORT` 和 `DNS_SERVERS`。SOCKS5 的 `socks_username`、`socks_password` 同填或同空。AnyTLS 需传入密码环境变量，并按证书配置 `ANYTLS_SNI`、`ANYTLS_CA`。
2. 在 `/tmp/tproxy/rules/` 下放置 `proxy.ip.list` 与 `proxy.domain.list`，或设置可信 `PAC_BASE_URL` 下载对应的 `proxy.ip.list` 与 `proxy.site.list`。临时目录重启后需重新准备。保持 `ENABLE_FAKEDNS=1` 或设为 0 使用真实 IP。
3. 设置脚本权限为 700，执行 `./tproxy.sh preview`、`./tproxy.sh start`、`./tproxy.sh status`。确认白名单终端的 UDP/TCP 53 查询都能命中，真实地址模式用 `ipset list tp_domain` 核对结果。切换模式后重启并清理客户端 DNS 缓存。
4. `update` 下载更新，`reload-rules` 重新读取本地文件，二者重启时会中断已有连接。停止或故障解除接管时会恢复原网关路径。回退前用当前脚本 `stop` 清理规则。

脚本默认仅重定向选定设备的 DNS，仍需在防火墙上限制 5353 只接受可信来源。脚本不修改 dnsmasq 或全局 sysctl。上游 TCP 端口探测不能代替认证、目标可达性或 UDP 测试。

## 验证

```sh
make check
make check-network DOH=1
sh tests/interop.sh geekip /path/to/geekip/anytls-server
sh tests/interop.sh anytls-go /path/to/anytls-go/anytls-server
sh tests/interop.sh mihomo /path/to/mihomo
```

`check` 使用本地 socketpair 和临时证书，`check-network` 还会绑定回环端口测试 DNS。三套互通测试分别启动临时服务端和本机 TCP/UDP 回显服务，检查实际载荷和数据报边界。它们不修改真实 IPSet、iptables 或路由表。透明代理转发、固件 ABI 和内核模块仍需在目标设备上验证。

## 来源与许可

本项目衍生自 [wyzhou-com/ipt2socks-fakedns](https://github.com/wyzhou-com/ipt2socks-fakedns/tree/e73063a3de4c7a62f5d17fe23d598f6249015e29) 和 [zfl9/ipt2socks](https://github.com/zfl9/ipt2socks)。派生代码延续上游 GNU AGPL v3，见 [COPYING](COPYING)。[LICENSE](LICENSE) 保留本仓库初始提交中的 GPL v3 文本。第三方组件 libev、uthash、xxHash 各自沿用其原有许可和版权声明。
