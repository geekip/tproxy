#!/bin/sh
# Padavan / BusyBox ash：透明代理和 DNS 共用一个 tproxy 进程。
# 迁移时先用老脚本 stop。网关应已启用 IPv4 转发，反向路径检查需允许 TPROXY。
# 命令：preview | start | stop | restart | update | reload-rules | check | status
# 更改参数后 restart。切换 FakeDNS 模式后清理客户端 DNS 缓存并重新连接。
set +x
set +a
set -f
umask 077

TPROXY_BIN="/usr/bin/tproxy"
IPSET="/sbin/ipset"
LAN_IF="br0"
# 空字符串禁用，all 或 br0 表示接口全部客户端，其他情况填 IPv4 白名单。
# 以下地址仅供文档示例，部署前需换成实际客户端、代理及上游 DNS。
PROXY_CLIENTS="198.51.100.2 198.51.100.3"
SERVER_TYPE="socks5"       # socks5 或 anytls，后者需编译 AnyTLS 支持
SERVER_HOST="192.0.2.120"
SERVER_PORT="7890"         # 两种协议都显式指定端口，请替换为对应服务的监听端口
# 两项同填或同空。请 chmod 700 本文件。能查看进程命令行的用户可能读到认证参数。
socks_username=''
socks_password=''

# AnyTLS 的密码只传给实际代理进程。可以从受保护的启动环境传入 ANYTLS_PASSWORD。
unset anytls_password
anytls_password="${ANYTLS_PASSWORD:-}"
unset ANYTLS_PASSWORD
ANYTLS_SNI=""              # 证书域名，如 proxy.example.org
ANYTLS_CA=""               # 可选的受信任 CA PEM 文件
ANYTLS_INSECURE="0"        # 1 跳过证书校验，仅供临时证书测试，不能与 ANYTLS_CA 并用

# 多个上游按顺序用逗号分隔，如 tcp://192.0.2.120:53,udp://192.0.2.53
# HTTPS 需要启用 DoH 的构建。不要让上游直接或间接指回本机 DNS。
DNS_SERVERS="tcp://192.0.2.120:53"
DNS_PORT="5353"
DNS_WORKERS="4"
ENABLE_FAKEDNS="1"       # 1：域名列表使用 FakeIP，0：真实 A 记录写入 tp_domain
FAKEIP_RANGE="198.18.0.0/15"
ENABLE_UDP="1"           # 仅影响透明代理，DNS 始终监听 UDP 和 TCP
TPROXY_ADDR="127.0.0.1"
TPROXY_PORT="7892"
TPROXY_THREADS="1"
TPROXY_UDP_THREADS="1"
TPROXY_NOFILE="10000"

# 本地模式：放置 /tmp/tproxy/rules/proxy.ip.list 与 proxy.domain.list。
# 下载模式：设置可信 HTTP(S) 根 URL，远程文件名为 proxy.ip.list 与 proxy.site.list。
PAC_BASE_URL=""
RUNTIME_DIR="/tmp/tproxy"
LOCK_DIR="/tmp/tproxy.lock"
RULE_DIR="$RUNTIME_DIR/rules"
PROXY_IP_FILE="$RULE_DIR/proxy.ip.list"
PROXY_DOMAIN_FILE="$RULE_DIR/proxy.domain.list"
TPROXY_PID="$RUNTIME_DIR/tproxy.pid"
TPROXY_LOG="$RUNTIME_DIR/tproxy.log"
DNS_READY="$RUNTIME_DIR/dns.ready"
FAKEDNS_CACHE="$RUNTIME_DIR/fakedns.cache"
STATE="$RUNTIME_DIR/native"
CHECK_TIMEOUT="3"
WATCHDOG_INTERVAL="20"
START_TIMEOUT="30"

# tp_proxy、tp_domain 由二进制管理。脚本只维护客户端集合、策略路由和防火墙。
SET_PROXY_IP="tp_proxy"
SET_PROXY_DOMAIN="tp_domain"
SET_PROXY_CLIENT="tp_client"
IPT_CHAIN="TPROXY_LAN"
DNS_CHAIN="TPROXY_DNS"
MARK="0x1"
MARK_MASK="0x1"
ROUTE_TABLE="100"
RULE_PRIORITY="32765"

log() { printf '[tproxy] %s\n' "$*"; }
err() { printf '[tproxy] %s\n' "$*" >&2; }

lock()
{
    mkdir "$LOCK_DIR" 2>/dev/null || { err "已有实例在执行"; return 1; }
    trap 'rmdir "$LOCK_DIR" 2>/dev/null || :' EXIT
    trap 'exit 1' INT TERM
}

read_pid()
{
    [ -f "$1" ] || return 1
    read -r n < "$1" || return 1
    case "$n" in ''|*[!0-9]*|0*|1) return 1 ;; esac
    printf '%s\n' "$n"
}

# 同时验证进程参数和 PID，避免旧 PID 指向无关进程。
owned()
{
    case "$1" in ''|*[!0-9]*|0*|1) return 1 ;; esac
    kill -0 "$1" 2>/dev/null || return 1
    tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null | grep -Fqx "$DNS_READY"
}

running()
{
    current_pid="$(read_pid "$TPROXY_PID")" || return 1
    owned "$current_pid" && [ "$(read_pid "$DNS_READY")" = "$current_pid" ]
}

mode()
{
    case "$PROXY_CLIENTS" in
        '') echo disabled ;;
        all|"$LAN_IF") echo interface ;;
        *) echo ipset ;;
    esac
}

ipv4()
{
    printf '%s\n' "$1" | awk -F '[.]' '
       NR != 1 || NF != 4 {bad=1}
       {for (i=1;i<=4;i++) if ($i !~ /^(0|[1-9][0-9]*)$/ || $i+0>255) bad=1}
       END {exit (bad || $1+0==0 || $1+0==127 || $1+0>=224)}'
}

settings()
{
    case "$ENABLE_FAKEDNS:$ENABLE_UDP" in
        0:0|0:1|1:0|1:1) ;;
        *) err "ENABLE_FAKEDNS 和 ENABLE_UDP 必须为 0 或 1"; return 1 ;;
    esac
    [ -n "$DNS_SERVERS" ] || { err "DNS_SERVERS 不能为空"; return 1; }
    ipv4 "$SERVER_HOST" || { err "代理服务器需使用 IPv4 地址"; return 1; }
    case "$SERVER_PORT" in
        ""|*[!0-9]*|0*|??????*) err "代理服务器端口无效"; return 1 ;;
    esac
    [ "$SERVER_PORT" -le 65535 ] || { err "代理服务器端口无效"; return 1; }
    case "$SERVER_TYPE" in
        socks5) ;;
        anytls)
            [ -n "$anytls_password" ] || { err "AnyTLS 需要 ANYTLS_PASSWORD"; return 1; }
            case "$ANYTLS_INSECURE" in
                0) ;;
                1)
                    [ -z "$ANYTLS_CA" ] || { err "ANYTLS_CA 不能与 ANYTLS_INSECURE=1 并用"; return 1; }
                    err "警告：AnyTLS 未核验服务端证书，仅用于临时测试" ;;
                *) err "ANYTLS_INSECURE 必须为 0 或 1"; return 1 ;;
            esac
            if [ -n "$ANYTLS_CA" ] && { [ ! -f "$ANYTLS_CA" ] || [ ! -r "$ANYTLS_CA" ]; }; then
                err "AnyTLS 的 CA 文件不可读"; return 1
            fi ;;
        *) err "SERVER_TYPE 必须是 socks5 或 anytls"; return 1 ;;
    esac
    if [ "$SERVER_TYPE" = socks5 ] && [ -n "$socks_username$socks_password" ]; then
        for field in "$socks_username" "$socks_password"; do
            if [ -z "$field" ] || [ "$(printf '%s' "$field" | wc -c)" -gt 255 ]; then
                err "请同时填写 SOCKS5 用户名和密码，每项 1 至 255 字节"
                return 1
            fi
        done
        unset field
    fi
    if [ "$(mode)" = ipset ]; then
        set -- $PROXY_CLIENTS
        [ "$#" -gt 0 ] || { err "白名单为空"; return 1; }
        for client do
            ipv4 "$client" || { err "无效的白名单 IPv4"; return 1; }
        done
    fi
    # REDIRECT 交给入站接口的主地址。绑定 LAN 地址，避免监听所有接口。
    LAN_IP=$(ip addr show dev "$LAN_IF" 2>/dev/null | awk '
        $1=="inet" && $0 !~ / secondary / {split($2,a,"/"); print a[1]; exit}')
    ipv4 "$LAN_IP" || { err "无法读取 $LAN_IF 的主 IPv4"; return 1; }
    return 0
}

check_proxy()
{
    if command -v nc >/dev/null 2>&1; then
        set -- nc
    else
        set -- /bin/busybox nc
    fi
    "$@" -w "$CHECK_TIMEOUT" "$SERVER_HOST" "$SERVER_PORT" </dev/null >/dev/null 2>&1 ||
        { err "$SERVER_TYPE TCP 端口不可达"; return 1; }
}

preflight()
{
    settings || return 1
    [ -x "$TPROXY_BIN" ] && [ -x "$IPSET" ] ||
        { err "请检查 tproxy 和 ipset 路径"; return 1; }
    "$TPROXY_BIN" --help 2>&1 | grep -q -e '--dns-ready-file' ||
        { err "请安装含内置 DNS 的新版 tproxy"; return 1; }
    if [ "$SERVER_TYPE" = anytls ]; then
        "$TPROXY_BIN" --help 2>&1 | grep -q -e '--server-type .*anytls' ||
            { err "请安装启用 AnyTLS 的 tproxy"; return 1; }
    fi
    iptables -V >/dev/null 2>&1 || { err "iptables 不可用"; return 1; }
    if [ ! -f "$STATE.net" ]; then
        if iptables -t mangle -nL "$IPT_CHAIN" >/dev/null 2>&1 ||
           iptables -t nat -nL "$DNS_CHAIN" >/dev/null 2>&1 ||
           ip rule show | grep -q "^$RULE_PRIORITY:" ||
           [ -n "$(ip route show table "$ROUTE_TABLE" 2>/dev/null)" ]; then
            err "已有同名链、策略路由优先级或表被占用。请先停用旧脚本，检查冲突"
            return 1
        fi
    fi
    for mod in nf_tproxy_core xt_TPROXY xt_socket; do modprobe "$mod" 2>/dev/null || :; done
    check_proxy
}

valid_rule()
{
    [ -s "$1" ] && ! grep -Eiq '<html|<!doctype' "$1"
}

rules_ready()
{
    valid_rule "$PROXY_IP_FILE" && valid_rule "$PROXY_DOMAIN_FILE"
}

# 下载到独立目录，一对列表验证成功后才切换。保留上次可用列表以便回滚。
validate_base_url()
{
    # 禁止 URL 中带凭据、查询串或片段，拒绝在路径中解释文件名为参数。
    printf '%s\n' "$PAC_BASE_URL" | awk '
        NR!=1 || $0 !~ /^https?:\/\/[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?(:[0-9]+)?(\/[a-zA-Z0-9._~%+\/-]*)?$/ {bad=1}
        {sub(/^https?:\/\//,""); sub(/\/.*/,"")
         if ($0 ~ /:/) {sub(/^[^:]*:/,""); if ($0+0<1 || $0+0>65535) bad=1}}
        END {exit bad}'
}

fetch_rules()
{
    base_url="${PAC_BASE_URL%/}"
    wget -q -T 15 -O "$stage/proxy.ip.list" "$base_url/proxy.ip.list" &&
    wget -q -T 15 -O "$stage/proxy.domain.list" "$base_url/proxy.site.list" &&
    valid_rule "$stage/proxy.ip.list" && valid_rule "$stage/proxy.domain.list"
}

setup_clients()
{
    [ "$(mode)" = ipset ] || return 0
    "$IPSET" create "$SET_PROXY_CLIENT" hash:ip family inet hashsize 64 maxelem 1024 -exist || return 1
    "$IPSET" flush "$SET_PROXY_CLIENT" || return 1
    for client in $PROXY_CLIENTS; do
        "$IPSET" add "$SET_PROXY_CLIENT" "$client" -exist || return 1
    done
}

# 仅撤销本实例创建的入口、链和精确路由。不清空系统 PREROUTING、路由表或其他集合。
cleanup_network()
{
    [ -f "$STATE.net" ] || return 0
    read -r saved_if saved_mode saved_mark saved_table saved_pref < "$STATE.net" || return 1
    if [ -f "$STATE.dns" ]; then
        iptables -t nat -D PREROUTING -i "$saved_if" -j "$DNS_CHAIN" 2>/dev/null || :
        iptables -t nat -F "$DNS_CHAIN" 2>/dev/null || :
        iptables -t nat -X "$DNS_CHAIN" 2>/dev/null || :
        if iptables -t nat -nL "$DNS_CHAIN" >/dev/null 2>&1; then
            err "DNS 入口仍在使用"; return 1
        fi
        rm -f "$STATE.dns"
    fi
    if [ -f "$STATE.mangle" ]; then
        set --
        [ "$saved_mode" = ipset ] && set -- -m set --match-set "$SET_PROXY_CLIENT" src
        for proto in tcp udp; do
            iptables -t mangle -D PREROUTING -i "$saved_if" -p "$proto" "$@" -j "$IPT_CHAIN" 2>/dev/null || :
        done
        iptables -t mangle -F "$IPT_CHAIN" 2>/dev/null || :
        iptables -t mangle -X "$IPT_CHAIN" 2>/dev/null || :
        if iptables -t mangle -nL "$IPT_CHAIN" >/dev/null 2>&1; then
            err "TPROXY 链仍在使用"; return 1
        fi
        rm -f "$STATE.mangle"
    fi
    if [ -f "$STATE.rule" ]; then
        ip rule del priority "$saved_pref" fwmark "$saved_mark" table "$saved_table" 2>/dev/null || :
        rm -f "$STATE.rule"
    fi
    if [ -f "$STATE.route" ]; then
        ip route del local 0.0.0.0/0 dev lo table "$saved_table" 2>/dev/null || :
        rm -f "$STATE.route"
    fi
    rm -f "$STATE.net"
}

tproxy_rule()
{
    iptables -t mangle -A "$IPT_CHAIN" "$@" -j TPROXY --on-ip "$TPROXY_ADDR" \
        --on-port "$TPROXY_PORT" --tproxy-mark "$MARK/$MARK_MASK"
}

setup_network()
{
    running || return 1
    client_mode="$(mode)"
    printf '%s %s %s %s %s\n' "$LAN_IF" "$client_mode" "$MARK" "$ROUTE_TABLE" "$RULE_PRIORITY" > "$STATE.net" || return 1
    ip route add local 0.0.0.0/0 dev lo table "$ROUTE_TABLE" && : > "$STATE.route" || return 1
    ip rule add priority "$RULE_PRIORITY" fwmark "$MARK" table "$ROUTE_TABLE" && : > "$STATE.rule" || return 1
    iptables -t mangle -N "$IPT_CHAIN" && : > "$STATE.mangle" || return 1
    # 53 端口先交给 NAT，防止目的 DNS IP 恰好属于代理列表。
    for proto in tcp udp; do
        iptables -t mangle -A "$IPT_CHAIN" -p "$proto" --dport 53 -j RETURN || return 1
    done
    for net in 0.0.0.0/8 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 \
               169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 "$SERVER_HOST/32"; do
        iptables -t mangle -A "$IPT_CHAIN" -d "$net" -j RETURN || return 1
    done
    if [ "$ENABLE_FAKEDNS" = 0 ]; then
        iptables -t mangle -A "$IPT_CHAIN" -d "$FAKEIP_RANGE" -j RETURN || return 1
    fi
    protocols=tcp
    [ "$ENABLE_UDP" = 1 ] && protocols="tcp udp"
    for proto in $protocols; do
        if [ "$ENABLE_FAKEDNS" = 1 ]; then
            tproxy_rule -p "$proto" -d "$FAKEIP_RANGE" || return 1
        else
            tproxy_rule -p "$proto" -m set --match-set "$SET_PROXY_DOMAIN" dst || return 1
        fi
        tproxy_rule -p "$proto" -m set --match-set "$SET_PROXY_IP" dst || return 1
    done
    iptables -t mangle -A "$IPT_CHAIN" -j RETURN || return 1
    set --
    [ "$client_mode" = ipset ] && set -- -m set --match-set "$SET_PROXY_CLIENT" src
    for proto in $protocols; do
        iptables -t mangle -A PREROUTING -i "$LAN_IF" -p "$proto" "$@" -j "$IPT_CHAIN" || return 1
    done

    # DNS 入口最后挂接。仅透明代理范围内的客户端重定向至本机 LAN 地址。
    iptables -t nat -N "$DNS_CHAIN" && : > "$STATE.dns" || return 1
    for proto in tcp udp; do
        iptables -t nat -A "$DNS_CHAIN" -p "$proto" --dport 53 "$@" -j REDIRECT --to-ports "$DNS_PORT" || return 1
    done
    running && iptables -t nat -A PREROUTING -i "$LAN_IF" -j "$DNS_CHAIN"
}

# preview 与启动共用参数生成逻辑。隐藏认证信息及 DoH URL 中的潜在令牌。
launch()
{
    action="$1"
    servers="$DNS_SERVERS"
    if [ "$action" = preview ]; then
        servers=$(printf '%s\n' "$servers" | awk -F, '{
            for (i=1;i<=NF;i++) {
                u=$i
                if (u ~ /[\/][\/]/ && u !~ /^(tcp|udp):\/\/[0-9.:]+$/) u="https://[redacted]"
                printf "%s%s", (i==1 ? "" : ","),u
            }
        }') || return 1
    fi
    set -- -t "$SERVER_TYPE" -s "$SERVER_HOST" -p "$SERVER_PORT" -b "$TPROXY_ADDR" -l "$TPROXY_PORT" -4 \
        -j "$TPROXY_THREADS" -J "$TPROXY_UDP_THREADS" -n "$TPROXY_NOFILE" \
        -d "$servers" --dns-listen "$LAN_IP:$DNS_PORT" \
        --dns-workers "$DNS_WORKERS" --dns-no-aaaa --dns-ready-file "$DNS_READY" \
        -i "$PROXY_IP_FILE" -m "$PROXY_DOMAIN_FILE"
    [ "$ENABLE_UDP" = 1 ] || set -- "$@" -T
    if [ "$ENABLE_FAKEDNS" = 1 ]; then
        set -- "$@" --enable-fakedns --fakedns-ip-range "$FAKEIP_RANGE" --fakedns-cache "$FAKEDNS_CACHE"
    fi
    if [ "$SERVER_TYPE" = anytls ]; then
        [ -z "$ANYTLS_SNI" ] || set -- "$@" --anytls-sni "$ANYTLS_SNI"
        [ -z "$ANYTLS_CA" ] || set -- "$@" --anytls-ca "$ANYTLS_CA"
        [ "$ANYTLS_INSECURE" = 0 ] || set -- "$@" --anytls-insecure
    elif [ -n "$socks_username" ]; then
        if [ "$action" = preview ]; then
            set -- "$@" -a '[redacted]' -k '[redacted]'
        else
            set -- "$@" -a "$socks_username" -k "$socks_password"
        fi
    fi
    if [ "$action" = preview ]; then
        printf '%s\n' "$TPROXY_BIN $*"
        return 0
    fi
    rm -f "$DNS_READY" || return 1
    : > "$TPROXY_LOG" && chmod 600 "$TPROXY_LOG" || return 1
    if [ "$SERVER_TYPE" = anytls ]; then
        ANYTLS_PASSWORD="$anytls_password" "$TPROXY_BIN" "$@" </dev/null >> "$TPROXY_LOG" 2>&1 &
    else
        "$TPROXY_BIN" "$@" </dev/null >> "$TPROXY_LOG" 2>&1 &
    fi
    new_pid=$!
    echo "$new_pid" > "$TPROXY_PID" || { kill "$new_pid" 2>/dev/null; return 1; }
    elapsed=0
    while kill -0 "$new_pid" 2>/dev/null; do
        running && return 0
        [ "$elapsed" -lt "$START_TIMEOUT" ] || break
        sleep 1
        elapsed=$((elapsed+1))
    done
    err "内置 DNS 未在 ${START_TIMEOUT} 秒内就绪，请检查 $TPROXY_LOG"
    return 1
}

stop_all()
{
    cleanup_network || return 1
    old_pid=$(read_pid "$TPROXY_PID")
    if owned "$old_pid"; then
        kill "$old_pid" 2>/dev/null || :
        elapsed=0
        while owned "$old_pid"; do
            if [ "$elapsed" -ge 12 ]; then
                kill -9 "$old_pid" 2>/dev/null || :
                sleep 1
                if owned "$old_pid"; then err "旧进程无法停止"; return 1; fi
                break
            fi
            sleep 1
            elapsed=$((elapsed+1))
        done
    elif [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
        err "现有 PID 不属于本脚本，请先停止旧服务"
        return 1
    fi
    rm -f "$TPROXY_PID" "$DNS_READY"
}

watchdog()
{
    # 仅在本实例意外退出后撤销接管。PID 变化表示已有新实例，直接退出。
    watch_pid=$(read_pid "$TPROXY_PID") || return 1
    (
        trap - EXIT INT TERM
        while sleep "$WATCHDOG_INTERVAL"; do
            [ "$(read_pid "$TPROXY_PID")" = "$watch_pid" ] || exit 0
            owned "$watch_pid" && continue
            lock || continue
            if [ "$(read_pid "$TPROXY_PID")" = "$watch_pid" ]; then
                err "$(date) 进程已退出，撤销接管"
                stop_all
            fi
            exit 0
        done
    ) </dev/null >> "$RUNTIME_DIR/watchdog.log" 2>&1 &
}

restart_service()
{
    [ "$(mode)" != disabled ] || { stop_all; return $?; }
    rules_ready || { err "规则文件缺失或无效"; return 1; }
    preflight || return 1
    stop_all || return 1
    if ! setup_clients || ! launch run || ! setup_network; then
        err "启动失败，撤销接管"
        stop_all
        return 1
    fi
    watchdog
    log "透明代理已启动，DNS 监听 $LAN_IP:$DNS_PORT，FakeDNS=$ENABLE_FAKEDNS"
}

restore_rules()
{
    for name in proxy.ip.list proxy.domain.list; do
        if [ -f "$stage/previous.$name" ]; then
            mv -f "$stage/previous.$name" "$RULE_DIR/$name" || return 1
        else
            rm -f "$RULE_DIR/$name" || return 1
        fi
    done
}

update_rules()
{
    # 下载和备份仅涉及两个文件，保留目录内的其他内容。加载失败时恢复旧规则。
    activate="$1"
    if [ -z "$PAC_BASE_URL" ]; then
        rules_ready || { err "请先把两份规则放到 $RULE_DIR 或填写 PAC_BASE_URL"; return 1; }
        if [ "$activate" = 1 ]; then restart_service; else log "本地规则已就绪"; fi
        return $?
    fi
    validate_base_url || { err "请检查 PAC_BASE_URL，需提供 HTTP(S) 根地址"; return 1; }
    stage="$RUNTIME_DIR/download.$$"
    mkdir -p "$RULE_DIR" && mkdir "$stage" || return 1
    if ! fetch_rules; then
        rm -rf "$stage"
        err "下载失败，保留现有规则"
        return 1
    fi
    for name in proxy.ip.list proxy.domain.list; do
        if [ -f "$RULE_DIR/$name" ]; then
            cp "$RULE_DIR/$name" "$stage/previous.$name" || { rm -rf "$stage"; return 1; }
        fi
    done
    if mv -f "$stage/proxy.ip.list" "$PROXY_IP_FILE" &&
       mv -f "$stage/proxy.domain.list" "$PROXY_DOMAIN_FILE" &&
       { [ "$activate" = 0 ] || restart_service; }; then
        rm -rf "$stage"
        log "已更新 $PROXY_IP_FILE 和 $PROXY_DOMAIN_FILE"
        return 0
    fi
    restore_rules || { err "恢复规则失败，请检查 $stage"; return 1; }
    rm -rf "$stage"
    if [ "$activate" = 1 ] && rules_ready && ! running; then
        restart_service || err "旧规则也未能启动"
    fi
    return 1
}

healthy()
{
    running && [ -f "$STATE.net" ] &&
    iptables -t nat -nL "$DNS_CHAIN" >/dev/null 2>&1 &&
    iptables -t mangle -nL "$IPT_CHAIN" >/dev/null 2>&1 &&
    ip rule show | grep -q "^$RULE_PRIORITY:.*fwmark $MARK.*lookup $ROUTE_TABLE" &&
    ip route show table "$ROUTE_TABLE" | grep -q 'local'
}

start_all()
{
    if [ "$(mode)" = disabled ]; then
        log "客户端列表为空，关闭透明代理"
        stop_all
    elif rules_ready; then
        restart_service
    else
        update_rules 1
    fi
}

check_all()
{
    [ "$(mode)" != disabled ] || { stop_all; return $?; }
    if ! check_proxy; then stop_all; return 1; fi
    if healthy; then
        log "本地进程、策略路由、链和 $SERVER_TYPE TCP 端口正常，未验证认证及 DNS 解析"
    else
        start_all
    fi
}

status()
{
    if running; then log "PID $current_pid，内置 DNS 已就绪"; else log "进程未运行或尚未就绪"; fi
    log "配置参数（修改后需 restart）"
    settings && launch preview
    log "客户端模式 $(mode)，日志 $TPROXY_LOG"
    iptables -t mangle -nvL "$IPT_CHAIN" 2>/dev/null || :
    iptables -t nat -nvL "$DNS_CHAIN" 2>/dev/null || :
    for name in "$SET_PROXY_IP" "$SET_PROXY_DOMAIN" "$SET_PROXY_CLIENT"; do
        "$IPSET" list "$name" 2>/dev/null |
            awk -v s="$name" '/^Number of entries:/ {n=$4} /^Members:/ {m=1; next} m && NF {c++}
                END {if(n!="") print s,n; else if(m) print s,c+0}'
    done
}

ACTION="$1"
case "$ACTION" in
    preview) settings && launch preview; exit $? ;;
    status) status; exit $? ;;
    start|restart|stop|update|reload-rules|check)
        lock || exit 1
        mkdir -p "$RUNTIME_DIR" || exit 1 ;;
    *) echo "Usage: $0 {preview|start|stop|restart|update|reload-rules|check|status}"; exit 1 ;;
esac

case "$ACTION" in
    start|restart) start_all ;;
    stop) stop_all ;;
    check) check_all ;;
    update)
        if running; then update_rules 1; else update_rules 0; fi ;;
    reload-rules)
        running || { err "请先启动服务"; exit 1; }
        restart_service ;;
esac
exit $?
