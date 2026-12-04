"""Comprehensive automated tests for PrivateBrowserManager.proxy_parser (Nebula v1.1.0)."""

from __future__ import annotations

import base64
import json

import pytest

from PrivateBrowserManager.proxy_parser import (
    MIHOMO_ONLY_PROTOCOLS,
    SUPPORTED_PROTOCOLS,
    XRAY_PROTOCOLS,
    ParsedProxyNode,
    ProxyParseError,
    build_manual_node,
    parse_clash_yaml,
    parse_proxy_content,
    parse_proxy_uri,
    parse_subscription_userinfo,
)

UUID_1 = "11111111-2222-4333-8444-555555555551"
UUID_2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _b64(text: str, *, urlsafe: bool = False, strip_pad: bool = False) -> str:
    raw = text.encode("utf-8")
    enc = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
    out = enc.decode("ascii")
    return out.rstrip("=") if strip_pad else out


def _extra(node: ParsedProxyNode) -> dict:
    return json.loads(node.extra_json)


# ----------------------------------------------------------------------
# 1. Protocol catalog sanity
# ----------------------------------------------------------------------


def test_supported_protocols_catalog_covers_all_14_protocols() -> None:
    assert len(SUPPORTED_PROTOCOLS) == 14
    codes = {item["code"] for item in SUPPORTED_PROTOCOLS}
    assert codes == (XRAY_PROTOCOLS | MIHOMO_ONLY_PROTOCOLS)
    assert len(XRAY_PROTOCOLS) == 8
    assert len(MIHOMO_ONLY_PROTOCOLS) == 6


# ----------------------------------------------------------------------
# 2. VLESS variants (Reality, TLS, WS, gRPC, XHTTP/SplitHTTP, HTTPUpgrade, Vision)
# ----------------------------------------------------------------------


def test_parse_vless_reality_vision() -> None:
    uri = (
        f"vless://{UUID_1}@us-reality.example.com:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality"
        "&sni=www.microsoft.com&fp=chrome&pbk=AbCdEf123456_publicKey"
        "&sid=1a2b3c4d&spx=%2Fapi&type=tcp#US%20Reality%20Vision"
    )
    node = parse_proxy_uri(uri)
    assert node.protocol == "vless"
    assert node.name == "US Reality Vision"
    assert node.host == "us-reality.example.com"
    assert node.port == 443
    assert node.uuid == UUID_1
    assert node.flow == "xtls-rprx-vision"
    assert node.security == "reality"
    assert node.network == "tcp"
    assert node.sni == "www.microsoft.com"
    assert node.public_key == "AbCdEf123456_publicKey"
    assert node.short_id == "1a2b3c4d"
    assert node.spider_x == "/api"
    assert node.fingerprint == "chrome"


def test_parse_vless_tls_ws_grpc_xhttp_httpupgrade() -> None:
    # WS + TLS
    ws_uri = (
        f"vless://{UUID_1}@ws.example.com:443"
        "?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com"
        "&sni=cdn.example.com&alpn=h2,http/1.1&allowInsecure=1#VLESS-WS"
    )
    ws_node = parse_proxy_uri(ws_uri)
    ws_extra = _extra(ws_node)
    assert ws_node.network == "ws"
    assert ws_node.security == "tls"
    assert ws_node.flow == ""
    assert ws_extra["ws_path"] == "/ws?ed=2048"
    assert ws_extra["ws_host"] == "cdn.example.com"
    assert ws_extra["alpn"] == ["h2", "http/1.1"]
    assert ws_extra["allow_insecure"] is True

    # gRPC + TLS
    grpc_uri = (
        f"vless://{UUID_1}@grpc.example.com:443"
        "?security=tls&type=grpc&serviceName=myGrpcSvc&mode=multi"
        "&authority=auth.example.com&sni=grpc.example.com#VLESS-gRPC"
    )
    grpc_node = parse_proxy_uri(grpc_uri)
    grpc_extra = _extra(grpc_node)
    assert grpc_node.network == "grpc"
    assert grpc_extra["grpc_service_name"] == "myGrpcSvc"
    assert grpc_extra["grpc_mode"] == "multi"
    assert grpc_extra["grpc_authority"] == "auth.example.com"

    # XHTTP (and splithttp alias normalized to xhttp)
    xhttp_uri = (
        f"vless://{UUID_1}@xh.example.com:443"
        "?security=tls&type=splithttp&path=%2Fsplit&host=xh.example.com&mode=packet-up#VLESS-XHTTP"
    )
    xh_node = parse_proxy_uri(xhttp_uri)
    xh_extra = _extra(xh_node)
    assert xh_node.network == "xhttp"
    assert xh_extra["xhttp_path"] == "/split"
    assert xh_extra["xhttp_host"] == "xh.example.com"
    assert xh_extra["xhttp_mode"] == "packet-up"

    # HTTPUpgrade
    hu_uri = (
        f"vless://{UUID_1}@hu.example.com:443"
        "?security=tls&type=httpupgrade&path=%2Fupgrade&host=hu.example.com#VLESS-HU"
    )
    hu_node = parse_proxy_uri(hu_uri)
    hu_extra = _extra(hu_node)
    assert hu_node.network == "httpupgrade"
    assert hu_extra["httpupgrade_path"] == "/upgrade"
    assert hu_extra["httpupgrade_host"] == "hu.example.com"


# ----------------------------------------------------------------------
# 3. VMess (Base64 JSON & modern URI)
# ----------------------------------------------------------------------


def test_parse_vmess_base64_json_and_modern_uri() -> None:
    vmess_payload = {
        "v": "2",
        "ps": "JP-VMess-WS",
        "add": "jp-vmess.example.com",
        "port": "443",
        "id": UUID_1,
        "aid": "0",
        "scy": "aes-128-gcm",
        "net": "ws",
        "type": "none",
        "host": "cdn-jp.example.com",
        "path": "/vmess-ws",
        "tls": "tls",
        "sni": "cdn-jp.example.com",
        "fp": "firefox",
        "alpn": "http/1.1",
    }
    b64_uri = "vmess://" + _b64(json.dumps(vmess_payload))
    node = parse_proxy_uri(b64_uri)
    extra = _extra(node)
    assert node.protocol == "vmess"
    assert node.name == "JP-VMess-WS"
    assert node.host == "jp-vmess.example.com"
    assert node.port == 443
    assert node.uuid == UUID_1
    assert node.network == "ws"
    assert node.security == "tls"
    assert node.sni == "cdn-jp.example.com"
    assert node.fingerprint == "firefox"
    assert extra["cipher"] == "aes-128-gcm"
    assert extra["ws_path"] == "/vmess-ws"
    assert extra["ws_host"] == "cdn-jp.example.com"
    assert extra["alpn"] == ["http/1.1"]

    # Modern URI format with cipher:uuid@host:port
    modern_uri = (
        f"vmess://chacha20-poly1305:{UUID_2}@sg-vmess.example.com:8443"
        "?type=grpc&security=tls&serviceName=vmessGrpc&sni=sg-vmess.example.com&aid=1#SG-VMess-Modern"
    )
    m_node = parse_proxy_uri(modern_uri)
    m_extra = _extra(m_node)
    assert m_node.protocol == "vmess"
    assert m_node.name == "SG-VMess-Modern"
    assert m_node.uuid == UUID_2
    assert m_node.port == 8443
    assert m_node.network == "grpc"
    assert m_node.security == "tls"
    assert m_extra["cipher"] == "chacha20-poly1305"
    assert m_extra["alter_id"] == 1
    assert m_extra["grpc_service_name"] == "vmessGrpc"


# ----------------------------------------------------------------------
# 4. Trojan (TLS / WS / gRPC)
# ----------------------------------------------------------------------


def test_parse_trojan_tls_ws_grpc() -> None:
    tls_node = parse_proxy_uri("trojan://secret%40pass@tr1.example.com:443?fp=safari#Trojan-TLS")
    assert tls_node.protocol == "trojan"
    assert tls_node.name == "Trojan-TLS"
    assert tls_node.uuid == ""
    assert tls_node.security == "tls"
    assert tls_node.network == "tcp"
    assert tls_node.sni == "tr1.example.com"
    assert tls_node.fingerprint == "safari"
    assert _extra(tls_node)["password"] == "secret@pass"

    ws_node = parse_proxy_uri(
        "trojan://trpass2@tr2.example.com:443?type=ws&path=%2Ftr-ws&host=ws.tr2.example.com&sni=ws.tr2.example.com#Trojan-WS"
    )
    assert ws_node.network == "ws"
    assert _extra(ws_node)["ws_path"] == "/tr-ws"
    assert _extra(ws_node)["ws_host"] == "ws.tr2.example.com"

    grpc_node = parse_proxy_uri(
        "trojan://trpass3@tr3.example.com:443?type=grpc&serviceName=trGrpc&sni=tr3.example.com#Trojan-gRPC"
    )
    assert grpc_node.network == "grpc"
    assert _extra(grpc_node)["grpc_service_name"] == "trGrpc"


# ----------------------------------------------------------------------
# 5. Shadowsocks (SIP002, Legacy Base64, SS-2022, Plugin)
# ----------------------------------------------------------------------


def test_parse_shadowsocks_sip002_legacy_ss2022_and_plugin() -> None:
    # SIP002
    sip_ui = _b64("aes-256-gcm:MySecretPass123", urlsafe=True, strip_pad=True)
    sip_node = parse_proxy_uri(f"ss://{sip_ui}@ss1.example.com:8388#SS-SIP002")
    assert sip_node.protocol == "shadowsocks"
    assert sip_node.name == "SS-SIP002"
    assert sip_node.host == "ss1.example.com"
    assert sip_node.port == 8388
    assert sip_node.uuid == ""
    assert _extra(sip_node) == {"method": "aes-256-gcm", "password": "MySecretPass123"}

    # Legacy full Base64
    legacy_b64 = _b64("chacha20-ietf-poly1305:LegacyPass@ss2.example.com:9000")
    legacy_node = parse_proxy_uri(f"ss://{legacy_b64}#SS-Legacy")
    assert legacy_node.protocol == "shadowsocks"
    assert legacy_node.host == "ss2.example.com"
    assert legacy_node.port == 9000
    assert _extra(legacy_node)["method"] == "chacha20-ietf-poly1305"
    assert _extra(legacy_node)["password"] == "LegacyPass"

    # SS-2022 (2022-blake3-aes-128-gcm)
    ss2022_key = base64.b64encode(bytes(range(16))).decode("ascii")
    ss2022_ui = _b64(f"2022-blake3-aes-128-gcm:{ss2022_key}", urlsafe=True, strip_pad=True)
    ss2022_node = parse_proxy_uri(f"ss://{ss2022_ui}@ss2022.example.com:10443#SS-2022")
    assert ss2022_node.protocol == "shadowsocks"
    assert _extra(ss2022_node)["method"] == "2022-blake3-aes-128-gcm"
    assert _extra(ss2022_node)["password"] == ss2022_key

    # Plugin query parameter
    plugin_uri = (
        f"ss://{sip_ui}@ss-plug.example.com:443/"
        "?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Plugin"
    )
    plug_node = parse_proxy_uri(plugin_uri)
    plug_extra = _extra(plug_node)
    assert plug_extra["plugin"] == "obfs-local"
    assert plug_extra["plugin_opts"] == {"obfs": "http", "obfs-host": "cdn.example.com"}


# ----------------------------------------------------------------------
# 6. Hysteria2, WireGuard, SOCKS5, HTTP/HTTPS
# ----------------------------------------------------------------------


def test_parse_hysteria2_schemes_obfs_and_mport() -> None:
    hy2_uri = (
        "hy2://hy2pass@hy2.example.com:443"
        "?sni=hy2.example.com&obfs=salamander&obfs-password=salPass"
        "&mport=20000-30000&hop-interval=30&upmbps=100&downmbps=500&insecure=1#HY2-Node"
    )
    node = parse_proxy_uri(hy2_uri)
    extra = _extra(node)
    assert node.protocol == "hysteria2"
    assert node.name == "HY2-Node"
    assert node.network == "hysteria"
    assert node.security == "tls"
    assert node.sni == "hy2.example.com"
    assert extra["password"] == "hy2pass"
    assert extra["obfs"] == "salamander"
    assert extra["obfs_password"] == "salPass"
    assert extra["port_hopping"] == "20000-30000"
    assert extra["hop_interval"] == 30
    assert extra["up_mbps"] == 100
    assert extra["down_mbps"] == 500
    assert extra["allow_insecure"] is True

    # hysteria2:// scheme alias
    node2 = parse_proxy_uri("hysteria2://pw2@hy2b.example.com:8443?sni=hy2b.example.com#HY2-Long")
    assert node2.protocol == "hysteria2"
    assert _extra(node2)["password"] == "pw2"


def test_parse_wireguard_uri_and_wg_alias() -> None:
    priv = base64.b64encode(bytes(range(1, 33))).decode("ascii")
    pub = base64.b64encode(bytes(range(33, 65))).decode("ascii")
    psk = base64.b64encode(bytes(range(65, 97))).decode("ascii")
    uri = (
        f"wireguard://{priv}@wg.example.com:51820"
        f"?publickey={pub}&presharedkey={psk}&address=10.66.0.2/32,fd42:42::2/128"
        "&mtu=1280&reserved=12,34,56#WG-US"
    )
    node = parse_proxy_uri(uri)
    extra = _extra(node)
    assert node.protocol == "wireguard"
    assert node.name == "WG-US"
    assert node.host == "wg.example.com"
    assert node.port == 51820
    assert node.network == "udp"
    assert node.security == "none"
    assert node.public_key == pub
    assert extra["private_key"] == priv
    assert extra["public_key"] == pub
    assert extra["preshared_key"] == psk
    assert extra["address"] == ["10.66.0.2/32", "fd42:42::2/128"]
    assert extra["mtu"] == 1280
    assert extra["reserved"] == [12, 34, 56]

    # wg:// scheme alias with Base64-encoded 3-byte reserved
    res_b64 = base64.b64encode(bytes([7, 8, 9])).decode("ascii")
    wg_node = parse_proxy_uri(f"wg://{priv}@wg2.example.com:51820?publickey={pub}&reserved={res_b64}")
    assert wg_node.protocol == "wireguard"
    assert _extra(wg_node)["reserved"] == [7, 8, 9]


def test_parse_socks5_uri_base64_and_shorthands() -> None:
    n1 = parse_proxy_uri("socks5://alice:p%40ss@198.51.100.2:1080#Res-SOCKS5")
    assert n1.protocol == "socks5"
    assert n1.name == "Res-SOCKS5"
    assert n1.host == "198.51.100.2"
    assert n1.port == 1080
    assert _extra(n1) == {"username": "alice", "password": "p@ss"}

    # v2rayN socks://base64(user:pass)@host:port
    b64_cred = _b64("bob:secret99")
    n2 = parse_proxy_uri(f"socks://{b64_cred}@198.51.100.3:1081#V2N-SOCKS")
    assert n2.protocol == "socks5"
    assert n2.host == "198.51.100.3"
    assert n2.port == 1081
    assert _extra(n2) == {"username": "bob", "password": "secret99"}

    # Legacy shorthand ip:port:user:pass
    n3 = parse_proxy_uri("203.0.113.10:10800:res_user:res_pass#ISP-US-01")
    assert n3.protocol == "socks5"
    assert n3.name == "ISP-US-01"
    assert n3.host == "203.0.113.10"
    assert n3.port == 10800
    assert _extra(n3) == {"username": "res_user", "password": "res_pass"}
    assert n3.raw_uri.startswith("socks5://res_user:res_pass@203.0.113.10:10800")

    # Shorthand user:pass@ip:port and plain ip:port
    n4 = parse_proxy_uri("u1:p1@203.0.113.11:1082")
    assert n4.protocol == "socks5"
    assert _extra(n4) == {"username": "u1", "password": "p1"}

    n5 = parse_proxy_uri("203.0.113.12:1083")
    assert n5.protocol == "socks5"
    assert _extra(n5) == {}


def test_parse_http_and_https_uri() -> None:
    http_node = parse_proxy_uri("http://huser:hpass@proxy.example.com:8080#HTTP-Corp")
    assert http_node.protocol == "http"
    assert http_node.name == "HTTP-Corp"
    assert http_node.host == "proxy.example.com"
    assert http_node.port == 8080
    assert http_node.security == "none"
    assert _extra(http_node) == {"username": "huser", "password": "hpass"}

    https_node = parse_proxy_uri(
        "https://secure.example.com:8443?sni=edge.example.com&insecure=1#HTTPS-Edge"
    )
    assert https_node.protocol == "http"
    assert https_node.name == "HTTPS-Edge"
    assert https_node.port == 8443
    assert https_node.security == "tls"
    assert https_node.sni == "edge.example.com"
    assert _extra(https_node)["tls"] is True
    assert _extra(https_node)["allow_insecure"] is True


# ----------------------------------------------------------------------
# 7. Mihomo-only URI protocols (TUIC, AnyTLS, Hysteria v1, SSR, SSH)
# ----------------------------------------------------------------------


def test_parse_tuic_anytls_hysteria1_ssr_and_ssh() -> None:
    # TUIC
    tuic_uri = (
        f"tuic://{UUID_1}:tuicPass@tuic.example.com:443"
        "?congestion_control=bbr&udp_relay_mode=native&sni=tuic.example.com&alpn=h3&reduce_rtt=1#TUIC-JP"
    )
    tuic = parse_proxy_uri(tuic_uri)
    tuic_extra = _extra(tuic)
    assert tuic.protocol == "tuic"
    assert tuic.uuid == UUID_1
    assert tuic.sni == "tuic.example.com"
    assert tuic.network == "udp"
    assert tuic.security == "tls"
    assert tuic_extra["password"] == "tuicPass"
    assert tuic_extra["congestion_control"] == "bbr"
    assert tuic_extra["udp_relay_mode"] == "native"
    assert tuic_extra["alpn"] == ["h3"]
    assert tuic_extra["reduce_rtt"] is True

    # AnyTLS
    anytls_uri = (
        "anytls://anyPass@anytls.example.com:443"
        "?sni=any.example.com&fp=firefox&alpn=h2,http/1.1"
        "&idle-session-check-interval=30&idle-session-timeout=60&min-idle-session=2#AnyTLS-SG"
    )
    anytls = parse_proxy_uri(anytls_uri)
    any_extra = _extra(anytls)
    assert anytls.protocol == "anytls"
    assert anytls.sni == "any.example.com"
    assert anytls.fingerprint == "firefox"
    assert any_extra["password"] == "anyPass"
    assert any_extra["idle_session_check_interval"] == 30
    assert any_extra["idle_session_timeout"] == 60
    assert any_extra["min_idle_session"] == 2

    # Hysteria v1
    hy1_uri = (
        "hysteria://hy1.example.com:443"
        "?auth=hy1secret&upmbps=50&downmbps=200&protocol=udp&peer=hy1.example.com&obfsParam=obfsSecret#HY1-HK"
    )
    hy1 = parse_proxy_uri(hy1_uri)
    hy1_extra = _extra(hy1)
    assert hy1.protocol == "hysteria"
    assert hy1.sni == "hy1.example.com"
    assert hy1_extra["auth_str"] == "hy1secret"
    assert hy1_extra["up_mbps"] == 50
    assert hy1_extra["down_mbps"] == 200
    assert hy1_extra["protocol"] == "udp"
    assert hy1_extra["obfs"] == "obfsSecret"

    # SSR
    ssr_pw = _b64("ssrPass", urlsafe=True, strip_pad=True)
    ssr_remarks = _b64("SSR-Tokyo", urlsafe=True, strip_pad=True)
    ssr_obfsparam = _b64("cloudflare.com", urlsafe=True, strip_pad=True)
    ssr_protoparam = _b64("1234:abcd", urlsafe=True, strip_pad=True)
    ssr_raw = (
        f"ssr.example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{ssr_pw}"
        f"/?obfsparam={ssr_obfsparam}&protoparam={ssr_protoparam}&remarks={ssr_remarks}"
    )
    ssr = parse_proxy_uri("ssr://" + _b64(ssr_raw, urlsafe=True, strip_pad=True))
    ssr_extra = _extra(ssr)
    assert ssr.protocol == "ssr"
    assert ssr.name == "SSR-Tokyo"
    assert ssr.host == "ssr.example.com"
    assert ssr.port == 8388
    assert ssr_extra["method"] == "aes-256-cfb"
    assert ssr_extra["password"] == "ssrPass"
    assert ssr_extra["ssr_protocol"] == "auth_aes128_md5"
    assert ssr_extra["ssr_protocol_param"] == "1234:abcd"
    assert ssr_extra["obfs"] == "tls1.2_ticket_auth"
    assert ssr_extra["obfs_param"] == "cloudflare.com"

    # SSH
    ssh = parse_proxy_uri("ssh://ops:sshPass@bastion.example.com:2222#SSH-Bastion")
    assert ssh.protocol == "ssh"
    assert ssh.name == "SSH-Bastion"
    assert ssh.host == "bastion.example.com"
    assert ssh.port == 2222
    assert _extra(ssh) == {"username": "ops", "password": "sshPass"}

    # SSH default port 22
    ssh_default = parse_proxy_uri("ssh://root@ssh-default.example.com")
    assert ssh_default.port == 22


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "   ",
        "ftp://example.com:21",
        "vless://not-a-uuid@example.com:443",
        "trojan://@example.com:443",
        "anytls://example.com:443",
        "ssh://@example.com:22",
        "wireguard://privkey@example.com:51820",
        "not-a-valid-proxy-line",
    ],
)
def test_parse_proxy_uri_rejects_invalid_inputs(bad_uri: str) -> None:
    with pytest.raises(ProxyParseError):
        parse_proxy_uri(bad_uri)


# ----------------------------------------------------------------------
# 8. Clash / Mihomo YAML parser (all mixed protocols including snell)
# ----------------------------------------------------------------------


CLASH_YAML_SAMPLE = f"""
port: 7890
proxies:
  - name: "Clash-Snell"
    type: snell
    server: snell.example.com
    port: 443
    psk: snell-psk-secret
    version: 4
    obfs-opts:
      mode: tls
      host: bing.com
  - name: "Clash-VLESS"
    type: vless
    server: vless.example.com
    port: 443
    uuid: {UUID_1}
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: REALITY_PBK_XYZ
      short-id: a1b2c3d4
  - name: "Clash-VMess"
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: {UUID_2}
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts:
      path: /vm
      headers:
        Host: vm.example.com
  - name: "Clash-Trojan"
    type: trojan
    server: trojan.example.com
    port: 443
    password: tr-password
    sni: trojan.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: tr-svc
  - name: "Clash-SS"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ss-password
    plugin: obfs
    plugin-opts:
      mode: tls
      host: cdn.example.com
  - name: "Clash-HY2"
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: hy2-password
    sni: hy2.example.com
    obfs: salamander
    obfs-password: sal-secret
    ports: 30000-40000
  - name: "Clash-TUIC"
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: {UUID_1}
    password: tuic-password
    congestion-controller: bbr
    udp-relay-mode: native
    sni: tuic.example.com
  - name: "Clash-AnyTLS"
    type: anytls
    server: anytls.example.com
    port: 443
    password: anytls-password
    sni: anytls.example.com
  - name: "Clash-HY1"
    type: hysteria
    server: hy1.example.com
    port: 443
    auth-str: hy1-auth
    up: 50
    down: 200
    sni: hy1.example.com
  - name: "Clash-SSR"
    type: ssr
    server: ssr.example.com
    port: 8388
    cipher: aes-256-cfb
    password: ssr-password
    protocol: origin
    obfs: plain
  - name: "Clash-WG"
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.2
    ipv6: fd00::2
    private-key: WG_PRIV_KEY_BASE64
    public-key: WG_PUB_KEY_BASE64
    mtu: 1280
    reserved: [1, 2, 3]
  - name: "Clash-SOCKS5"
    type: socks5
    server: 198.51.100.50
    port: 1080
    username: s5u
    password: s5p
  - name: "Clash-HTTP"
    type: http
    server: 198.51.100.51
    port: 8443
    username: hu
    password: hp
    tls: true
    sni: http.example.com
  - name: "Clash-SSH"
    type: ssh
    server: ssh.example.com
    port: 22
    username: sshu
    password: sshp
  - name: "Broken-Node"
    type: unknown_proto
    server: bad.example.com
    port: 443
"""


def test_parse_clash_yaml_all_protocols_and_partial_error() -> None:
    nodes, errors = parse_clash_yaml(CLASH_YAML_SAMPLE)
    assert len(nodes) == 14
    assert len(errors) == 1
    assert errors[0]["raw"] == "Broken-Node"

    by_proto = {n.protocol: n for n in nodes}
    assert set(by_proto.keys()) == (XRAY_PROTOCOLS | MIHOMO_ONLY_PROTOCOLS)

    snell = by_proto["snell"]
    assert snell.name == "Clash-Snell"
    assert _extra(snell)["psk"] == "snell-psk-secret"
    assert _extra(snell)["version"] == 4
    assert _extra(snell)["obfs_mode"] == "tls"
    assert _extra(snell)["obfs_host"] == "bing.com"
    assert snell.raw_uri.startswith("snell://")

    wg = by_proto["wireguard"]
    assert _extra(wg)["address"] == ["10.0.0.2/32", "fd00::2/128"]
    assert _extra(wg)["reserved"] == [1, 2, 3]

    http_node = by_proto["http"]
    assert http_node.security == "tls"
    assert _extra(http_node)["tls"] is True
    assert http_node.raw_uri.startswith("https://")


# ----------------------------------------------------------------------
# 9. parse_proxy_content auto-detection
# ----------------------------------------------------------------------


def test_parse_proxy_content_auto_detection_all_formats() -> None:
    # 1. clash_yaml
    c_nodes, c_errs, c_fmt = parse_proxy_content(CLASH_YAML_SAMPLE)
    assert c_fmt == "clash_yaml"
    assert len(c_nodes) == 14
    assert len(c_errs) == 1

    # 2. base64_uri_list
    uri_blob = "\n".join(
        [
            f"vless://{UUID_1}@a.example.com:443?security=reality&pbk=K1&sni=s.com#A",
            "trojan://tpw@b.example.com:443#B",
            "hy2://hpw@c.example.com:443?sni=c.example.com#C",
        ]
    )
    b64_nodes, b64_errs, b64_fmt = parse_proxy_content(_b64(uri_blob))
    assert b64_fmt == "base64_uri_list"
    assert len(b64_nodes) == 3
    assert b64_errs == []
    assert [n.protocol for n in b64_nodes] == ["vless", "trojan", "hysteria2"]

    # 3a. json_list — SIP008
    sip008 = {
        "version": 1,
        "servers": [
            {
                "id": "ss-1",
                "remarks": "SIP008-HK",
                "server": "hk.example.com",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "sip008password",
            }
        ],
    }
    j1_nodes, j1_errs, j1_fmt = parse_proxy_content(json.dumps(sip008))
    assert j1_fmt == "json_list"
    assert j1_errs == []
    assert len(j1_nodes) == 1
    assert j1_nodes[0].protocol == "shadowsocks"
    assert j1_nodes[0].name == "SIP008-HK"

    # 3b. json_list — sing-box outbounds (ignores direct/block)
    singbox = {
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {
                "type": "vless",
                "tag": "SB-VLESS",
                "server": "sb1.example.com",
                "server_port": 443,
                "uuid": UUID_1,
                "tls": {
                    "enabled": True,
                    "server_name": "www.microsoft.com",
                    "reality": {"enabled": True, "public_key": "SB_PBK", "short_id": "1122"},
                },
            },
            {
                "type": "tuic",
                "tag": "SB-TUIC",
                "server": "sb2.example.com",
                "server_port": 443,
                "uuid": UUID_2,
                "password": "sb-tuic-pass",
                "congestion_control": "bbr",
                "udp_relay_mode": "native",
                "tls": {"enabled": True, "server_name": "sb2.example.com"},
            },
        ]
    }
    j2_nodes, j2_errs, j2_fmt = parse_proxy_content(json.dumps(singbox))
    assert j2_fmt == "json_list"
    assert j2_errs == []
    assert [n.name for n in j2_nodes] == ["SB-VLESS", "SB-TUIC"]
    assert [n.protocol for n in j2_nodes] == ["vless", "tuic"]

    # 4. uri_list with UTF-8 BOM, comments, blank lines, and mixed valid/invalid lines
    bom_text = (
        "\ufeff# Header comment\n"
        "\n"
        f"vless://{UUID_1}@ok1.example.com:443?security=reality&pbk=K&sni=a.com#OK1\n"
        "badproto://invalid.example.com:123\n"
        "198.51.100.9:1080:u:p#OK-S5\n"
        "vless://bad-uuid@ok2.example.com:443#BAD2\n"
    )
    u_nodes, u_errs, u_fmt = parse_proxy_content(bom_text)
    assert u_fmt == "uri_list"
    assert [n.name for n in u_nodes] == ["OK1", "OK-S5"]
    assert len(u_errs) == 2
    assert [e["line"] for e in u_errs] == [4, 6]

    # 5. empty
    for empty_val in ("", "   \n\t  ", "\ufeff"):
        e_nodes, e_errs, e_fmt = parse_proxy_content(empty_val)
        assert (e_nodes, e_errs, e_fmt) == ([], [], "empty")


# ----------------------------------------------------------------------
# 10. build_manual_node & parse_subscription_userinfo
# ----------------------------------------------------------------------


def test_build_manual_node_for_key_protocols() -> None:
    s5 = build_manual_node(
        {
            "protocol": "socks5",
            "name": "Manual-S5",
            "host": "198.51.100.20",
            "port": 1080,
            "username": "u1",
            "password": "p1",
        }
    )
    assert s5.protocol == "socks5"
    assert s5.uuid == ""
    assert _extra(s5) == {"username": "u1", "password": "p1"}
    assert s5.raw_uri.startswith("socks5://u1:p1@198.51.100.20:1080")

    https_node = build_manual_node(
        {
            "protocol": "http",
            "name": "Manual-HTTPS",
            "host": "proxy.example.com",
            "port": 8443,
            "username": "hu",
            "password": "hp",
            "tls": True,
            "sni": "sni.example.com",
        }
    )
    assert https_node.protocol == "http"
    assert https_node.security == "tls"
    assert https_node.sni == "sni.example.com"
    assert _extra(https_node)["tls"] is True
    assert https_node.raw_uri.startswith("https://hu:hp@proxy.example.com:8443")

    ss = build_manual_node(
        {
            "protocol": "shadowsocks",
            "name": "Manual-SS",
            "host": "ss.example.com",
            "port": 8388,
            "method": "aes-256-gcm",
            "password": "ss-pw",
        }
    )
    assert ss.protocol == "shadowsocks"
    assert _extra(ss) == {"method": "aes-256-gcm", "password": "ss-pw"}
    assert ss.raw_uri.startswith("ss://")

    vless = build_manual_node(
        {
            "protocol": "vless",
            "name": "Manual-VLESS",
            "host": "vl.example.com",
            "port": 443,
            "uuid": UUID_1,
            "sni": "www.microsoft.com",
            "public_key": "REALITY_PBK",
            "short_id": "abcd",
        }
    )
    assert vless.protocol == "vless"
    assert vless.security == "reality"
    assert vless.flow == "xtls-rprx-vision"
    assert vless.raw_uri.startswith(f"vless://{UUID_1}@vl.example.com:443")

    hy2 = build_manual_node(
        {
            "protocol": "hy2",
            "name": "Manual-HY2",
            "host": "hy2.example.com",
            "port": 443,
            "password": "hy2-secret",
            "sni": "hy2.example.com",
            "obfs": "salamander",
            "obfs_password": "sal",
            "port_hopping": "20000-20100",
        }
    )
    assert hy2.protocol == "hysteria2"
    assert hy2.network == "hysteria"
    assert _extra(hy2)["obfs"] == "salamander"
    assert _extra(hy2)["port_hopping"] == "20000-20100"
    assert hy2.raw_uri.startswith("hy2://")

    tuic = build_manual_node(
        {
            "protocol": "tuic",
            "name": "Manual-TUIC",
            "host": "tuic.example.com",
            "port": 443,
            "uuid": UUID_2,
            "password": "tuic-pw",
            "congestion_control": "cubic",
            "udp_relay_mode": "quic",
            "sni": "tuic.example.com",
        }
    )
    assert tuic.protocol == "tuic"
    assert tuic.uuid == UUID_2
    assert _extra(tuic)["congestion_control"] == "cubic"
    assert _extra(tuic)["udp_relay_mode"] == "quic"

    wg = build_manual_node(
        {
            "protocol": "wireguard",
            "name": "Manual-WG",
            "host": "wg.example.com",
            "port": 51820,
            "private_key": "PRIV_KEY",
            "public_key": "PUB_KEY",
            "address": "10.0.0.5/32,fd00::5/128",
            "mtu": 1360,
            "reserved": "4,5,6",
        }
    )
    assert wg.protocol == "wireguard"
    assert wg.public_key == "PUB_KEY"
    assert _extra(wg)["address"] == ["10.0.0.5/32", "fd00::5/128"]
    assert _extra(wg)["mtu"] == 1360
    assert _extra(wg)["reserved"] == [4, 5, 6]


def test_parse_subscription_userinfo() -> None:
    parsed = parse_subscription_userinfo(
        "upload=100; download=200; total=1000; expire=1800000000"
    )
    assert parsed == {
        "upload_bytes": 100,
        "download_bytes": 200,
        "total_bytes": 1000,
        "expire_timestamp": 1800000000,
    }

    empty = parse_subscription_userinfo(None)
    assert empty == {
        "upload_bytes": None,
        "download_bytes": None,
        "total_bytes": None,
        "expire_timestamp": None,
    }

    partial = parse_subscription_userinfo("Upload=50.5; TOTAL=500; ignored=foo")
    assert partial == {
        "upload_bytes": 50,
        "download_bytes": None,
        "total_bytes": 500,
        "expire_timestamp": None,
    }
