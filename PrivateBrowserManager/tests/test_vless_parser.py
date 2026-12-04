"""Automated tests for PrivateBrowserManager.vless_parser."""

from __future__ import annotations

import pytest

from PrivateBrowserManager.vless_parser import (
    ParsedVlessNode,
    VlessParseError,
    parse_vless_batch,
    parse_vless_uri,
)

SAMPLE_UUID = "11111111-2222-3333-4444-555555555555"
SAMPLE_UUID_2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def test_parse_valid_vless_reality_uri() -> None:
    uri = (
        f"vless://{SAMPLE_UUID}@us1.example.com:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality"
        "&sni=www.microsoft.com&fp=chrome&pbk=AbCdEf123456_publicKey"
        "&sid=1a2b3c4d&spx=%2F&type=tcp#US-LA-01"
    )
    node = parse_vless_uri(uri)

    assert isinstance(node, ParsedVlessNode)
    assert node.protocol == "vless"
    assert node.name == "US-LA-01"
    assert node.raw_uri == uri
    assert node.host == "us1.example.com"
    assert node.port == 443
    assert node.uuid == SAMPLE_UUID
    assert node.flow == "xtls-rprx-vision"
    assert node.sni == "www.microsoft.com"
    assert node.public_key == "AbCdEf123456_publicKey"
    assert node.short_id == "1a2b3c4d"
    assert node.spider_x == "/"
    assert node.fingerprint == "chrome"
    assert node.network == "tcp"
    assert node.security == "reality"


def test_parse_defaults_applied_when_optional_params_omitted() -> None:
    uri = f"vless://{SAMPLE_UUID}@198.51.100.10:8443?pbk=PUBKEY&sni=cdn.example.net"
    node = parse_vless_uri(uri)

    assert node.name == "198.51.100.10:8443"
    assert node.security == "reality"
    assert node.network == "tcp"
    assert node.flow == "xtls-rprx-vision"
    assert node.spider_x == "/"
    assert node.fingerprint == "chrome"
    assert node.short_id == ""


def test_parse_ipv6_bracketed_host() -> None:
    uri = (
        f"vless://{SAMPLE_UUID}@[2001:db8:85a3::8a2e:370:7334]:443"
        "?security=reality&sni=example.org&pbk=KEY123&sid=abcd&type=tcp"
    )
    node = parse_vless_uri(uri)

    assert node.host == "2001:db8:85a3::8a2e:370:7334"
    assert node.port == 443
    assert node.name == "[2001:db8:85a3::8a2e:370:7334]:443"


def test_parse_url_encoded_name_and_spx_preserves_plus() -> None:
    uri = (
        f"vless://{SAMPLE_UUID}@jp.example.com:443"
        "?security=reality&sni=www.apple.com&pbk=A+B+C%2FD=="
        "&sid=01ab&spx=%2Fapi%2Fv1+plus%2Findex&fp=chrome#Tokyo%20Node+01%20%E4%B8%9C%E4%BA%AC"
    )
    node = parse_vless_uri(uri)

    assert node.name == "Tokyo Node+01 东京"
    assert node.spider_x == "/api/v1+plus/index"
    assert node.public_key == "A+B+C/D=="


def test_parse_batch_ignores_blank_and_comments_and_reports_exact_line_numbers() -> None:
    batch_text = "\n".join(
        [
            "",
            "# Leading comment line",
            f"vless://{SAMPLE_UUID}@n1.example.com:443?security=reality&pbk=K1&sni=a.com#Node-1",
            "   ",
            "vmess://not-a-vless-link",
            "   # Indented comment",
            f"vless://not-a-valid-uuid@n2.example.com:443#Bad-UUID",
            f"vless://{SAMPLE_UUID_2}@[2001:db8::1]:8443?security=reality&pbk=K2&sni=b.com#Node-2",
            f"vless://{SAMPLE_UUID}@n3.example.com:70000#Bad-Port",
        ]
    )

    nodes, errors = parse_vless_batch(batch_text)

    assert len(nodes) == 2
    assert [n.name for n in nodes] == ["Node-1", "Node-2"]
    assert nodes[1].host == "2001:db8::1"

    assert len(errors) == 3
    assert [e["line"] for e in errors] == [5, 7, 9]
    assert errors[0]["raw"] == "vmess://not-a-vless-link"
    assert "vless" in errors[0]["error"].lower() or "协议" in errors[0]["error"]
    assert "Bad-UUID" in errors[1]["raw"]
    assert "Bad-Port" in errors[2]["raw"]


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "   ",
        "http://example.com:443",
        f"trojan://{SAMPLE_UUID}@example.com:443",
        f"vmess://{SAMPLE_UUID}@example.com:443",
        f"vless://invalid-uuid-123@example.com:443",
        f"vless://@example.com:443",
        "vless://example.com:443",
        f"vless://{SAMPLE_UUID}@example.com:0",
        f"vless://{SAMPLE_UUID}@example.com:65536",
        f"vless://{SAMPLE_UUID}@example.com:abc",
        f"vless://{SAMPLE_UUID}@example.com",
        f"vless://{SAMPLE_UUID}@:443",
        f"vless://{SAMPLE_UUID}@[not:an:ipv6:addr]:443",
    ],
)
def test_parse_invalid_uris_raise_vless_parse_error(bad_uri: str) -> None:
    with pytest.raises(VlessParseError):
        parse_vless_uri(bad_uri)


def test_parse_non_string_raises_vless_parse_error() -> None:
    with pytest.raises(VlessParseError):
        parse_vless_uri(None)  # type: ignore[arg-type]


def test_parse_single_uri_strips_utf8_bom() -> None:
    uri = (
        f"\ufeffvless://{SAMPLE_UUID}@jp1.example.com:443"
        "?security=reality&sni=www.microsoft.com&pbk=KEY_BOM&sid=aabb&type=tcp#JP-BOM-01"
    )
    node = parse_vless_uri(uri)

    assert node.protocol == "vless"
    assert node.name == "JP-BOM-01"
    assert node.host == "jp1.example.com"
    assert node.port == 443
    assert node.uuid == SAMPLE_UUID
    assert not node.raw_uri.startswith("\ufeff")


def test_parse_batch_strips_utf8_bom_on_first_and_subsequent_lines() -> None:
    batch_text = "\n".join(
        [
            f"\ufeffvless://{SAMPLE_UUID}@us1.example.com:443?security=reality&pbk=K1&sni=a.com#BOM-First",
            "\ufeff# BOM-prefixed comment line",
            f"\ufeffvless://{SAMPLE_UUID_2}@jp2.example.com:443?security=reality&pbk=K2&sni=b.com#BOM-Second",
        ]
    )
    nodes, errors = parse_vless_batch(batch_text)

    assert errors == []
    assert len(nodes) == 2
    assert [n.name for n in nodes] == ["BOM-First", "BOM-Second"]
    assert all(not n.raw_uri.startswith("\ufeff") for n in nodes)
