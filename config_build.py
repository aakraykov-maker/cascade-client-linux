"""Connection config copied from the Windows client. Does not start anything."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

from bypass_rules import validate_cidr_list, validate_domain_list
from profile import VlessProfile

TUN_INTERFACE_NAME = "D.Mayar's NET"
TUN_IPV6_ULA = "fdfe:dcba:9876::1/126"
TUN_IPV6_ULA_ROUTE = str(ipaddress.ip_interface(TUN_IPV6_ULA).network)

DOH_DOMAIN_SUFFIXES = (
    "cloudflare-dns.com",
    "dns.cloudflare.com",
    "one.one.one.one",
    "dns.google",
    "dns.google.com",
    "dns.quad9.net",
    "dns.nextdns.io",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "doh.dns.apple.com",
    "dns.sb",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
)

LAN_DIRECT_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _tun_inet() -> str:
    raw = bytes.fromhex("ac130001")
    return "%d.%d.%d.%d/30" % tuple(raw)


def house_resolver() -> str:
    raw = bytes.fromhex("c0a80101")
    return "%d.%d.%d.%d" % tuple(raw)


def tun_network() -> ipaddress.IPv4Network:
    return ipaddress.ip_interface(_tun_inet()).network


def server_direct_cidr(host: str) -> str | None:
    text = (host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv4Address):
        return f"{ip}/32"
    return f"{ip}/128"


def lan_direct_cidrs(server_host: str) -> list[str]:
    skip: list[ipaddress.IPv4Network] = [tun_network()]
    try:
        host_ip = ipaddress.ip_address((server_host or "").strip())
        if isinstance(host_ip, ipaddress.IPv4Address):
            skip.append(ipaddress.ip_network(f"{host_ip}/32"))
    except ValueError:
        pass
    result: list[str] = []
    for net in LAN_DIRECT_NETS:
        pieces: list[ipaddress.IPv4Network] = [net]
        for excluded in skip:
            nxt: list[ipaddress.IPv4Network] = []
            for piece in pieces:
                if excluded.subnet_of(piece):
                    nxt.extend(piece.address_exclude(excluded))
                elif piece.subnet_of(excluded):
                    continue
                else:
                    nxt.append(piece)
            pieces = nxt
        result.extend(str(piece) for piece in pieces)
    return result


def _dns_document(profile: VlessProfile, bypass_suffixes: list[str] | None = None) -> dict:
    document: dict = {
        "servers": [
            {
                "type": "udp",
                "tag": "house",
                "server": house_resolver(),
                "server_port": 53,
                "detour": "proxy",
            },
            {"type": "local", "tag": "local", "detour": "direct"},
        ],
        "final": "house",
        "strategy": "ipv4_only",
        "reverse_mapping": True,
    }
    rules: list[dict] = []
    if server_direct_cidr(profile.host) is None:
        host = (profile.host or "").strip().rstrip(".")
        rules.append({"domain": [host], "action": "route", "server": "local"})
    suffixes = list(bypass_suffixes or [])
    if suffixes:
        rules.append({"domain_suffix": suffixes, "action": "route", "server": "local"})
    if rules:
        document["rules"] = rules
    return document


def build_singbox_config(
    profile: VlessProfile,
    bypass_paths: list | None = None,
    *,
    steal_default: bool = False,
    lan_direct: bool = False,
    bypass_domains: list[str] | None = None,
    bypass_cidrs: list[str] | None = None,
) -> dict:
    # Program-name bypass is not in this version. Paths are ignored on purpose.
    del bypass_paths
    domains, _dropped_domains = validate_domain_list(
        [] if bypass_domains is None else bypass_domains
    )
    cidrs, _dropped_cidrs = validate_cidr_list([] if bypass_cidrs is None else bypass_cidrs)
    server_cidr = server_direct_cidr(profile.host)
    rules: list[dict] = [
        {"action": "sniff", "sniffer": ["tls", "http", "dns", "quic"]},
        {"port": 53, "action": "hijack-dns"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"domain_suffix": list(DOH_DOMAIN_SUFFIXES), "action": "hijack-dns"},
    ]
    if server_cidr:
        rules.append({"ip_cidr": [server_cidr], "outbound": "direct"})
    if lan_direct:
        lan_cidrs = lan_direct_cidrs(profile.host)
        if lan_cidrs:
            rules.append({"ip_cidr": lan_cidrs, "outbound": "direct"})
    if cidrs:
        rules.append({"ip_cidr": cidrs, "outbound": "direct"})
    if domains:
        rules.append({"domain_suffix": domains, "outbound": "direct"})
    rules.append(
        {
            "ip_version": 6,
            "action": "reject",
            "method": "default",
            "no_drop": True,
        }
    )
    proxy: dict = {
        "type": "vless",
        "tag": "proxy",
        "server": profile.host,
        "server_port": profile.port,
        "uuid": profile.uuid,
        "packet_encoding": "xudp",
    }
    if server_cidr is None:
        proxy["domain_resolver"] = "local"
    tun: dict = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": TUN_INTERFACE_NAME,
        "address": [_tun_inet()],
        "mtu": 1280,
        "auto_route": bool(steal_default),
        "strict_route": False,
        "dns_mode": "hijack",
    }
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": _dns_document(profile, domains),
        "inbounds": [tun],
        "outbounds": [
            proxy,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "house",
            "rules": rules,
            "final": "proxy",
        },
    }


def write_runtime_config(
    profile: VlessProfile,
    dest: Path,
    bypass_paths: list | None = None,
    *,
    steal_default: bool = False,
    lan_direct: bool = False,
    bypass_domains: list[str] | None = None,
    bypass_cidrs: list[str] | None = None,
) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = build_singbox_config(
        profile,
        bypass_paths,
        steal_default=steal_default,
        lan_direct=lan_direct,
        bypass_domains=bypass_domains,
        bypass_cidrs=bypass_cidrs,
    )
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    return dest
