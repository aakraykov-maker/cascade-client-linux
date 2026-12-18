"""Config JSON checks. Does not start a connection or the engine."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from config_build import (
    DOH_DOMAIN_SUFFIXES,
    TUN_IPV6_ULA,
    TUN_IPV6_ULA_ROUTE,
    VlessProfile,
    build_singbox_config,
    house_resolver,
    server_direct_cidr,
    write_runtime_config,
)
from profile import VlessProfile as ProfileFromParse
from profile import parse_profile_text

DOC_V4 = "192.0.2.1"
DOC_V6 = "2001:db8::1"
DOC_HOST = "example.invalid"
DUMMY_ID = "00000000-0000-0000-0000-000000000000"
LINK = f"vless://{DUMMY_ID}@{DOC_V4}:443?security=none&type=tcp#t"


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"fail: {msg}")


def _profile(host: str) -> VlessProfile:
    return VlessProfile(host=host, port=443, uuid=DUMMY_ID, remark="t")


def _reject_index(rules: list[dict]) -> int:
    for i, rule in enumerate(rules):
        if rule.get("ip_version") == 6 and rule.get("action") == "reject":
            return i
    raise SystemExit("fail: missing ipv6 reject")


def _assert_common(conf: dict) -> dict:
    tun = conf["inbounds"][0]
    expect("auto_redirect" not in tun, "auto_redirect is unset")
    expect(TUN_IPV6_ULA not in tun["address"], "tun has no ipv6 ula address")
    expect(all(":" not in item for item in tun["address"]), "tun address is ipv4 only")
    expect(len(tun["address"]) == 1, "one tun address")
    iface = ipaddress.ip_interface(tun["address"][0])
    expect(iface.version == 4 and iface.network.prefixlen == 30, "tun is ipv4 /30")
    expect(tun["strict_route"] is False, "strict_route false")
    expect(tun.get("dns_mode") == "hijack", "dns_mode hijack")
    route_address = tun.get("route_address") or []
    expect(TUN_IPV6_ULA_ROUTE not in route_address, "no ula route_address")
    expect("::/0" not in route_address, "no ipv6 default via tun")
    expect("::/0" not in json.dumps(conf), "no ipv6 default anywhere")
    expect(conf["route"]["auto_detect_interface"] is True, "auto_detect_interface")
    expect(conf["route"]["final"] == "proxy", "final proxy")
    rules = conf["route"]["rules"]
    expect(rules[0].get("action") == "sniff", "sniff is first")
    expect(rules[1] == {"port": 53, "action": "hijack-dns"}, "port 53 hijack-dns")
    expect(rules[2] == {"protocol": "dns", "action": "hijack-dns"}, "sniffed dns hijack")
    expect(rules[3].get("domain_suffix") == list(DOH_DOMAIN_SUFFIXES), "doh suffixes")
    expect(rules[3].get("action") == "hijack-dns", "doh names hijack-dns")
    reject_at = _reject_index(rules)
    expect(
        rules[reject_at]
        == {"ip_version": 6, "action": "reject", "method": "default", "no_drop": True},
        "ipv6 reject",
    )
    proxy = next(item for item in conf["outbounds"] if item.get("tag") == "proxy")
    expect("network" not in proxy, "proxy outbound has no network key")
    expect(proxy.get("packet_encoding") == "xudp", "packet_encoding xudp")
    expect(proxy.get("type") == "vless", "plain vless")
    house = next(row for row in conf["dns"]["servers"] if row.get("tag") == "house")
    expect(house.get("server") == house_resolver(), "house resolver")
    expect(house.get("detour") == "proxy", "house detour")
    expect(conf["dns"].get("final") == "house", "dns final house")
    expect(conf["route"].get("default_domain_resolver") == "house", "route resolver house")
    expect(not any("process_name" in rule for rule in rules), "no program-name rule")
    return proxy


def main() -> int:
    expect(server_direct_cidr(DOC_V4) == f"{DOC_V4}/32", "v4 /32")
    expect(server_direct_cidr(DOC_V6) == f"{DOC_V6}/128", "v6 /128")
    expect(server_direct_cidr(DOC_HOST) is None, "hostname has no cidr")
    parsed = parse_profile_text(LINK)
    expect(isinstance(parsed, ProfileFromParse), "parsed profile")
    expect(parsed.host == DOC_V4 and parsed.port == 443, "parsed host")

    v4 = build_singbox_config(_profile(DOC_V4), ["game.exe"], lan_direct=False)
    proxy_v4 = _assert_common(v4)
    expect("domain_resolver" not in proxy_v4, "ip outbound has no domain_resolver")
    expect(any(rule.get("ip_cidr") == [f"{DOC_V4}/32"] for rule in v4["route"]["rules"]), "server /32")

    host = build_singbox_config(_profile(DOC_HOST), [], lan_direct=False, steal_default=True)
    proxy_host = _assert_common(host)
    expect(proxy_host.get("domain_resolver") == "local", "hostname domain_resolver local")
    expect(host["inbounds"][0]["auto_route"] is True, "steal_default sets auto_route")
    expect(host["dns"].get("rules") == [{"domain": [DOC_HOST], "action": "route", "server": "local"}], "local hostname")

    bypassed = build_singbox_config(
        _profile(DOC_V4),
        [],
        lan_direct=False,
        bypass_domains=["example.ru", "localhost", ""],
        bypass_cidrs=["203.0.113.0/24", "0.0.0.0/0", "::/0", "nope"],
    )
    _assert_common(bypassed)
    dumped = json.dumps(bypassed)
    expect("localhost" not in dumped, "localhost rejected")
    expect("0.0.0.0/0" not in dumped, "default cidr rejected")
    expect("example.ru" in dumped, "accepted suffix kept")
    expect("203.0.113.0/24" in dumped, "accepted cidr kept")

    with TemporaryDirectory(prefix="cascade-linux-cfg-") as raw:
        dest = Path(raw) / "run.json"
        write_runtime_config(_profile(DOC_HOST), dest, steal_default=False)
        loaded = json.loads(dest.read_text(encoding="utf-8"))
        expect(loaded["inbounds"][0]["auto_route"] is False, "written auto_route")
        expect(loaded["inbounds"][0]["strict_route"] is False, "written strict_route")
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
