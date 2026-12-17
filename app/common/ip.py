import ipaddress
from typing import Optional

_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
)]
_V6 = [ipaddress.ip_network(n) for n in ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32")]


def ip_version(value: str) -> int:
    """Like Node's net.isIP: 4, 6 or 0. IPv6 zone ids (fe80::1%eth0) are accepted."""
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return 0


def normalize_ip(ip: str) -> str:
    """Canonical form so the same address always compares equal (IPv4-mapped IPv6 becomes dotted IPv4)."""
    if ip_version(ip) != 6 or "%" in ip:
        return ip
    addr = ipaddress.IPv6Address(ip)
    if addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return addr.compressed


def is_reserved_ip(ip: str) -> bool:
    """True for private, loopback, documentation and other non-routable ranges."""
    try:
        addr: Optional[ipaddress._BaseAddress] = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:  # type: ignore[union-attr]
        addr = addr.ipv4_mapped  # type: ignore[union-attr]
    nets = _V4 if addr.version == 4 else _V6
    return any(addr in net for net in nets)  # type: ignore[operator]
