import ipaddress
import os
import re

import dns.exception
import dns.resolver

DEFAULT_SCOPES = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
MAX_HOSTS = 256
MAX_PORTS = 256
COMMON_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,2375,3306,3389,5432,5900,6379,8000,8080,8443,9200,27017"
DEEP_PORTS = COMMON_PORTS + ",20,69,88,123,389,464,512-514,548,554,631,636,873,1080,1194,1723,1883,2082-2083,2376,3000,3128,3268-3269,4369,5000,5671-5672,5985-5986,6443,6514,6667,7474,8008,8081-8090,8888,9000,9090,9300,9418,10000,11211,15672"
PROFILES = {"quick", "standard", "deep", "dns"}
HOSTNAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def configured_scopes():
    networks = [ipaddress.IPv4Network(value.strip(), strict=True)
                for value in os.getenv("RECONX_SCOPES", DEFAULT_SCOPES).split(",")]
    if any(net.prefixlen < 8 for net in networks):
        raise ValueError("Configured scopes must be /8 or narrower.")
    return networks


def normalize_target(value):
    value = value.strip().lower().removesuffix(".")
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except ValueError:
        if not HOSTNAME.fullmatch(value) or value.rsplit(".", 1)[1].isdigit():
            raise ValueError("Enter an IPv4 address, a canonical IPv4 CIDR, or a fully qualified hostname.") from None
        return value
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def network_for(value):
    try:
        return ipaddress.IPv4Network(value, strict=True)
    except ValueError:
        return None


def resolver():
    client = dns.resolver.Resolver()
    client.lifetime = 2.0
    client.timeout = 1.0
    return client


def resolve_scope(address, restrictions=None, approved=None):
    configured = configured_scopes() if approved is None else approved
    allowed = [ipaddress.IPv4Network(value) for value in restrictions] if restrictions is not None else configured
    network = network_for(address)
    if network is not None:
        destinations = [network]
    else:
        try:
            answers = resolver().resolve(address, "A", search=False)
            destinations = sorted({ipaddress.IPv4Network(answer.address) for answer in answers})
        except dns.exception.DNSException:
            raise ValueError("The hostname has no reachable IPv4 DNS answer.") from None
    if not destinations or sum(net.num_addresses for net in destinations) > MAX_HOSTS:
        raise ValueError(f"A target may contain at most {MAX_HOSTS} IPv4 addresses.")
    prohibited = [ipaddress.IPv4Network(value) for value in ("0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3")]
    for net in destinations:
        if (any(net.overlaps(blocked) for blocked in prohibited)
                or not any(net.subnet_of(scope) for scope in configured)
                or not any(net.subnet_of(scope) for scope in allowed)):
            raise ValueError("At least one destination is outside the approved IPv4 scope.")
        if net.prefixlen < 32 and not any(net.subnet_of(ipaddress.IPv4Network(scope))
                                         for scope in DEFAULT_SCOPES.split(",") if not scope.startswith("127.")):
            raise ValueError("CIDR targets must be within a private IPv4 network.")
    return [str(net.network_address) if net.prefixlen == 32 else str(net) for net in destinations]


def port_selection(value):
    ports = set()
    for item in value.split(","):
        match = re.fullmatch(r"\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*", item)
        if not match:
            raise ValueError("Use TCP ports or ranges separated by commas.")
        start, end = int(match[1]), int(match[2] or match[1])
        if not 1 <= start <= end <= 65535 or end - start >= MAX_PORTS:
            raise ValueError("Port range exceeds the approved bounds.")
        ports.update(range(start, end + 1))
        if len(ports) > MAX_PORTS:
            raise ValueError(f"Select at most {MAX_PORTS} unique TCP ports.")
    return ",".join(map(str, sorted(ports)))

