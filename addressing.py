"""Расчет и проверка IPv4-подсетей (ПР № 11)."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from itertools import combinations

PRIVATE_BLOCKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def prefix_for(required):
    if type(required) is not int or required < 1:
        raise ValueError("INVALID_REQUIREMENT")
    for host_bits in range(2, 33):
        if 2 ** host_bits - 2 >= required:
            return 32 - host_bits
    raise ValueError("ADDRESS_SPACE_EXCEEDED")


def build_plan(parent, demands, growth_percent=25, method="vlsm"):
    root = IPv4Network(parent, strict=True)
    if not any(root.subnet_of(block) for block in PRIVATE_BLOCKS):
        raise ValueError("PARENT_OUTSIDE_RFC1918")
    if method not in {"vlsm", "flsm"}:
        raise ValueError("UNKNOWN_METHOD")
    if type(growth_percent) is not int or growth_percent < 0:
        raise ValueError("INVALID_GROWTH")
    requests = []
    for name, devices in demands.items():
        if type(devices) is not int or devices < 1:
            raise ValueError("INVALID_DEVICE_COUNT")
        reserve = (devices * growth_percent + 99) // 100
        required = devices + reserve + 1
        requests.append((name, devices, reserve, required, prefix_for(required)))
    if not requests:
        raise ValueError("EMPTY_DEMANDS")
    common = min(row[4] for row in requests)
    cursor = int(root.network_address)
    plan = []
    for name, devices, reserve, required, prefix in sorted(requests, key=lambda row: row[4]):
        if method == "flsm":
            prefix = common
        size = 2 ** (32 - prefix)
        start = ((cursor + size - 1) // size) * size
        if start + size - 1 > int(root.broadcast_address):
            raise ValueError("PARENT_TOO_SMALL")
        network = IPv4Network((start, prefix))
        plan.append(make_row(name, devices, reserve, required, network))
        cursor = int(network.broadcast_address) + 1
    return plan


def make_row(name, devices, reserve, required, network):
    network = IPv4Network(network)
    capacity = network.num_addresses - 2
    base = network.network_address
    return {
        "segment": name, "devices": devices, "reserve": reserve, "required": required,
        "network": str(network), "netmask": str(network.netmask),
        "broadcast": str(network.broadcast_address), "first_host": str(base + 1),
        "last_host": str(network.broadcast_address - 1), "gateway": str(base + 1),
        "first_device": str(base + 2), "last_planned_device": str(base + required),
        "capacity": capacity, "spare": capacity - required,
    }


def check_plan(parent, plan):
    root = IPv4Network(parent, strict=True)
    errors = []
    networks = []
    for row in plan:
        name = row["segment"]
        try:
            network = IPv4Network(row["network"], strict=True)
            gateway = IPv4Address(row["gateway"])
        except (ValueError, TypeError):
            errors.append(f"FORMAT:{name}")
            continue
        if network.prefixlen > 30:
            errors.append(f"UNSUPPORTED_LAN_PREFIX:{name}")
            continue
        if not network.subnet_of(root):
            errors.append(f"OUTSIDE_PARENT:{name}")
        if type(row["required"]) is not int or not 1 <= row["required"] <= network.num_addresses - 2:
            errors.append(f"CAPACITY:{name}")
        if not network.network_address < gateway < network.broadcast_address:
            errors.append(f"GATEWAY:{name}")
        networks.append((name, network))
    for left, right in combinations(networks, 2):
        if left[1].overlaps(right[1]):
            errors.append(f"OVERLAP:{left[0]}:{right[0]}")
    return errors


def considers_local(source, destination):
    return IPv4Address(destination) in IPv4Interface(source).network


def check_hosts(plan, hosts):
    segments = {row["segment"]: IPv4Network(row["network"]) for row in plan}
    used = {IPv4Address(row["gateway"]) for row in plan}
    errors = []
    for name, segment, value in hosts:
        if segment not in segments:
            errors.append(f"UNKNOWN_SEGMENT:{name}")
            continue
        try:
            address = IPv4Address(value)
        except (ValueError, TypeError):
            errors.append(f"HOST_ADDRESS:{name}")
            continue
        network = segments[segment]
        if not network.network_address < address < network.broadcast_address:
            errors.append(f"HOST_ADDRESS:{name}")
        if address in used:
            errors.append(f"DUPLICATE_ADDRESS:{name}")
        used.add(address)
    return errors


def free_blocks(parent, plan):
    remaining = [IPv4Network(parent)]
    for row in plan:
        occupied = IPv4Network(row["network"])
        next_blocks = []
        for block in remaining:
            if occupied.subnet_of(block):
                next_blocks.extend(block.address_exclude(occupied))
            elif not block.overlaps(occupied):
                next_blocks.append(block)
            else:
                raise ValueError("INVALID_PLAN")
        remaining = next_blocks
    return sorted(remaining, key=lambda block: int(block.network_address))
