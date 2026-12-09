"""Контрольный образец, вариант 17, серии A–C и анализ роста."""
import argparse
import csv
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from addressing import build_plan, check_hosts, check_plan, considers_local, free_blocks, make_row, prefix_for

PROFILES = (
    {"users": 40, "servers": 16, "admin": 8, "logs": 4},
    {"users": 70, "servers": 20, "admin": 10, "logs": 6},
    {"users": 50, "servers": 24, "admin": 12, "logs": 4},
    {"users": 80, "servers": 32, "admin": 12, "logs": 8},
)


def variant(number):
    if type(number) is not int or not 0 <= number <= 40:
        raise ValueError("VARIANT_MUST_BE_0_TO_40")
    return (f"10.{40 + number}.0.0/24", PROFILES[(number - 1) % 4].copy()) if number else ("10.11.0.0/24", PROFILES[0].copy())


def assignments(plan):
    by_name = {r["segment"]: r for r in plan}
    result = []
    for name, segment, offset in (("client", "users", 2), ("app", "servers", 2),
                                  ("db", "servers", 3), ("admin_pc", "admin", 2),
                                  ("collector", "logs", 2)):
        row = by_name[segment]
        net = IPv4Network(row["network"])
        result.append({"name": name, "segment": segment, "address": str(net.network_address + offset),
                       "prefix": net.prefixlen, "gateway": row["gateway"]})
    return result


def host_tuples(nodes):
    return [(row["name"], row["segment"], row["address"]) for row in nodes]


def observations(parent, demands, plan):
    rows = []
    def add(series, metric, value):
        rows.append({"series": series, "metric": metric, "value": str(value)})
    def outcome(errors):
        return "|".join(errors) or "OK"
    cases = [("A0", deepcopy(plan))]
    overlap = deepcopy(plan)
    server = next(r for r in overlap if r["segment"] == "servers")
    server["network"] = str(IPv4Network(server["network"]).supernet())
    cases.append(("A1", overlap))
    for code in ("A2", "A3", "A4", "A5"):
        candidate = deepcopy(plan)
        user = next(r for r in candidate if r["segment"] == "users")
        if code == "A2":
            user["required"] = user["capacity"] + 1
        elif code == "A3":
            user["gateway"] = next(r["gateway"] for r in candidate if r["segment"] == "servers")
        elif code == "A4":
            user["gateway"] = str(IPv4Network(user["network"]).network_address)
        else:
            user["gateway"] = user["broadcast"]
        cases.append((code, candidate))
    for code, candidate in cases:
        add(code, "errors", outcome(check_plan(parent, candidate)))
    hosts = [row for row in host_tuples(assignments(plan)) if row[0] in ("app", "db")]
    add("A6", "host_errors", outcome(check_hosts(plan, hosts)))
    add("A7", "host_errors", outcome(check_hosts(plan, [hosts[0], ("db", "servers", hosts[0][2])])))
    root = IPv4Network(parent)
    a, b = str(root.network_address + 10), str(root.network_address + 70)
    for code, pa, pb in (("B0", 24, 24), ("B1", 26, 26), ("B2", 26, 24)):
        add(code, "A_sees_B_local", int(considers_local(f"{a}/{pa}", b)))
        add(code, "B_sees_A_local", int(considers_local(f"{b}/{pb}", a)))
    for method in ("vlsm", "flsm"):
        try:
            candidate = build_plan(parent, demands, method=method)
        except ValueError as error:
            if str(error) != "PARENT_TOO_SMALL":
                raise
            add(method, "allocation", str(error))
        else:
            allocated = sum(IPv4Network(r["network"]).num_addresses for r in candidate)
            add(method, "allocation", "OK")
            add(method, "allocated_addresses", allocated)
            add(method, "free_addresses", root.num_addresses - allocated)
    for devices in (48, 49, 50):
        required = devices + (devices * 25 + 99) // 100 + 1
        add(f"C{devices}", "required", required)
        add(f"C{devices}", "prefix", prefix_for(required))
    return rows


def growth_analysis(parent, demands, plan):
    grown = demands.copy()
    grown["users"] = 49
    sequential = build_plan(parent, grown)
    user = next(r for r in plan if r["segment"] == "users")
    old_network = IPv4Network(user["network"])
    required = 49 + (49 * 25 + 99) // 100 + 1
    prefix = prefix_for(required)
    others = [r for r in plan if r["segment"] != "users"]
    expanded = old_network.supernet(new_prefix=prefix) if prefix < old_network.prefixlen else old_network
    blocked = [r["segment"] for r in others if expanded.overlaps(IPv4Network(r["network"]))]
    available = [block for block in free_blocks(parent, plan) if block.prefixlen <= prefix]
    preserved = None
    if available:
        new_net = next(available[0].subnets(new_prefix=prefix)) if available[0].prefixlen < prefix else available[0]
        preserved = [make_row("users", 49, 13, required, new_net), *deepcopy(others)]
        assert not check_plan(parent, preserved)
    return sequential, preserved, blocked


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run(number, directory):
    parent, demands = variant(number)
    directory = Path(directory)
    directory.mkdir(exist_ok=False)
    plan = build_plan(parent, demands)
    nodes = assignments(plan)
    assert not check_plan(parent, plan)
    assert not check_hosts(plan, host_tuples(nodes))
    rows = observations(parent, demands, plan)
    write_csv(directory / "address_plan.csv", plan)
    write_csv(directory / "observations.csv", rows)
    write_csv(directory / "hosts.csv", nodes)
    free = free_blocks(parent, plan)
    lines = [f"Parent: {parent}", f"Variant: {number}", f"Observations: {len(rows)}",
             "Plan check: OK", "All five node assignments: OK",
             f"VLSM allocated: {sum(IPv4Network(r['network']).num_addresses for r in plan)}",
             f"Free outside subnets: {sum(b.num_addresses for b in free)}",
             f"Growth reserve: {sum(r['reserve'] for r in plan)}",
             f"Spare usable addresses: {sum(r['spare'] for r in plan)}",
             "Free blocks: " + ", ".join(map(str, free))]
    try:
        equal = build_plan(parent, demands, method="flsm")
    except ValueError as error:
        lines.append(f"FLSM: {error}")
    else:
        write_csv(directory / "flsm_plan.csv", equal)
        lines.append(f"FLSM allocated: {sum(IPv4Network(r['network']).num_addresses for r in equal)}")
    if number == 0 or (number - 1) % 4 == 0:
        sequential, preserved, blocked = growth_analysis(parent, demands, plan)
        assert not check_plan(parent, sequential)
        assert not check_hosts(sequential, host_tuples(assignments(sequential)))
        write_csv(directory / "growth_sequential.csv", sequential)
        lines.append("Growth in place overlaps: " + ", ".join(blocked))
        if preserved:
            assert not check_hosts(preserved, host_tuples(assignments(preserved)))
            write_csv(directory / "growth_preserved.csv", preserved)
            lines.append("Growth with other assignments preserved: " + preserved[0]["network"])
        lines.append("Growth sequential free: " + ", ".join(map(str, free_blocks(parent, sequential))))
    (directory / "protocol.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return plan, rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("number", type=int, nargs="?", default=0)
    parser.add_argument("directory", nargs="?")
    args = parser.parse_args()
    run(args.number, args.directory or f"pr11_results_{args.number:02d}")
