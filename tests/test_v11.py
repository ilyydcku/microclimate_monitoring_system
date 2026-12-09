"""Проверки адресного плана ПР № 11."""
import csv
from ipaddress import IPv4Network

import pytest

from addressing import build_plan, check_hosts, check_plan, considers_local, free_blocks, prefix_for
from experiment_pr11 import assignments, growth_analysis, host_tuples, observations, run, variant


@pytest.mark.parametrize("number", range(41))
def test_all_variants(number):
    parent, demands = variant(number)
    plan = build_plan(parent, demands)
    assert not check_plan(parent, plan)
    assert not check_hosts(plan, host_tuples(assignments(plan)))
    for row in plan:
        assert row["capacity"] >= row["required"]
        assert row["reserve"] == (row["devices"] * 25 + 99) // 100
        assert row["required"] == row["devices"] + row["reserve"] + 1
        assert row["gateway"] == row["first_host"]
    assert sum(b.num_addresses for b in free_blocks(parent, plan)) + sum(
        IPv4Network(r["network"]).num_addresses for r in plan) == 256
    rows = observations(parent, demands, plan)
    expected_count = 26 if number == 0 or (number - 1) % 4 == 0 else 24
    assert len(rows) == expected_count


@pytest.mark.parametrize("number,second", [(0, 11), (17, 57)])
def test_reference_and_variant(number, second, tmp_path):
    parent, demands = variant(number)
    plan, rows = run(number, tmp_path / "results")
    base = f"10.{second}.0."
    assert [r["network"] for r in plan] == [base + x for x in ("0/26", "64/27", "96/28", "112/29")]
    assert [r["required"] for r in plan] == [51, 21, 11, 6]
    assert [r["spare"] for r in plan] == [11, 9, 3, 0]
    assert [str(b) for b in free_blocks(parent, plan)] == [base + "120/29", base + "128/25"]
    assert [r["address"] for r in assignments(plan)] == [base + x for x in ("2", "66", "67", "98", "114")]
    result = {(r["series"], r["metric"]): r["value"] for r in rows}
    assert result["A0", "errors"] == "OK"
    assert result["A1", "errors"] == "OVERLAP:servers:admin|OVERLAP:servers:logs"
    assert result["A2", "errors"] == "CAPACITY:users"
    for code in ("A3", "A4", "A5"):
        assert result[code, "errors"] == "GATEWAY:users"
    assert result["A6", "host_errors"] == "OK"
    assert result["A7", "host_errors"] == "DUPLICATE_ADDRESS:db"
    for code, pair in (("B0", ("1", "1")), ("B1", ("0", "0")), ("B2", ("0", "1"))):
        assert (result[code, "A_sees_B_local"], result[code, "B_sees_A_local"]) == pair
    for code, required, prefix in (("C48", "61", "26"), ("C49", "63", "25"), ("C50", "64", "25")):
        assert result[code, "required"] == required
        assert result[code, "prefix"] == prefix
    assert result["vlsm", "allocated_addresses"] == "120"
    assert result["flsm", "allocated_addresses"] == "256"
    with (tmp_path / "results" / "observations.csv").open(newline="", encoding="utf-8") as source:
        assert list(csv.DictReader(source)) == rows


def test_growth():
    parent, demands = variant(17)
    plan = build_plan(parent, demands)
    sequential, preserved, blocked = growth_analysis(parent, demands, plan)
    assert blocked == ["servers", "admin", "logs"]
    assert [r["network"] for r in sequential] == ["10.57.0.0/25", "10.57.0.128/27", "10.57.0.160/28", "10.57.0.176/29"]
    assert preserved[0]["network"] == "10.57.0.128/25"
    assert preserved[1:] == plan[1:]
    assert not check_plan(parent, preserved)
    assert [str(b) for b in free_blocks(parent, preserved)] == ["10.57.0.0/26", "10.57.0.120/29"]


@pytest.mark.parametrize("required,prefix", [(1, 30), (6, 29), (7, 28), (62, 26), (63, 25)])
def test_prefix(required, prefix):
    assert prefix_for(required) == prefix


@pytest.mark.parametrize("required", [0, -1, True, 3.5])
def test_invalid_requirement(required):
    with pytest.raises(ValueError, match="INVALID_REQUIREMENT"):
        prefix_for(required)


def test_bad_plan_and_hosts():
    parent, demands = variant(17)
    plan = build_plan(parent, demands)
    assert check_hosts(plan, [("client", "users", "10.57.0.1")]) == ["DUPLICATE_ADDRESS:client"]
    assert check_hosts(plan, [("client", "users", "10.57.0.63")]) == ["HOST_ADDRESS:client"]
    assert check_hosts(plan, [("client", "users", "10.57.0.66")]) == ["HOST_ADDRESS:client"]
    assert check_hosts(plan, [("client", "bad", "10.57.0.2")]) == ["UNKNOWN_SEGMENT:client"]
    assert check_plan(parent, [{"segment": "x", "network": "10.58.0.0/26", "gateway": "10.58.0.1", "required": 1}]) == ["OUTSIDE_PARENT:x"]
    assert check_plan(parent, [{"segment": "x", "network": "10.57.0.2/26", "gateway": "10.57.0.1", "required": 1}]) == ["FORMAT:x"]


def test_invalid_parent_and_capacity():
    with pytest.raises(ValueError, match="PARENT_OUTSIDE_RFC1918"):
        build_plan("8.8.8.0/24", {"users": 10})
    with pytest.raises(ValueError, match="PARENT_TOO_SMALL"):
        build_plan("10.57.0.0/29", {"users": 10})
    with pytest.raises(ValueError, match="UNKNOWN_METHOD"):
        build_plan("10.57.0.0/24", {"users": 10}, method="bad")
    with pytest.raises(ValueError, match="INVALID_DEVICE_COUNT"):
        build_plan("10.57.0.0/24", {"users": 0})
    with pytest.raises(ValueError, match="EMPTY_DEMANDS"):
        build_plan("10.57.0.0/24", {})
