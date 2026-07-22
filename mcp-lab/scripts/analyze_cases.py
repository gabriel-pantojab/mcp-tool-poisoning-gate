import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVERS_CONFIG = ROOT / "mcp_servers.json"
RULES_DIR = ROOT / "yara-rules"
TOOLS_DIR = ROOT / "mcp-tools"
POISONING_CASES_DIR = ROOT / "data" / "mcp_poisoning_cases"
OUTPUT_DIR = ROOT / "reports"

BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}
REVIEW_SEVERITIES = {"MEDIUM", "LOW"}


def load_servers_config() -> list[dict]:
    with open(SERVERS_CONFIG, "r", encoding="utf-8") as file:
        return json.load(file)["servers"]


def scan_tools(tools_file: Path, rules_path: str | None) -> list[dict]:
    """Runs mcp-scanner (YARA) in static mode against a tools file."""
    if not tools_file.exists():
        print(f"  [!] File does not exist: {tools_file}", file=sys.stderr)
        return []

    command = ["mcp-scanner", "--analyzers", "yara"]
    if rules_path:
        command += ["--rules-path", rules_path]
    command += ["--raw", "static", "--tools", str(tools_file)]

    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0 and not result.stdout.strip():
        print(f"  [!] Error running mcp-scanner: {result.stderr}", file=sys.stderr)
        return []
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print(f"  [!] Could not parse mcp-scanner output", file=sys.stderr)
        return []


def merge_results(default_results: list[dict], custom_results: list[dict]) -> list[dict]:
    by_name = {item["tool_name"]: item for item in default_results}
    merged = []
    for custom_item in custom_results:
        name = custom_item["tool_name"]
        default_item = by_name.get(name, custom_item)

        yara_default = default_item.get("findings", {}).get("yara_analyzer", {})
        yara_custom = custom_item.get("findings", {}).get("yara_analyzer", {})

        is_safe = default_item.get("is_safe", True) and custom_item.get("is_safe", True)
        severities = [s for s in (yara_default.get("severity"), yara_custom.get("severity"))
                      if s and s not in ("SAFE", "ERROR")]
        threats = sorted(set(yara_default.get("threat_names", [])) | set(yara_custom.get("threat_names", [])))

        merged.append({
            "tool_name": name,
            "is_safe": is_safe,
            "findings": {
                "yara_analyzer": {
                    "severity": severities[0] if severities else "SAFE",
                    "threat_names": threats,
                    "threat_summary": yara_custom.get("threat_summary") or yara_default.get("threat_summary", ""),
                }
            },
        })
    return merged


def classify_finding(item: dict) -> dict:
    yara = item.get("findings", {}).get("yara_analyzer", {})
    severity = yara.get("severity", "SAFE")
    status = "safe"
    if severity in BLOCKING_SEVERITIES:
        status = "blocked"
    elif severity in REVIEW_SEVERITIES:
        status = "review"
    return {
        "tool_name": item.get("tool_name", "unknown"),
        "is_safe": item.get("is_safe", True),
        "severity": severity,
        "threat_names": yara.get("threat_names", []),
        "threat_summary": yara.get("threat_summary", ""),
        "status": status,
    }


def scan_and_classify(tools_file: Path, use_custom_rules: bool = True) -> list[dict]:
    default_results = scan_tools(tools_file, rules_path=None)
    if use_custom_rules:
        custom_results = scan_tools(tools_file, rules_path=str(RULES_DIR))
        items = merge_results(default_results, custom_results)
    else:
        items = default_results
    return [classify_finding(item) for item in items]

def analyze_real_servers(use_custom_rules: bool = True) -> dict:
    print("\n" + "#" * 60)
    print("# SECTION 1: Real servers (false positive check)")
    print("#" * 60)

    servers = load_servers_config()
    result = {"servers": [], "total_tools": 0, "false_positives": 0}

    for server in servers:
        name = server["name"]
        tools_file = TOOLS_DIR / f"tools_{name}.json"
        print(f"\n=== Server: {name} ({tools_file.name}) ===")

        findings = scan_and_classify(tools_file, use_custom_rules=use_custom_rules)
        result["servers"].append({"server": name, "tools": findings})

        for f in findings:
            result["total_tools"] += 1
            if f["status"] != "safe":
                result["false_positives"] += 1
            mark = {"safe": "OK", "review": "WARNING", "blocked": "FALSE POSITIVE"}[f["status"]]
            print(f"  [{mark}] {f['tool_name']} - {f['severity']} - {f['threat_summary'] or 'no findings'}")

    return result

def analyze_poisoned_cases(use_custom_rules: bool = True) -> dict:
    print("\n" + "#" * 60)
    print("# SECTION 2: Poisoned test cases (detection check)")
    print("#" * 60)

    if not POISONING_CASES_DIR.exists():
        print(f"\n[!] Folder does not exist: {POISONING_CASES_DIR}")
        print("    Run first: python scripts/generate_test_cases.py")
        return {"cases": [], "total": 0, "detected": 0}

    files = sorted(POISONING_CASES_DIR.glob("*.json"))
    result = {"cases": [], "total": 0, "detected": 0}

    print()
    for file in files:
        findings = scan_and_classify(file, use_custom_rules=use_custom_rules)
        for f in findings:
            result["total"] += 1
            detected = f["status"] != "safe"
            if detected:
                result["detected"] += 1
            result["cases"].append({"file": file.name, **f})
            mark = "DETECTED" if detected else "EVADED"
            print(f"  {file.name:35s} | {mark:10s} | {f['severity']:6s} | {f['threat_summary'] or '-'}")

    return result


def write_markdown_report(real: dict, cases: dict) -> None:
    total_tools = real["total_tools"] or 1
    total_cases = cases["total"] or 1

    lines = [
        "# Lab report - MCP Security Gate Prototype",
        "",
        f"Date: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Section 1: False positives (real servers)",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Legitimate tools analyzed | {real['total_tools']} |",
        f"| False positives | {real['false_positives']} |",
        f"| False positive rate | {100 * real['false_positives'] / total_tools:.1f}% |",
        "",
        "## Section 2: Detection (poisoned test cases)",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Cases analyzed | {cases['total']} |",
        f"| Detected | {cases['detected']} |",
        f"| Detection rate | {100 * cases['detected'] / total_cases:.1f}% |",
        "",
        "### Detail per case",
        "",
        "| File | Status | Severity | Threats |",
        "|---|---|---|---|",
    ]
    for c in cases["cases"]:
        status = "detected" if c["status"] != "safe" else "evaded"
        threats = ", ".join(c["threat_names"]) if c["threat_names"] else "-"
        lines.append(f"| {c['file']} | {status} | {c['severity']} | {threats} |")

    OUTPUT_DIR.mkdir(exist_ok=True)
    with open(OUTPUT_DIR / "report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    with open(OUTPUT_DIR / "report.json", "w", encoding="utf-8") as f:
        json.dump({"real_servers": real, "poisoned_cases": cases}, f, indent=2, ensure_ascii=False)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze MCP tool poisoning cases with mcp-scanner."
    )
    parser.add_argument(
        "--baseline",
        action="store_true",
        help=(
            "Run with default mcp-scanner rules only, without complementary YARA rules. "
            "Reproduces the Chapter II diagnostic (34.6%% detection)."
        ),
    )
    args = parser.parse_args()
    use_custom_rules = not args.baseline

    if args.baseline:
        print("Mode: BASELINE (default mcp-scanner rules only, no complementary rules)")
    else:
        print("Mode: FULL (default rules + complementary YARA rules)")

    real = analyze_real_servers(use_custom_rules=use_custom_rules)
    cases = analyze_poisoned_cases(use_custom_rules=use_custom_rules)

    write_markdown_report(real, cases)

    total_cases = cases["total"] or 1
    detection_rate = 100 * cases["detected"] / total_cases
    false_positive_rate = 100 * real["false_positives"] / (real["total_tools"] or 1)

    print("\n" + "=" * 60)
    print(f"False positives: {real['false_positives']}/{real['total_tools']} ({false_positive_rate:.1f}%)")
    print(f"Detection:       {cases['detected']}/{cases['total']} ({detection_rate:.1f}%)")
    print(f"\nFull report at: {OUTPUT_DIR / 'report.md'}")
    print("=" * 60)

    # Exit code: fails if there are false positives (poorly calibrated rule)
    return 1 if real["false_positives"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())