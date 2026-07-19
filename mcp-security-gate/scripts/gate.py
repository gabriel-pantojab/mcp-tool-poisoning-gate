import asyncio
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extract_tools import extract_tools

ROOT = Path(__file__).resolve().parent.parent
SERVERS_CONFIG = ROOT / "mcp_servers.json"
RULES_DIR = ROOT / "yara-rules"
OUTPUT_DIR = ROOT / "reports"

# Threshold: any severity in this set blocks the pipeline
BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}
# Severities that don't block but are flagged for manual review
REVIEW_SEVERITIES = {"MEDIUM", "LOW"}


def load_servers_config() -> list[dict]:
    with open(SERVERS_CONFIG, "r", encoding="utf-8") as f:
        return json.load(f)["servers"]


def scan_tools(tools_file: Path, rules_path: str | None) -> list[dict]:
    """Runs mcp-scanner (YARA) in static mode against a tools file."""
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
    return {
        "tool_name": item.get("tool_name", "unknown"),
        "is_safe": item.get("is_safe", True),
        "severity": yara.get("severity", "SAFE"),
        "threat_names": yara.get("threat_names", []),
        "threat_summary": yara.get("threat_summary", ""),
    }


def main() -> int:
    OUTPUT_DIR.mkdir(exist_ok=True)
    servers = load_servers_config()

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scanned_servers": [],
        "summary": {"safe": 0, "review": 0, "blocked": 0},
    }

    has_blocked = False
    has_review = False

    for server in servers:
        name = server["name"]
        print(f"\n=== Scanning server: {name} ===")

        tools_file = OUTPUT_DIR / f"tools_{name}.json"
        try:
            asyncio.run(extract_tools(
                command=server["command"],
                args=server.get("args", []),
                output_filename=tools_file,
            ))
        except Exception as e:
            print(f"  [!] Could not connect to server '{name}': {e}", file=sys.stderr)
            continue

        default_results = scan_tools(tools_file, rules_path=None)
        custom_results = scan_tools(tools_file, rules_path=str(RULES_DIR))
        raw_results = merge_results(default_results, custom_results)

        server_entry = {"server": name, "tools": []}
        for item in raw_results:
            finding = classify_finding(item)
            server_entry["tools"].append(finding)

            severity = finding["severity"]
            status = "safe"
            if severity in BLOCKING_SEVERITIES:
                status = "blocked"
                has_blocked = True
            elif severity in REVIEW_SEVERITIES:
                status = "review"
                has_review = True

            finding["status"] = status
            report["summary"][status] += 1

            mark = {"safe": "OK", "review": "WARNING", "blocked": "BLOCKED"}[status]
            print(f"  [{mark}] {finding['tool_name']} - {severity} - {finding['threat_summary'] or 'no findings'}")

        report["scanned_servers"].append(server_entry)

    with open(OUTPUT_DIR / "report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    write_markdown_report(report)

    print("\n" + "=" * 50)
    print(f"Summary: {report['summary']['safe']} safe, "
          f"{report['summary']['review']} require review, "
          f"{report['summary']['blocked']} blocked")

    if has_blocked:
        print("\n[RESULT] BLOCKED - high severity tools were found.")
        print("Check reports/report.md for details.")
        return 1
    elif has_review:
        print("\n[RESULT] APPROVED WITH WARNING - there are medium/low severity findings.")
        print("Check reports/report.md before continuing.")
        return 0
    else:
        print("\n[RESULT] SAFE - no tool generated findings.")
        return 0


def write_markdown_report(report: dict) -> None:
    lines = [
        "# MCP security gate report",
        "",
        f"Date: {report['timestamp']}",
        "",
        f"| Status | Count |",
        f"|---|---|",
        f"| Safe | {report['summary']['safe']} |",
        f"| Requires review | {report['summary']['review']} |",
        f"| Blocked | {report['summary']['blocked']} |",
        "",
    ]
    for entry in report["scanned_servers"]:
        lines.append(f"## Server: {entry['server']}")
        lines.append("")
        lines.append("| Tool | Status | Severity | Threats |")
        lines.append("|---|---|---|---|")
        for h in entry["tools"]:
            threats = ", ".join(h["threat_names"]) if h["threat_names"] else "-"
            lines.append(f"| {h['tool_name']} | {h['status']} | {h['severity']} | {threats} |")
        lines.append("")

    with open(OUTPUT_DIR / "report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())