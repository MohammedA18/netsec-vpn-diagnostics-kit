"""CLI runner for enterprise VPN & VoIP RCA triage."""

import argparse
import json
from pathlib import Path

from .diagnostics import TunnelTelemetry, analyze_tunnel, compute_mttr_summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run NetSec & VPN Diagnostics Triage.")
    parser.add_argument("--input", required=True, help="Path to telemetry JSON file.")
    args = parser.parse_args()
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))

    results = [analyze_tunnel(TunnelTelemetry(**ep)) for ep in payload["endpoints"]]
    mttr = compute_mttr_summary(payload["resolution_minutes"], payload.get("sla_target_minutes", 240.0))
    print(json.dumps({"endpoint_diagnostics": results, "mttr_summary": mttr}, indent=2))


if __name__ == "__main__":
    main()
