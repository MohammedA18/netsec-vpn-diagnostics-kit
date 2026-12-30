"""Unit tests for enterprise VPN, VoIP QoS, and MTTR diagnostics."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsec_kit.diagnostics import TunnelTelemetry, analyze_tunnel, compute_mttr_summary


class TestNetSecDiagnostics(unittest.TestCase):
    def test_healthy_tunnel(self) -> None:
        t = TunnelTelemetry("GW-1", True, True, 35.0, 5.0, 0.0, 90)
        res = analyze_tunnel(t)
        self.assertTrue(res["healthy"])
        self.assertEqual(res["severity"], "HEALTHY")
        self.assertEqual(res["findings"], [])

    def test_critical_ipsec_and_cert_alert(self) -> None:
        t = TunnelTelemetry("GW-2", True, False, 190.0, 35.0, 2.5, 7)
        res = analyze_tunnel(t)
        self.assertFalse(res["healthy"])
        self.assertEqual(res["severity"], "P1_CRITICAL")
        self.assertEqual(len(res["findings"]), 5)

    def test_mttr_summary(self) -> None:
        summary = compute_mttr_summary([60.0, 120.0, 90.0], sla_target_minutes=180.0)
        self.assertEqual(summary["mttr_minutes"], 90.0)
        self.assertEqual(summary["sla_compliance_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
