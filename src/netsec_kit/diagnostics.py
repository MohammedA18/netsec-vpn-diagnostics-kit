"""Diagnostic telemetry evaluators for enterprise VPN tunnels, VoIP QoS, and MTTR."""

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class TunnelTelemetry:
    """Telemetry snapshot for an enterprise remote VPN or VoIP wireline endpoint."""

    endpoint_id: str
    ike_phase1_up: bool
    ipsec_phase2_up: bool
    rtt_ms: float
    jitter_ms: float
    packet_loss_pct: float
    cert_days_remaining: int


def analyze_tunnel(t: TunnelTelemetry) -> Dict[str, object]:
    """Evaluate tunnel health, classify root causes, and assign escalation severity."""
    findings: List[str] = []
    if not t.ike_phase1_up:
        findings.append("IKE_PHASE1_DOWN: Check pre-shared key, IKEv2 proposal, or UDP/500-4500 firewall.")
    if not t.ipsec_phase2_up:
        findings.append("IPSEC_PHASE2_DOWN: Verify proxy-ID subnets, PFS group, and NAT-T.")
    if t.packet_loss_pct > 1.0:
        findings.append(f"HIGH_PACKET_LOSS ({t.packet_loss_pct}%): Inspect ISP circuit or MTU fragmentation.")
    if t.jitter_ms > 30.0:
        findings.append(f"VOIP_JITTER_HIGH ({t.jitter_ms}ms): Apply DSCP EF QoS policy for VoIP traffic.")
    if t.rtt_ms > 150.0:
        findings.append(f"HIGH_LATENCY ({t.rtt_ms}ms): Evaluate regional VPN gateway failover.")
    if t.cert_days_remaining <= 14:
        findings.append(f"CERT_EXPIRING_SOON ({t.cert_days_remaining}d): Rotate endpoint PKI certificate.")

    if not t.ike_phase1_up or not t.ipsec_phase2_up:
        severity = "P1_CRITICAL"
    elif findings:
        severity = "P2_DEGRADED"
    else:
        severity = "HEALTHY"

    return {
        "endpoint_id": t.endpoint_id,
        "severity": severity,
        "healthy": severity == "HEALTHY",
        "findings": findings,
    }


def compute_mttr_summary(resolution_minutes: List[float], sla_target_minutes: float = 240.0) -> Dict[str, float]:
    """Compute Mean Time to Resolution (MTTR) and SLA compliance percentage."""
    if not resolution_minutes:
        raise ValueError("At least one incident resolution time is required.")
    mttr = sum(resolution_minutes) / len(resolution_minutes)
    within_sla = sum(1 for m in resolution_minutes if m <= sla_target_minutes)
    return {
        "incident_count": len(resolution_minutes),
        "mttr_minutes": round(mttr, 2),
        "sla_compliance_rate": round(within_sla / len(resolution_minutes), 4),
    }
