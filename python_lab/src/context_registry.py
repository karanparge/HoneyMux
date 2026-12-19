"""Versioned context registry and decoy consistency checks (aligned with Report §4.5)."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Dict, List


@dataclass
class DecoySpec:
    id: str
    name: str
    tier: str
    services: List[str]
    zones: List[str]
    allowlisted: bool = True
    healthy: bool = True
    egress_isolated: bool = True
    rollback_snapshot_ready: bool = True
    expected_banner: str = ""
    telemetry_value: float = 0.7
    cost_risk: float = 0.3


def default_context() -> Dict:
    return {
        "context_version": "1.0.0",
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "network_zone": "dmz",
        "asset_criticality": 0.85,
        "current_alert_severity": 0.7,
        "host_cpu_utilization": 0.35,
        "high_interaction_approved": False,
        "missing_context": False,
        "decoys": [
            asdict(
                DecoySpec(
                    id="opencanary_low",
                    name="OpenCanary Port Sweep Decoy",
                    tier="low",
                    services=["port_sweep", "ftp", "http", "ssh"],
                    zones=["dmz", "internal", "research_lab"],
                    expected_banner="Apache/2.4.58 (Ubuntu)",
                    telemetry_value=0.45,
                    cost_risk=0.1,
                )
            ),
            asdict(
                DecoySpec(
                    id="cowrie_ssh",
                    name="Cowrie SSH/Telnet Medium Decoy",
                    tier="medium",
                    services=["ssh", "telnet"],
                    zones=["dmz", "internal"],
                    expected_banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                    telemetry_value=0.80,
                    cost_risk=0.30,
                )
            ),
            asdict(
                DecoySpec(
                    id="vuln_web_api",
                    name="Vulnerable Web API Container",
                    tier="medium",
                    services=["http_api", "http"],
                    zones=["dmz"],
                    expected_banner="nginx/1.24.0 (Ubuntu)",
                    telemetry_value=0.82,
                    cost_risk=0.35,
                )
            ),
            asdict(
                DecoySpec(
                    id="isolated_kvm_vm",
                    name="Isolated High-Interaction KVM VM",
                    tier="high",
                    services=["ssh", "http_api", "multi"],
                    zones=["research_lab"],
                    expected_banner="OpenSSH_8.9p1 Linux 5.15 LTS",
                    telemetry_value=0.96,
                    cost_risk=0.85,
                )
            ),
        ],
    }


def check_consistency(context: Dict) -> Dict:
    decoys = [d for d in context.get("decoys", []) if d.get("allowlisted")]
    issues = []
    for d in decoys:
        if not d.get("egress_isolated"):
            issues.append(f"{d['id']}: egress_isolated disabled")
        if not d.get("rollback_snapshot_ready"):
            issues.append(f"{d['id']}: rollback snapshot missing")
        if not d.get("zones") or not d.get("services"):
            issues.append(f"{d['id']}: empty zones or services")
    score = max(0.0, round(100.0 - 20.0 * len(issues), 1))
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "overall_score": score,
        "status": "pass" if not issues else "warning",
        "issues": issues,
    }
