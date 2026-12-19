"""Offline baseline & ablation evaluator (B1 static, B2 rule, B3 behaviour-only, P context-aware)."""

import json
from context_registry import default_context
from selection_policy import select_honeypot

SCENARIOS = [
    {"id": "s1", "family": "fam_recon_a", "stage": "reconnaissance", "primary_service": "port_sweep", "ideal": "opencanary_low"},
    {"id": "s2", "family": "fam_cred_a", "stage": "credential_probing", "primary_service": "ssh", "ideal": "cowrie_ssh"},
    {"id": "s3", "family": "fam_exploit_a", "stage": "exploitation", "primary_service": "http_api", "ideal": "vuln_web_api"},
    {"id": "s4", "family": "fam_post_a", "stage": "post_compromise", "primary_service": "ssh", "ideal": "cowrie_ssh"},
    {"id": "s5", "family": "fam_benign_a", "stage": "benign", "primary_service": "http", "ideal": "opencanary_low"},
    {"id": "s6", "family": "fam_recon_b", "stage": "reconnaissance", "primary_service": "ftp", "ideal": "opencanary_low"},
]


def evaluate_policy(mode: str):
    ctx = default_context()
    correct = 0
    rows = []
    for s in SCENARIOS:
        if mode == "B1_static":
            chosen = "opencanary_low"
        elif mode == "B2_rule":
            chosen = "cowrie_ssh" if s["primary_service"] == "ssh" else ("vuln_web_api" if s["stage"] == "exploitation" else "opencanary_low")
        elif mode == "B3_behaviour_only":
            res = select_honeypot(s, ctx, weights={"w1": 0.75, "w2": 0.0, "w3": 0.15, "w4": 0.10})
            chosen = res["selected_decoy"]
        else:
            res = select_honeypot(s, ctx, weights={"w1": 0.40, "w2": 0.30, "w3": 0.20, "w4": 0.10})
            chosen = res["selected_decoy"]
        hit = chosen == s["ideal"]
        correct += int(hit)
        rows.append({"scenario": s["id"], "chosen": chosen, "ideal": s["ideal"], "match": hit})
    return {"mode": mode, "accuracy_pct": round(100.0 * correct / len(SCENARIOS), 1), "rows": rows}


if __name__ == "__main__":
    results = [evaluate_policy(m) for m in ["B1_static", "B2_rule", "B3_behaviour_only", "P_proposed"]]
    print(json.dumps(results, indent=2))
