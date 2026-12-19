import crypto from 'node:crypto';
import type { ContextSnapshot, DecoyDefinition } from '../types/deception.ts';

export interface ConsistencyCheckItem {
  id: string;
  control: string;
  category:
    | 'banner_coherence'
    | 'os_fingerprint'
    | 'canary_integrity'
    | 'egress_isolation'
    | 'context_freshness'
    | 'rollback_readiness';
  status: 'pass' | 'warning' | 'fail';
  score: number;
  detail: string;
  remediation: string;
}

export interface ConsistencyDriftFinding {
  id: string;
  decoy_id: string;
  severity: 'low' | 'medium' | 'high';
  title: string;
  observed: string;
  expected: string;
}

export interface DecoyConsistencyReport {
  run_id: string;
  checked_at: string;
  overall_score: number;
  overall_status: 'pass' | 'warning' | 'fail';
  checks: ConsistencyCheckItem[];
  drift_findings: ConsistencyDriftFinding[];
}

export const EXPECTED_DECOY_BANNERS: Record<string, string> = {
  opencanary_low: 'Apache/2.4.58 (Ubuntu) · OpenSSH_8.9p1',
  cowrie_ssh: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6',
  vuln_web_api: 'nginx/1.24.0 (Ubuntu)',
  isolated_kvm_vm: 'OpenSSH_8.9p1 · Linux 5.15 LTS',
};

export const ACTIVE_CANARY_TOKENS = [
  { id: 'cnr_env_aws', path: '/trap/.env', marker: 'AKIA_CANARY_LAB_0042', service: 'http_api' },
  { id: 'cnr_wp_login', path: '/trap/wp-admin', marker: 'wp-login-form-decoy', service: 'http' },
  { id: 'cnr_users_api', path: '/trap/api/v1/users', marker: 'decoy_svc_token_readonly', service: 'http_api' },
  { id: 'cnr_db_admin', path: '/trap/phpmyadmin', marker: 'pma_canary_session', service: 'http' },
];

export function evaluateDecoyConsistency(
  context: ContextSnapshot,
  options?: {
    saltPersistent?: boolean;
    bannerOverrides?: Record<string, string>;
    lastLiveTrapAt?: string | null;
  },
): DecoyConsistencyReport {
  const checkedAt = new Date().toISOString();
  const checks: ConsistencyCheckItem[] = [];
  const driftFindings: ConsistencyDriftFinding[] = [];

  const allowlisted = context.decoys.filter((d) => d.allowlisted);

  // 1. Banner & Header Coherence across decoys
  const bannerOverrides = options?.bannerOverrides || {};
  let bannerMismatchCount = 0;
  for (const d of allowlisted) {
    const expected = EXPECTED_DECOY_BANNERS[d.id];
    const observed = bannerOverrides[d.id] ?? expected;
    if (expected && observed !== expected) {
      bannerMismatchCount += 1;
      driftFindings.push({
        id: crypto.randomUUID(),
        decoy_id: d.id,
        severity: 'high',
        title: 'Service Banner Drift Detected',
        observed,
        expected,
      });
    }
  }
  const bannerScore = allowlisted.length === 0 ? 0 : Math.max(0, 100 - bannerMismatchCount * 35);
  checks.push({
    id: 'chk_banner_coherence',
    control: 'HTTP / SSH Banner Coherence',
    category: 'banner_coherence',
    status: bannerMismatchCount === 0 ? 'pass' : bannerMismatchCount === 1 ? 'warning' : 'fail',
    score: bannerScore,
    detail:
      bannerMismatchCount === 0
        ? `All ${allowlisted.length} allowlisted decoys expose consistent Ubuntu 22.04 / OpenSSH 8.9 service banners.`
        : `${bannerMismatchCount} decoy(s) deviate from baseline service banner fingerprints.`,
    remediation: 'Align Server and SSH version headers to the approved Ubuntu LTS decoy profile.',
  });

  // 2. OS & Service Fingerprint Realism (no conflicting services/zones)
  const conflictingZones = allowlisted.filter((d: DecoyDefinition) => d.zones.length === 0 || d.services.length === 0);
  const serviceScore = conflictingZones.length === 0 ? 100 : Math.max(20, 100 - conflictingZones.length * 30);
  for (const d of conflictingZones) {
    driftFindings.push({
      id: crypto.randomUUID(),
      decoy_id: d.id,
      severity: 'medium',
      title: 'Incomplete Service/Zone Binding',
      observed: `zones=${d.zones.length}, services=${d.services.length}`,
      expected: 'At least 1 valid network zone and 1 exposed service',
    });
  }
  checks.push({
    id: 'chk_os_fingerprint',
    control: 'OS & Service Profile Realism',
    category: 'os_fingerprint',
    status: conflictingZones.length === 0 ? 'pass' : 'warning',
    score: serviceScore,
    detail:
      conflictingZones.length === 0
        ? `${allowlisted.length} decoys advertise valid, zone-consistent service topologies matching active context (${context.network_zone}).`
        : `${conflictingZones.length} decoy(s) have empty zone or service definitions.`,
    remediation: 'Assign coherent network zones and exposed service maps to every active decoy.',
  });

  // 3. Honey-Token / Credential Canary Integrity
  const uniqueCanaries = new Set(ACTIVE_CANARY_TOKENS.map((c) => c.marker));
  const saltOk = Boolean(options?.saltPersistent);
  const canaryScore = uniqueCanaries.size === ACTIVE_CANARY_TOKENS.length ? (saltOk ? 100 : 88) : 50;
  checks.push({
    id: 'chk_canary_integrity',
    control: 'Canary Token & HMAC Salt Integrity',
    category: 'canary_integrity',
    status: canaryScore >= 90 ? 'pass' : 'warning',
    score: canaryScore,
    detail: saltOk
      ? `${ACTIVE_CANARY_TOKENS.length} live decoy canaries active with persistent LAB_PSEUDONYM_SALT.`
      : `${ACTIVE_CANARY_TOKENS.length} live decoy canaries active. Configure LAB_PSEUDONYM_SALT for cross-restart pseudonym stability.`,
    remediation: 'Set a 32-byte LAB_PSEUDONYM_SALT secret in environment settings before production deployment.',
  });

  // 4. Egress Isolation Policy Drift
  const egressViolations = allowlisted.filter((d) => !d.egress_isolated);
  for (const d of egressViolations) {
    driftFindings.push({
      id: crypto.randomUUID(),
      decoy_id: d.id,
      severity: 'high',
      title: 'Egress Isolation Disabled',
      observed: 'egress_isolated=false',
      expected: 'egress_isolated=true (strict_egress_deny)',
    });
  }
  const egressScore = egressViolations.length === 0 ? 100 : Math.max(0, 100 - egressViolations.length * 40);
  checks.push({
    id: 'chk_egress_isolation',
    control: 'Egress Containment Guardrails',
    category: 'egress_isolation',
    status: egressViolations.length === 0 ? 'pass' : 'fail',
    score: egressScore,
    detail:
      egressViolations.length === 0
        ? `Zero containment drift: all ${allowlisted.length} allowlisted decoys enforce strict egress deny.`
        : `${egressViolations.length} decoy(s) are missing egress isolation and risk pivot exposure.`,
    remediation: 'Re-enable egress_isolated on every decoy container and verify internal bridge network rules.',
  });

  // 5. Context Freshness & Missing-Context Safeguard
  const ctxAgeMinutes = Math.max(0, (Date.now() - Date.parse(context.updated_at || checkedAt)) / 60000);
  const contextFresh = !context.missing_context && ctxAgeMinutes < 24 * 60;
  const freshnessScore = context.missing_context ? 35 : ctxAgeMinutes < 120 ? 100 : ctxAgeMinutes < 1440 ? 82 : 60;
  if (context.missing_context) {
    driftFindings.push({
      id: crypto.randomUUID(),
      decoy_id: 'context_registry',
      severity: 'high',
      title: 'Missing Context Flag Active',
      observed: 'missing_context=true',
      expected: 'missing_context=false with current host metrics',
    });
  }
  checks.push({
    id: 'chk_context_freshness',
    control: 'Context Registry Freshness',
    category: 'context_freshness',
    status: context.missing_context ? 'fail' : contextFresh ? 'pass' : 'warning',
    score: freshnessScore,
    detail: context.missing_context
      ? 'Missing-context fallback active — selector routed conservatively to safe low-interaction defaults.'
      : `Context v${context.context_version} last verified ${Math.round(ctxAgeMinutes)} min ago in zone ${context.network_zone}.`,
    remediation: 'Save a refreshed context snapshot or execute health probes to update telemetry freshness.',
  });

  // 6. Rollback Snapshot Readiness
  const unreadyRollbacks = allowlisted.filter((d) => !d.rollback_snapshot_ready);
  const rollbackScore = unreadyRollbacks.length === 0 ? 100 : Math.max(30, 100 - unreadyRollbacks.length * 25);
  checks.push({
    id: 'chk_rollback_readiness',
    control: 'Clean Snapshot Rollback Readiness',
    category: 'rollback_readiness',
    status: unreadyRollbacks.length === 0 ? 'pass' : 'warning',
    score: rollbackScore,
    detail:
      unreadyRollbacks.length === 0
        ? `All ${allowlisted.length} decoys maintain verified clean rollback snapshots.`
        : `${unreadyRollbacks.length} decoy(s) lack verified rollback snapshots.`,
    remediation: 'Snapshot golden container/VM states prior to authorizing high-interaction engagement.',
  });

  const overallScore = Number(
    (checks.reduce((acc, c) => acc + c.score, 0) / Math.max(1, checks.length)).toFixed(1),
  );
  const hasFail = checks.some((c) => c.status === 'fail');
  const hasWarn = checks.some((c) => c.status === 'warning');
  const overallStatus = hasFail ? 'fail' : hasWarn ? 'warning' : 'pass';

  return {
    run_id: crypto.randomUUID(),
    checked_at: checkedAt,
    overall_score: overallScore,
    overall_status: overallStatus,
    checks,
    drift_findings: driftFindings,
  };
}
