import type { DecoyDefinition } from '../../types/deception.ts';

export interface DecoyProbeResult {
  decoy_id: string;
  target: string;
  healthy: boolean;
  status_code: number | null;
  latency_ms: number;
  checked_at: string;
  note: string;
}

const DECOY_TRAP_PATHS: Record<string, string> = {
  opencanary_low: '/trap/health?decoy=opencanary_low',
  cowrie_ssh: '/trap/health?decoy=cowrie_ssh',
  vuln_web_api: '/trap/health?decoy=vuln_web_api',
  isolated_kvm_vm: '/trap/health?decoy=isolated_kvm_vm',
};

export async function probeDecoysLive(
  decoys: DecoyDefinition[],
  localPort: number = 3000,
): Promise<{ updatedDecoys: DecoyDefinition[]; results: DecoyProbeResult[] }> {
  const results: DecoyProbeResult[] = [];
  const updatedDecoys: DecoyDefinition[] = [];

  for (const decoy of decoys) {
    const started = performance.now();
    const checkedAt = new Date().toISOString();
    const trapPath = DECOY_TRAP_PATHS[decoy.id];

    // Never SSRF arbitrary user URLs; probe strictly the local sandbox trap endpoint for this decoy ID.
    if (!trapPath) {
      results.push({
        decoy_id: decoy.id,
        target: decoy.port_binding || 'unmapped',
        healthy: decoy.healthy,
        status_code: null,
        latency_ms: 0,
        checked_at: checkedAt,
        note: 'No live internal trap endpoint mapped; retained manual health status.',
      });
      updatedDecoys.push({ ...decoy, last_health_check: checkedAt });
      continue;
    }

    const url = `http://127.0.0.1:${localPort}${trapPath}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const resp = await fetch(url, {
        method: 'GET',
        signal: controller.signal,
        headers: { 'X-Aegis-Health-Probe': '1' },
      });
      const latencyMs = Number((performance.now() - started).toFixed(1));
      const isOk = resp.ok && decoy.allowlisted;
      results.push({
        decoy_id: decoy.id,
        target: trapPath,
        healthy: isOk,
        status_code: resp.status,
        latency_ms: latencyMs,
        checked_at: checkedAt,
        note: isOk
          ? `HTTP ${resp.status} verified in ${latencyMs} ms`
          : !decoy.allowlisted
            ? 'Excluded by allowlist policy'
            : `Unexpected HTTP ${resp.status}`,
      });
      updatedDecoys.push({
        ...decoy,
        healthy: resp.ok ? decoy.healthy : false,
        last_health_check: checkedAt,
      });
    } catch (err) {
      const latencyMs = Number((performance.now() - started).toFixed(1));
      results.push({
        decoy_id: decoy.id,
        target: trapPath,
        healthy: false,
        status_code: null,
        latency_ms: latencyMs,
        checked_at: checkedAt,
        note: err instanceof Error ? `Probe failed: ${err.message}` : 'Probe timed out',
      });
      updatedDecoys.push({
        ...decoy,
        healthy: false,
        last_health_check: checkedAt,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  return { updatedDecoys, results };
}
