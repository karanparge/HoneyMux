import React, { useState } from 'react';
import { RefreshCw, AlertTriangle, CheckCircle2, Activity } from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import { authFetch } from '../lib/firebase.ts';
import type { DecoyConsistencyReport } from '../engine/consistencyEngine.ts';
import type { DecoyProbeResult } from '../server/services/healthProber.ts';

interface ConsistencyAuditorViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
}

export function ConsistencyAuditorView({ data, onRefresh }: ConsistencyAuditorViewProps) {
  const [report, setReport] = useState<DecoyConsistencyReport | null>(data.consistencyReport);
  const [probeResults, setProbeResults] = useState<DecoyProbeResult[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';

  const runConsistency = async (simulateDrift: boolean) => {
    setBusy(simulateDrift ? 'drift' : 'consistency');
    setMessage(null);
    try {
      const resp = await authFetch('/api/consistency/run', {
        method: 'POST',
        body: JSON.stringify({ simulate_drift: simulateDrift }),
      });
      if (!resp.ok) throw new Error('Consistency audit failed.');
      const payload = (await resp.json()) as { report: DecoyConsistencyReport };
      setReport(payload.report);
      setMessage(
        simulateDrift
          ? 'Induced banner drift test completed — drift finding captured.'
          : 'Decoy consistency audit completed and saved to PostgreSQL.',
      );
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Audit error.');
    } finally {
      setBusy(null);
    }
  };

  const runHealthProbes = async () => {
    setBusy('health');
    setMessage(null);
    try {
      const resp = await authFetch('/api/context/health-probe', { method: 'POST' });
      if (!resp.ok) throw new Error('Health probe failed.');
      const payload = (await resp.json()) as { results: DecoyProbeResult[]; context_version: string };
      setProbeResults(payload.results);
      setMessage(`Live HTTP decoy probes finished (context v${payload.context_version}).`);
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Health probe error.');
    } finally {
      setBusy(null);
    }
  };

  const runSelfAudit = async () => {
    setBusy('self');
    setMessage(null);
    try {
      const resp = await authFetch('/api/self-audit/run', { method: 'POST' });
      if (!resp.ok) throw new Error('Self-audit failed.');
      setMessage('Self-audit completed and recorded.');
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Self-audit error.');
    } finally {
      setBusy(null);
    }
  };

  const activeReport = report || data.consistencyReport;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-[#F1F5F9]">
            Decoy Consistency &amp; Live Health Auditor
          </h2>
          <p className="text-xs text-[#94A3B8] mt-1">
            Automated checks verifying HTTP/SSH banner coherence, canary integrity, egress isolation, and live endpoint latency
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!canMutate || busy !== null}
            onClick={() => void runConsistency(false)}
            className="px-3.5 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy === 'consistency' ? 'animate-spin' : ''}`} />
            <span>Run Consistency Audit</span>
          </button>
          <button
            type="button"
            disabled={!canMutate || busy !== null}
            onClick={() => void runConsistency(true)}
            className="px-3.5 py-2 rounded-lg border border-[#334155] hover:border-[#F59E0B] text-[#F1F5F9] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <AlertTriangle className="w-3.5 h-3.5 text-[#F59E0B]" />
            <span>Simulate Banner Drift</span>
          </button>
          <button
            type="button"
            disabled={!canMutate || busy !== null}
            onClick={() => void runHealthProbes()}
            className="px-3.5 py-2 rounded-lg border border-[#334155] hover:border-[#14B8A6] text-[#F1F5F9] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <Activity className="w-3.5 h-3.5 text-[#2DD4BF]" />
            <span>Probe Decoy Health</span>
          </button>
        </div>
      </div>

      {message && (
        <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-lg px-4 py-3 text-xs">
          {message}
        </div>
      )}

      {/* Consistency Summary */}
      {activeReport && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 bg-[#0E1420] border border-[#1E293B] rounded-lg p-6 flex flex-col justify-between">
            <div>
              <div className="text-xs text-[#94A3B8]">Overall Coherence Score</div>
              <div className="mt-3 font-mono text-5xl font-semibold tabular-nums text-[#F1F5F9]">
                {activeReport.overall_score.toFixed(1)}
              </div>
              <div
                className={`mt-2 text-xs font-medium capitalize ${
                  activeReport.overall_status === 'pass'
                    ? 'text-[#34D399]'
                    : activeReport.overall_status === 'warning'
                      ? 'text-[#FBBF24]'
                      : 'text-[#F87171]'
                }`}
              >
                Status: {activeReport.overall_status} · {activeReport.drift_findings.length} drift finding(s)
              </div>
            </div>
            <div className="mt-6 pt-4 border-t border-[#1E293B] text-xs text-[#64748B] font-mono">
              Last checked {new Date(activeReport.checked_at).toLocaleString()}
            </div>
          </div>

          <div className="lg:col-span-8 bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1E293B] text-sm font-semibold text-[#F1F5F9]">
              Six-Control Consistency Matrix
            </div>
            <div className="divide-y divide-[#1E293B]">
              {activeReport.checks.map((chk) => (
                <div key={chk.id} className="px-5 py-3.5 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[#E2E8F0]">{chk.control}</div>
                    <div className="text-xs text-[#94A3B8] mt-0.5">{chk.detail}</div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="font-mono text-xs font-semibold tabular-nums text-[#F1F5F9]">
                      {chk.score}/100
                    </div>
                    <div
                      className={`text-[11px] font-medium capitalize ${
                        chk.status === 'pass'
                          ? 'text-[#34D399]'
                          : chk.status === 'warning'
                            ? 'text-[#FBBF24]'
                            : 'text-[#F87171]'
                      }`}
                    >
                      {chk.status}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Drift Findings */}
      {activeReport && activeReport.drift_findings.length > 0 && (
        <div className="bg-[#0E1420] border border-[#7F1D1D] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#7F1D1D] text-sm font-semibold text-[#FCA5A5]">
            Active Drift Findings ({activeReport.drift_findings.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-[#0B111C] text-[#94A3B8] border-b border-[#1E293B]">
                <tr>
                  <th className="text-left px-5 py-2.5 font-medium">Decoy</th>
                  <th className="text-left px-4 py-2.5 font-medium">Finding</th>
                  <th className="text-left px-4 py-2.5 font-medium">Observed</th>
                  <th className="text-left px-5 py-2.5 font-medium">Expected Baseline</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {activeReport.drift_findings.map((f) => (
                  <tr key={f.id}>
                    <td className="px-5 py-3 font-mono text-[#F87171]">{f.decoy_id}</td>
                    <td className="px-4 py-3 text-[#E2E8F0]">{f.title}</td>
                    <td className="px-4 py-3 font-mono text-[#FBBF24]">{f.observed}</td>
                    <td className="px-5 py-3 font-mono text-[#94A3B8]">{f.expected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Live Health Probe Latencies */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E293B] flex items-center justify-between">
          <div>
            <div className="text-sm font-semibold text-[#F1F5F9]">Live HTTP Health Probe Results</div>
            <div className="text-xs text-[#94A3B8]">
              Real requests executed against sandboxed decoy endpoints with timeout tracking
            </div>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C] text-[#94A3B8] border-b border-[#1E293B]">
              <tr>
                <th className="text-left px-5 py-2.5 font-medium">Decoy ID</th>
                <th className="text-left px-4 py-2.5 font-medium">Target</th>
                <th className="text-left px-4 py-2.5 font-medium">Status</th>
                <th className="text-right px-4 py-2.5 font-medium">Latency</th>
                <th className="text-left px-5 py-2.5 font-medium">Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]">
              {probeResults.length === 0 ? (
                data.context.decoys.map((d) => (
                  <tr key={d.id}>
                    <td className="px-5 py-3 font-mono text-[#2DD4BF]">{d.id}</td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">{d.port_binding}</td>
                    <td className={`px-4 py-3 font-medium ${d.healthy ? 'text-[#34D399]' : 'text-[#F87171]'}`}>
                      {d.healthy ? 'Healthy' : 'Unhealthy'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-[#64748B]">—</td>
                    <td className="px-5 py-3 text-[#64748B]">Click Probe Decoy Health to measure live latency</td>
                  </tr>
                ))
              ) : (
                probeResults.map((r) => (
                  <tr key={r.decoy_id}>
                    <td className="px-5 py-3 font-mono text-[#2DD4BF]">{r.decoy_id}</td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">{r.target}</td>
                    <td className={`px-4 py-3 font-medium ${r.healthy ? 'text-[#34D399]' : 'text-[#F87171]'}`}>
                      {r.healthy ? `HTTP ${r.status_code ?? 200}` : 'Failed'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-[#E2E8F0]">
                      {r.latency_ms.toFixed(1)} ms
                    </td>
                    <td className="px-5 py-3 text-[#94A3B8]">{r.note}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Latest Self-Audit Report */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E293B] flex items-center justify-between gap-2">
          <div className="text-sm font-semibold text-[#F1F5F9]">Platform Self-Audit Log</div>
          <button
            type="button"
            disabled={!canMutate || busy !== null}
            onClick={() => void runSelfAudit()}
            className="text-xs text-[#2DD4BF] hover:underline cursor-pointer disabled:opacity-50"
          >
            Re-run Self-Audit
          </button>
        </div>
        <div className="divide-y divide-[#1E293B]">
          {(data.selfAuditReports[0]?.checks || []).map((c) => (
            <div key={c.id} className="px-5 py-3 flex items-start justify-between gap-3 text-xs">
              <div className="flex items-start gap-2.5">
                {c.status === 'pass' ? (
                  <CheckCircle2 className="w-4 h-4 text-[#34D399] shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-[#FBBF24] shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="font-medium text-[#E2E8F0]">{c.name}</div>
                  <div className="text-[#94A3B8]">{c.detail}</div>
                </div>
              </div>
              <span className="font-medium capitalize text-[#94A3B8] shrink-0">{c.status}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
