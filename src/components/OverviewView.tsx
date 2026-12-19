import React, { useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Play, ExternalLink, CheckCircle2, RefreshCw } from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import { authFetch } from '../lib/firebase.ts';
import { TopologyMap } from './TopologyMap.tsx';

interface OverviewViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: 'consistency' | 'policy' | 'evaluation') => void;
}

const PROBE_PRESETS = [
  { id: 'reconnaissance', label: 'Port Sweep' },
  { id: 'credential_probing', label: 'SSH Brute Force' },
  { id: 'exploitation', label: 'SQLi / API Exploit' },
  { id: 'post_compromise', label: 'Shell Discovery' },
  { id: 'multi_stage', label: 'Multi-Stage Attack' },
  { id: 'benign', label: 'Benign Baseline' },
] as const;

const LIVE_TRAPS = [
  { path: '/trap/.env', desc: 'Synthetic AWS & DB credentials canary' },
  { path: '/trap/wp-admin', desc: 'WordPress login discovery trap' },
  { path: '/trap/api/v1/users', desc: 'User directory API canary' },
  { path: '/trap/phpmyadmin', desc: 'Database admin console trap' },
];

export function OverviewView({ data, onRefresh, onNavigate }: OverviewViewProps) {
  const [simulating, setSimulating] = useState<string | null>(null);
  const [triggeringTrap, setTriggeringTrap] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';

  const handleSimulate = async (preset: string) => {
    if (!canMutate) return;
    setSimulating(preset);
    setStatusMessage(null);
    try {
      const resp = await authFetch('/api/probes/simulate', {
        method: 'POST',
        body: JSON.stringify({ preset }),
      });
      if (!resp.ok) throw new Error('Simulation request failed.');
      const res = (await resp.json()) as { events_added: number; decisions_appended: number };
      setStatusMessage(`Ingested ${res.events_added} events and logged ${res.decisions_appended} chained decisions.`);
      await onRefresh();
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Simulation failed.');
    } finally {
      setSimulating(null);
    }
  };

  const handleFireLiveTrap = async (trapPath: string) => {
    setTriggeringTrap(trapPath);
    setStatusMessage(null);
    try {
      await fetch(trapPath, { method: 'GET' });
      setStatusMessage(`Live HTTP probe captured on ${trapPath} and routed through the adaptive pipeline.`);
      await onRefresh();
    } catch {
      setStatusMessage(`Failed to reach ${trapPath}.`);
    } finally {
      setTriggeringTrap(null);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    if (!canMutate) return;
    await authFetch(`/api/alerts/${alertId}/ack`, { method: 'POST' });
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
          <div className="text-xs text-[#94A3B8]">Captured Telemetry</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
              {data.summary.total_events}
            </span>
            <span className="text-xs text-[#F59E0B] font-mono tabular-nums">
              {data.summary.suspicious_events} suspicious
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B]">
            {data.summary.total_sessions} sessions · {data.summary.decoy_interactions} traps hit
          </div>
        </div>

        <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
          <div className="text-xs text-[#94A3B8]">GBDT Test Macro-F1</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#2DD4BF]">
              {data.summary.ml_macro_f1_pct.toFixed(1)}%
            </span>
            <span className="text-xs text-[#94A3B8] font-mono tabular-nums">
              acc {data.summary.ml_accuracy_pct.toFixed(1)}%
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B]">
            Active profiler: {data.policyConfig.profiler_mode.replace(/_/g, ' ')}
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('consistency')}
          className="text-left bg-[#0E1420] hover:bg-[#121A28] border border-[#1E293B] rounded-lg p-5 transition-colors cursor-pointer"
        >
          <div className="text-xs text-[#94A3B8]">Decoy Consistency</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
              {data.summary.consistency_score.toFixed(1)}
              <span className="text-sm text-[#64748B]">/100</span>
            </span>
            <span
              className={`text-xs font-medium ${
                data.summary.consistency_status === 'pass'
                  ? 'text-[#34D399]'
                  : data.summary.consistency_status === 'warning'
                    ? 'text-[#FBBF24]'
                    : 'text-[#F87171]'
              }`}
            >
              {data.summary.consistency_status === 'pass'
                ? 'Coherent'
                : data.summary.consistency_status === 'warning'
                  ? 'Review'
                  : 'Drift'}
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B]">
            Banner, canary &amp; egress audit
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('evaluation')}
          className="text-left bg-[#0E1420] hover:bg-[#121A28] border border-[#1E293B] rounded-lg p-5 transition-colors cursor-pointer"
        >
          <div className="text-xs text-[#94A3B8]">Audit Chain Integrity</div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
              {data.summary.audit_records}
            </span>
            <span
              className={`text-xs font-medium ${
                data.summary.audit_valid ? 'text-[#34D399]' : 'text-[#F87171]'
              }`}
            >
              {data.summary.audit_valid ? 'SHA-256 valid' : 'Chain broken'}
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B] tabular-nums">
            Avg latency {data.summary.avg_decision_latency_ms} ms
          </div>
        </button>
      </div>

      {statusMessage && (
        <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-lg px-4 py-3 text-xs flex items-center justify-between gap-3">
          <span>{statusMessage}</span>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            className="text-[#5EEAD4] hover:text-white cursor-pointer whitespace-nowrap"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Primary Visual Anchor: Topology Map + Traffic Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-7 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 flex flex-col">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Live Attack-to-Decoy Topology
              </h2>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Real-time routing distribution from ingress traps to sandboxed honeypots
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('policy')}
              className="text-xs text-[#2DD4BF] hover:underline cursor-pointer whitespace-nowrap"
            >
              Adjust weights
            </button>
          </div>
          <div className="flex-1 flex items-center">
            <TopologyMap
              context={data.context}
              decisions={data.decisions}
              onSelectDecoy={() => onNavigate('policy')}
            />
          </div>
        </div>

        <div className="xl:col-span-5 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 flex flex-col">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-[#F1F5F9]">Telemetry Volume</h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Normal requests, suspicious probes, and exploit payloads
            </p>
          </div>
          <div className="flex-1 min-h-[240px]">
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={data.trafficTimeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#64748B', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#64748B', fontSize: 11 }} axisLine={false} tickLine={false} width={28} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B111C',
                    borderColor: '#1E293B',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Area type="monotone" dataKey="normal" stackId="1" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.18} name="Normal" />
                <Area type="monotone" dataKey="suspicious" stackId="1" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.22} name="Suspicious" />
                <Area type="monotone" dataKey="exploits" stackId="1" stroke="#EF4444" fill="#EF4444" fillOpacity={0.32} name="Exploits" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Live Trap Tester & Attack Simulator */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-6 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
          <div className="mb-3">
            <h2 className="text-base font-semibold text-[#F1F5F9]">Live Canary Trap Routes</h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Fire a real HTTP request to any sandboxed trap route and watch it log instantly
            </p>
          </div>
          <div className="divide-y divide-[#1E293B]">
            {LIVE_TRAPS.map((trap) => (
              <div key={trap.path} className="py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono text-xs text-[#2DD4BF] truncate">{trap.path}</div>
                  <div className="text-xs text-[#64748B] truncate">{trap.desc}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleFireLiveTrap(trap.path)}
                    disabled={triggeringTrap !== null}
                    className="px-3 py-1.5 rounded-md border border-[#334155] hover:border-[#14B8A6] text-xs font-medium text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                  >
                    {triggeringTrap === trap.path ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Play className="w-3.5 h-3.5" />
                    )}
                    <span>Test Hit</span>
                  </button>
                  <a
                    href={trap.path}
                    target="_blank"
                    rel="noreferrer"
                    className="p-1.5 text-[#64748B] hover:text-[#E2E8F0]"
                    title="Open trap URL"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="xl:col-span-6 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
          <div className="mb-3">
            <h2 className="text-base font-semibold text-[#F1F5F9]">Controlled Scenario Simulator</h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Inject multi-event attack sequences aligned with Stage I testbed scenarios
            </p>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
            {PROBE_PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={!canMutate || simulating !== null}
                onClick={() => void handleSimulate(p.id)}
                className="px-3 py-2.5 rounded-md bg-[#111827] hover:bg-[#162032] border border-[#1E293B] hover:border-[#14B8A6] text-xs font-medium text-[#E2E8F0] text-left transition-colors cursor-pointer disabled:opacity-45"
              >
                {simulating === p.id ? 'Running...' : p.label}
              </button>
            ))}
          </div>
          {!canMutate && (
            <p className="text-xs text-[#64748B] mt-3">
              Viewer role is read-only. Ask an admin to grant Analyst access to run simulations.
            </p>
          )}
        </div>
      </div>

      {/* Security Alerts & Recent Decisions */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-[#1E293B] flex items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-[#F1F5F9]">Recent Security Alerts</h2>
            <p className="text-xs text-[#94A3B8]">
              {data.summary.open_alerts} open · Linked to adaptive decoy routing
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C] text-[#94A3B8] border-b border-[#1E293B]">
              <tr>
                <th className="text-left font-medium px-5 py-3">Severity</th>
                <th className="text-left font-medium px-4 py-3">Alert</th>
                <th className="text-left font-medium px-4 py-3">Source</th>
                <th className="text-left font-medium px-4 py-3">Selected Decoy</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-5 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]">
              {data.alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-[#64748B]">
                    No security alerts logged yet. Trigger a live trap or run a scenario above.
                  </td>
                </tr>
              ) : (
                data.alerts.slice(0, 10).map((a) => (
                  <tr key={a.id} className="hover:bg-[#111827] transition-colors">
                    <td
                      className={`px-5 py-3 font-medium capitalize ${
                        a.severity === 'critical'
                          ? 'text-[#F87171]'
                          : a.severity === 'high'
                            ? 'text-[#FB923C]'
                            : 'text-[#FBBF24]'
                      }`}
                    >
                      {a.severity}
                    </td>
                    <td className="px-4 py-3 text-[#E2E8F0]">
                      <div>{a.title}</div>
                      <div className="text-[#64748B] font-mono text-[11px]">{a.website_name}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">{a.source_pseudonym}</td>
                    <td className="px-4 py-3 font-mono text-[#2DD4BF]">{a.recommended_decoy}</td>
                    <td className="px-4 py-3 text-[#94A3B8] capitalize">{a.status}</td>
                    <td className="px-5 py-3 text-right">
                      {a.status === 'open' && canMutate ? (
                        <button
                          type="button"
                          onClick={() => void handleAckAlert(a.id)}
                          className="text-[#2DD4BF] hover:underline font-medium inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Acknowledge</span>
                        </button>
                      ) : (
                        <span className="text-[#64748B]">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
