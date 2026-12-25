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
import {
  Activity,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ExternalLink,
  Film,
  KeyRound,
  Layers,
  Play,
  Radar,
  RefreshCw,
  ShieldCheck,
  Target,
  Terminal,
  Zap,
} from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import { authFetch } from '../lib/firebase.ts';
import { MetricRing, MiniSparkline } from './BrandAndVisuals.tsx';
import { TopologyMap } from './TopologyMap.tsx';

interface OverviewViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
  onNavigate: (
    tab: 'consistency' | 'policy' | 'evaluation' | 'stories' | 'replay' | 'baits',
  ) => void;
  onOpenIncident: (incidentId: string) => void;
  onOpenReplay: (sessionId: string) => void;
  onOpenBait: (baitId: string) => void;
}

const PROBE_PRESETS = [
  { id: 'reconnaissance', label: 'Port Sweep', desc: 'Endpoint mapping', icon: Radar },
  { id: 'credential_probing', label: 'SSH Brute Force', desc: 'Login stuffing', icon: KeyRound },
  { id: 'exploitation', label: 'SQLi / API Exploit', desc: 'Injection probe', icon: Zap },
  { id: 'post_compromise', label: 'Shell Discovery', desc: 'Command probe', icon: Terminal },
  { id: 'multi_stage', label: 'Multi-Stage Attack', desc: 'Full kill chain', icon: Layers },
  { id: 'benign', label: 'Benign Baseline', desc: 'Normal traffic', icon: ShieldCheck },
] as const;

const LIVE_TRAPS = [
  { path: '/trap/.env', desc: 'Synthetic AWS & DB credentials canary' },
  { path: '/trap/wp-admin', desc: 'WordPress login discovery trap' },
  { path: '/trap/api/v1/users', desc: 'User directory API canary' },
  { path: '/trap/phpmyadmin', desc: 'Database admin console trap' },
];

export function OverviewView({
  data,
  onRefresh,
  onNavigate,
  onOpenIncident,
  onOpenReplay,
  onOpenBait,
}: OverviewViewProps) {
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
      const res = (await resp.json()) as {
        events_added: number;
        decisions_appended: number;
      };
      setStatusMessage(
        `Ingested ${res.events_added} events and logged ${res.decisions_appended} chained decisions.`,
      );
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
      setStatusMessage(
        `Live HTTP probe captured on ${trapPath} and correlated across Story, Bait, and Replay.`,
      );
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

  const sparkValues = data.trafficTimeline.map(
    (p) => p.normal + p.suspicious + (p.exploits ?? 0),
  );

  const workflowStages = [
    {
      step: '01',
      title: 'Detect',
      metric: `${data.summary.suspicious_events} flagged`,
      detail: 'Live traps & rules',
      icon: Activity,
      accent: 'text-[#7DD3FC]',
      action: () => onNavigate('consistency'),
    },
    {
      step: '02',
      title: 'Understand',
      metric: `${data.v2?.open_incidents ?? 0} open stories`,
      detail: 'Correlated incidents',
      icon: BookOpen,
      accent: 'text-[#5EEAD4]',
      action: () => onNavigate('stories'),
    },
    {
      step: '03',
      title: 'Deceive',
      metric: `${data.v2?.active_baits ?? 0} active baits`,
      detail: 'Synthetic decoys',
      icon: Target,
      accent: 'text-[#FCD34D]',
      action: () => onNavigate('baits'),
    },
    {
      step: '04',
      title: 'Investigate',
      metric: `${data.v2?.recorded_replays ?? 0} replays`,
      detail: 'Offline timeline',
      icon: Film,
      accent: 'text-[#6EE7B7]',
      action: () => onNavigate('replay'),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Executive Workflow Strip: Detect -> Understand -> Deceive -> Investigate */}
      <div className="hm-surface hm-glow-teal rounded-xl p-5 lg:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
          <div className="space-y-1 max-w-md">
            <div className="text-xs font-medium text-[#5EEAD4]">
              HoneyMux 2.0 Security Operations
            </div>
            <h1 className="font-display text-2xl font-bold tracking-[-0.02em] text-[#F8FAFC]">
              From detection to investigation
            </h1>
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              Every live request flows through one unified evidence pipeline linking alerts,
              attack stories, digital baits, and session replay.
            </p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 lg:gap-4 shrink-0">
            {workflowStages.map((stage) => {
              const Icon = stage.icon;
              return (
                <button
                  key={stage.step}
                  type="button"
                  onClick={stage.action}
                  className="text-left px-3.5 py-3 rounded-lg bg-[#080E18]/75 hover:bg-[#111B2B] border border-slate-400/12 hover:border-[#2DD4BF]/35 transition-all cursor-pointer group min-w-[132px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-[#64748B]">
                      {stage.step}
                    </span>
                    <Icon className={`w-3.5 h-3.5 ${stage.accent}`} />
                  </div>
                  <div className="font-display text-sm font-semibold text-[#F8FAFC] mt-1.5 flex items-center justify-between">
                    <span>{stage.title}</span>
                    <ArrowRight className="w-3 h-3 text-[#64748B] opacity-0 group-hover:opacity-100 transition-opacity" />
                  </div>
                  <div className="font-mono text-[11px] text-[#CBD5E1] tabular-nums mt-0.5">
                    {stage.metric}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* KPI Strip with Sparklines & Radial Gauges */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="hm-surface hm-glow-sky rounded-xl p-5 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-[#94A3B8]">Captured Telemetry</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-[#F8FAFC] leading-none">
              {data.summary.total_events}
            </div>
            <div className="mt-2 text-xs text-[#94A3B8] tabular-nums">
              <span className="text-[#FBBF24] font-medium">
                {data.summary.suspicious_events} suspicious
              </span>{' '}
              · {data.summary.total_sessions} sessions
            </div>
          </div>
          <MiniSparkline values={sparkValues} color="#38BDF8" width={82} height={36} />
        </div>

        <div className="hm-surface hm-glow-teal rounded-xl p-5 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-[#94A3B8]">GBDT Macro-F1</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-[#5EEAD4] leading-none">
              {data.summary.ml_macro_f1_pct.toFixed(1)}
              <span className="text-base text-[#2DD4BF]/70">%</span>
            </div>
            <div className="mt-2 text-xs text-[#94A3B8] tabular-nums truncate">
              acc {data.summary.ml_accuracy_pct.toFixed(1)}% ·{' '}
              {data.policyConfig.profiler_mode.replace(/_/g, ' ')}
            </div>
          </div>
          <MetricRing value={data.summary.ml_macro_f1_pct} color="#2DD4BF" size={46} />
        </div>

        <button
          type="button"
          onClick={() => onNavigate('consistency')}
          className="text-left hm-surface-interactive hm-glow-amber rounded-xl p-5 flex items-center justify-between gap-3 cursor-pointer"
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-[#94A3B8]">Decoy Consistency</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-[#F8FAFC] leading-none">
              {data.summary.consistency_score.toFixed(1)}
              <span className="text-sm text-[#64748B]">/100</span>
            </div>
            <div
              className={`mt-2 text-xs font-medium ${
                data.summary.consistency_status === 'pass'
                  ? 'text-[#34D399]'
                  : data.summary.consistency_status === 'warning'
                    ? 'text-[#FBBF24]'
                    : 'text-[#FDA4AF]'
              }`}
            >
              {data.summary.consistency_status === 'pass'
                ? 'Coherent · Egress sealed'
                : data.summary.consistency_status === 'warning'
                  ? 'Review recommended'
                  : 'Drift detected'}
            </div>
          </div>
          <MetricRing
            value={data.summary.consistency_score}
            color={
              data.summary.consistency_status === 'pass'
                ? '#34D399'
                : data.summary.consistency_status === 'warning'
                  ? '#FBBF24'
                  : '#F43F5E'
            }
            size={46}
          />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('evaluation')}
          className={`text-left hm-surface-interactive rounded-xl p-5 flex items-center justify-between gap-3 cursor-pointer ${
            data.summary.audit_valid ? 'hm-glow-emerald' : 'hm-glow-rose'
          }`}
        >
          <div className="min-w-0">
            <div className="text-xs font-medium text-[#94A3B8]">Audit Chain Integrity</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-[#F8FAFC] leading-none">
              {data.summary.audit_records}
            </div>
            <div
              className={`mt-2 text-xs font-medium ${
                data.summary.audit_valid ? 'text-[#34D399]' : 'text-[#FDA4AF]'
              }`}
            >
              {data.summary.audit_valid ? 'SHA-256 valid' : 'Chain broken'} ·{' '}
              <span className="text-[#94A3B8] font-mono tabular-nums">
                {data.summary.avg_decision_latency_ms} ms
              </span>
            </div>
          </div>
          <div
            className={`w-11 h-11 rounded-xl flex items-center justify-center border shrink-0 ${
              data.summary.audit_valid
                ? 'bg-emerald-500/10 border-emerald-400/25 text-[#34D399]'
                : 'bg-rose-500/10 border-rose-400/30 text-[#FDA4AF]'
            }`}
          >
            <ShieldCheck className="w-5 h-5" />
          </div>
        </button>
      </div>

      {statusMessage && (
        <div className="hm-surface hm-glow-teal border-[#14B8A6]/35 text-[#CCFBF1] rounded-xl px-4 py-3 text-xs flex items-center justify-between gap-3 hm-animate-in">
          <span>{statusMessage}</span>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            className="text-[#5EEAD4] hover:text-white cursor-pointer whitespace-nowrap font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Primary Visual Anchor: Topology Map + Traffic Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-7 hm-surface rounded-xl p-5 lg:p-6 flex flex-col">
          <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
            <div>
              <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                Live Attack-to-Decoy Topology
              </h2>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Real-time routing distribution from ingress traps to sandboxed honeypots
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('policy')}
              className="text-xs font-medium text-[#5EEAD4] hover:text-[#99F6E4] cursor-pointer whitespace-nowrap inline-flex items-center gap-1"
            >
              <span>Adjust weights</span>
              <ArrowRight className="w-3 h-3" />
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

        <div className="xl:col-span-5 hm-surface rounded-xl p-5 lg:p-6 flex flex-col">
          <div className="flex flex-wrap items-start justify-between gap-2 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
                Telemetry Volume
              </h2>
              <p className="text-xs text-[#94A3B8] mt-0.5">
                Request distribution over recent intervals
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[#94A3B8]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#38BDF8]" />
                Normal
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#F59E0B]" />
                Suspicious
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#F43F5E]" />
                Exploits
              </span>
            </div>
          </div>
          <div className="flex-1 min-h-[250px]">
            <ResponsiveContainer width="100%" height={250}>
              <AreaChart data={data.trafficTimeline}>
                <defs>
                  <linearGradient id="hmNormalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.38} />
                    <stop offset="100%" stopColor="#38BDF8" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="hmSuspGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F59E0B" stopOpacity={0.38} />
                    <stop offset="100%" stopColor="#F59E0B" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="hmExploitGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F43F5E" stopOpacity={0.48} />
                    <stop offset="100%" stopColor="#F43F5E" stopOpacity={0.04} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="rgba(148,163,184,0.1)"
                  vertical={false}
                />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#64748B', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: '#64748B', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  width={28}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'rgba(10, 15, 26, 0.96)',
                    borderColor: 'rgba(148,163,184,0.2)',
                    borderRadius: '10px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                    boxShadow: '0 16px 32px -12px rgba(0,0,0,0.8)',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="normal"
                  stackId="1"
                  stroke="#38BDF8"
                  strokeWidth={2}
                  fill="url(#hmNormalGrad)"
                  name="Normal"
                />
                <Area
                  type="monotone"
                  dataKey="suspicious"
                  stackId="1"
                  stroke="#F59E0B"
                  strokeWidth={2}
                  fill="url(#hmSuspGrad)"
                  name="Suspicious"
                />
                <Area
                  type="monotone"
                  dataKey="exploits"
                  stackId="1"
                  stroke="#F43F5E"
                  strokeWidth={2}
                  fill="url(#hmExploitGrad)"
                  name="Exploits"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* HoneyMux 2.0 Investigation Strip */}
      {data.v2 && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-7 hm-surface rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-400/10 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC] flex items-center gap-2">
                  <BookOpen className="w-4 h-4 text-[#2DD4BF]" />
                  <span>Recent Attack Stories</span>
                </h2>
                <p className="text-xs text-[#94A3B8] mt-0.5 tabular-nums">
                  {data.v2.open_incidents} open · {data.v2.new_incidents} new ·{' '}
                  {data.v2.high_priority_incidents} high priority
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('stories')}
                className="text-xs font-medium text-[#5EEAD4] hover:text-[#99F6E4] cursor-pointer whitespace-nowrap inline-flex items-center gap-1"
              >
                <span>View all</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            <div className="divide-y divide-slate-400/10">
              {data.v2.recent_incidents.length === 0 ? (
                <div className="px-6 py-10 text-center text-xs text-[#64748B]">
                  No correlated incidents yet. Trigger a live trap or run a scenario below.
                </div>
              ) : (
                data.v2.recent_incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="px-6 py-3.5 flex items-center justify-between gap-4 hover:bg-slate-800/30 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                        <span className="font-mono text-[#5EEAD4] font-semibold">
                          {inc.id}
                        </span>
                        <span className="text-[#334155]">·</span>
                        <span
                          className={`font-semibold capitalize ${
                            inc.severity === 'critical'
                              ? 'text-[#FDA4AF]'
                              : inc.severity === 'high'
                                ? 'text-[#FDBA74]'
                                : 'text-[#FCD34D]'
                          }`}
                        >
                          {inc.severity}
                        </span>
                        <span className="text-[#F8FAFC] font-medium truncate">
                          {inc.title}
                        </span>
                      </div>
                      <div className="text-[11px] text-[#64748B] mt-1 truncate">
                        {inc.website_name} · {inc.event_count} events
                        {inc.bait_interaction_count > 0
                          ? ` · ${inc.bait_interaction_count} bait hit(s)`
                          : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-xs">
                      {inc.session_ids[0] && (
                        <button
                          type="button"
                          onClick={() => onOpenReplay(inc.session_ids[0])}
                          className="text-[#94A3B8] hover:text-[#F8FAFC] cursor-pointer whitespace-nowrap transition-colors"
                        >
                          Replay
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onOpenIncident(inc.id)}
                        className="text-[#5EEAD4] hover:text-[#99F6E4] font-medium cursor-pointer whitespace-nowrap transition-colors"
                      >
                        Open Story
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="xl:col-span-5 hm-surface rounded-xl overflow-hidden flex flex-col">
            <div className="px-6 py-4 border-b border-slate-400/10 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F8FAFC] flex items-center gap-2">
                  <Target className="w-4 h-4 text-[#FBBF24]" />
                  <span>Recent Bait Interactions</span>
                </h2>
                <p className="text-xs text-[#94A3B8] mt-0.5 tabular-nums">
                  {data.v2.active_baits} active baits · {data.v2.total_bait_hits} total hits
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('baits')}
                className="text-xs font-medium text-[#5EEAD4] hover:text-[#99F6E4] cursor-pointer whitespace-nowrap inline-flex items-center gap-1"
              >
                <span>Bait Studio</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            </div>
            <div className="divide-y divide-slate-400/10 flex-1 flex flex-col justify-center">
              {data.v2.recent_bait_hits.length === 0 ? (
                <div className="px-6 py-10 text-center space-y-3">
                  <p className="text-xs text-[#64748B]">
                    No bait hits recorded yet. Fire any canary trap below or test a custom bait in Bait Studio.
                  </p>
                  <button
                    type="button"
                    onClick={() => onNavigate('baits')}
                    className="px-3.5 py-1.5 rounded-lg border border-slate-400/15 hover:border-[#2DD4BF]/40 text-xs font-medium text-[#E2E8F0] cursor-pointer transition-colors"
                  >
                    Open Bait Studio
                  </button>
                </div>
              ) : (
                data.v2.recent_bait_hits.slice(0, 5).map((hit) => (
                  <div
                    key={hit.id}
                    className="px-6 py-3.5 flex items-center justify-between gap-3 hover:bg-slate-800/30 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[#FCD34D] truncate">
                        {hit.bait_name}
                      </div>
                      <div className="font-mono text-[11px] text-[#64748B] truncate mt-0.5">
                        {hit.request_method} {hit.request_path}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-[11px]">
                      {hit.incident_id && (
                        <button
                          type="button"
                          onClick={() => onOpenIncident(hit.incident_id!)}
                          className="font-mono text-[#5EEAD4] hover:underline cursor-pointer"
                        >
                          {hit.incident_id}
                        </button>
                      )}
                      {hit.bait_asset_id && (
                        <button
                          type="button"
                          onClick={() => onOpenBait(hit.bait_asset_id!)}
                          className="text-[#94A3B8] hover:text-white cursor-pointer"
                        >
                          Inspect
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Live Trap Tester & Attack Simulator */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-6 hm-surface rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
              Live Canary Trap Routes
            </h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Fire a real HTTP request to any sandboxed trap route and watch it correlate instantly
            </p>
          </div>
          <div className="divide-y divide-slate-400/10">
            {LIVE_TRAPS.map((trap) => (
              <div
                key={trap.path}
                className="py-3 flex items-center justify-between gap-3 group"
              >
                <div className="min-w-0">
                  <div className="font-mono text-xs font-medium text-[#5EEAD4] group-hover:text-[#99F6E4] truncate transition-colors">
                    {trap.path}
                  </div>
                  <div className="text-xs text-[#64748B] truncate mt-0.5">
                    {trap.desc}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleFireLiveTrap(trap.path)}
                    disabled={triggeringTrap !== null}
                    className="px-3 py-1.5 rounded-lg bg-slate-800/70 hover:bg-[#0F2526] border border-slate-400/15 hover:border-[#2DD4BF]/45 text-xs font-medium text-[#F1F5F9] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors disabled:opacity-50"
                  >
                    {triggeringTrap === trap.path ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin text-[#5EEAD4]" />
                    ) : (
                      <Play className="w-3 h-3 text-[#5EEAD4] fill-current" />
                    )}
                    <span>Test Hit</span>
                  </button>
                  <a
                    href={trap.path}
                    target="_blank"
                    rel="noreferrer"
                    className="p-1.5 text-[#64748B] hover:text-[#F8FAFC] transition-colors"
                    title="Open trap URL"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="xl:col-span-6 hm-surface rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
              Controlled Scenario Simulator
            </h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Inject multi-event attack sequences aligned with Stage I &amp; II testbed scenarios
            </p>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            {PROBE_PRESETS.map((p) => {
              const Icon = p.icon;
              const isRunning = simulating === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  disabled={!canMutate || simulating !== null}
                  onClick={() => void handleSimulate(p.id)}
                  className="p-3.5 rounded-xl bg-[#0A101B]/80 hover:bg-[#101C2C] border border-slate-400/12 hover:border-[#2DD4BF]/40 text-left transition-all cursor-pointer disabled:opacity-45 group"
                >
                  <Icon
                    className={`w-4 h-4 mb-2 ${
                      isRunning
                        ? 'text-[#5EEAD4] animate-spin'
                        : p.id === 'benign'
                          ? 'text-[#34D399]'
                          : 'text-[#94A3B8] group-hover:text-[#5EEAD4]'
                    } transition-colors`}
                  />
                  <div className="text-xs font-semibold text-[#F1F5F9]">
                    {isRunning ? 'Running…' : p.label}
                  </div>
                  <div className="text-[11px] text-[#64748B] mt-0.5">{p.desc}</div>
                </button>
              );
            })}
          </div>
          {!canMutate && (
            <p className="text-xs text-[#64748B] mt-4">
              Viewer role is read-only. Ask an admin to grant Analyst access to run simulations.
            </p>
          )}
        </div>
      </div>

      {/* Security Alerts Table */}
      <div className="hm-surface rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-400/10 flex items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-[#F8FAFC]">
              Recent Security Alerts
            </h2>
            <p className="text-xs text-[#94A3B8] tabular-nums">
              {data.summary.open_alerts} open · Linked to adaptive decoy routing
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#080D16]/75 text-[#94A3B8] border-b border-slate-400/10">
              <tr>
                <th className="text-left font-medium px-6 py-3">Severity</th>
                <th className="text-left font-medium px-4 py-3">Alert</th>
                <th className="text-left font-medium px-4 py-3">Source</th>
                <th className="text-left font-medium px-4 py-3">Selected Decoy</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-6 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-400/10">
              {data.alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-6 py-10 text-center text-[#64748B]">
                    No security alerts logged yet. Trigger a live trap or run a scenario above.
                  </td>
                </tr>
              ) : (
                data.alerts.slice(0, 10).map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/30 transition-colors">
                    <td
                      className={`px-6 py-3.5 font-semibold capitalize whitespace-nowrap ${
                        a.severity === 'critical'
                          ? 'text-[#FDA4AF]'
                          : a.severity === 'high'
                            ? 'text-[#FDBA74]'
                            : 'text-[#FCD34D]'
                      }`}
                    >
                      {a.severity}
                    </td>
                    <td className="px-4 py-3.5 text-[#F1F5F9]">
                      <div className="font-medium">{a.title}</div>
                      <div className="text-[#64748B] font-mono text-[11px] mt-0.5">
                        {a.website_name}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[#94A3B8]">
                      {a.source_pseudonym}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[#5EEAD4]">
                      {a.recommended_decoy}
                    </td>
                    <td className="px-4 py-3.5 text-[#CBD5E1] capitalize">{a.status}</td>
                    <td className="px-6 py-3.5 text-right">
                      {a.status === 'open' && canMutate ? (
                        <button
                          type="button"
                          onClick={() => void handleAckAlert(a.id)}
                          className="text-[#5EEAD4] hover:text-[#99F6E4] font-medium inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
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
