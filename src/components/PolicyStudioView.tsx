import React, { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Save } from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type { BehaviourProfile, SelectionDecision } from '../types/deception.ts';
import { authFetch } from '../lib/firebase.ts';

interface PolicyStudioViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
}

export function PolicyStudioView({ data, onRefresh }: PolicyStudioViewProps) {
  const [weights, setWeights] = useState(data.policyConfig.weights);
  const [profilerMode, setProfilerMode] = useState(data.policyConfig.profiler_mode);
  const [cpu, setCpu] = useState(data.context.host_cpu_utilization);
  const [criticality, setCriticality] = useState(data.context.asset_criticality);
  const [alertSeverity, setAlertSeverity] = useState(data.context.current_alert_severity);
  const [highApproved, setHighApproved] = useState(data.context.high_interaction_approved);
  const [missingContext, setMissingContext] = useState(data.context.missing_context);
  const [zone, setZone] = useState(data.context.network_zone);
  const [selectedSessionId, setSelectedSessionId] = useState<string>(
    data.sessions[0]?.session_id || '',
  );
  const [preview, setPreview] = useState<{
    profile: BehaviourProfile;
    decision: SelectionDecision;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const isAdmin = data.user.role === 'admin';

  useEffect(() => {
    let active = true;
    const timer = setTimeout(async () => {
      try {
        const resp = await authFetch('/api/policy/preview', {
          method: 'POST',
          body: JSON.stringify({
            session_id: selectedSessionId || undefined,
            weights,
            profiler_mode: profilerMode,
            host_cpu_utilization: cpu,
            asset_criticality: criticality,
            current_alert_severity: alertSeverity,
            high_interaction_approved: highApproved,
            missing_context: missingContext,
            network_zone: zone,
          }),
        });
        if (!resp.ok) return;
        const json = (await resp.json()) as {
          profile?: BehaviourProfile;
          decision?: SelectionDecision | null;
        };
        if (active && json.decision && json.profile) {
          setPreview({ profile: json.profile, decision: json.decision });
        }
      } catch {
        // Silent during rapid slider drag
      }
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [weights, profilerMode, cpu, criticality, alertSeverity, highApproved, missingContext, zone, selectedSessionId]);

  const handleSave = async () => {
    if (!isAdmin) return;
    setSaving(true);
    setMessage(null);
    try {
      const [pResp, cResp] = await Promise.all([
        authFetch('/api/policy', {
          method: 'PUT',
          body: JSON.stringify({
            weights,
            normalize_weights: true,
            profiler_mode: profilerMode,
          }),
        }),
        authFetch('/api/context', {
          method: 'PUT',
          body: JSON.stringify({
            host_cpu_utilization: cpu,
            asset_criticality: criticality,
            current_alert_severity: alertSeverity,
            high_interaction_approved: highApproved,
            missing_context: missingContext,
            network_zone: zone,
            updated_note: 'Updated from Policy & Context Studio',
          }),
        }),
      ]);
      if (!pResp.ok || !cResp.ok) throw new Error('Save failed.');
      setMessage('Policy weights and versioned context snapshot saved to PostgreSQL.');
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Save error.');
    } finally {
      setSaving(false);
    }
  };

  const wActive = preview?.decision.weights || weights;
  const chartData = (preview?.decision.candidates_ranked || []).map((c) => ({
    name: c.decoy_id.replace(/_/g, ' '),
    B: Number((wActive.w1 * c.breakdown.B).toFixed(3)),
    C: Number((wActive.w2 * c.breakdown.C).toFixed(3)),
    T: Number((wActive.w3 * c.breakdown.T).toFixed(3)),
    K: Number((-(wActive.w4 * c.breakdown.K)).toFixed(3)),
    total: c.score,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-[#F1F5F9]">
            Policy &amp; Context Counterfactual Studio
          </h2>
          <p className="text-xs text-[#94A3B8] mt-1 font-mono">
            S(h | b, c) = w1·B(h, b) + w2·C(h, c) + w3·T(h) − w4·K(h) · Score is a ranking metric, not a probability
          </p>
        </div>
        <button
          type="button"
          disabled={!isAdmin || saving}
          onClick={() => void handleSave()}
          className="px-4 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-45"
        >
          <Save className="w-3.5 h-3.5" />
          <span>{saving ? 'Saving...' : 'Save Policy & Context'}</span>
        </button>
      </div>

      {!isAdmin && (
        <div className="text-xs text-[#94A3B8] bg-[#0E1420] border border-[#1E293B] rounded-lg px-4 py-2.5">
          Interactive simulation is open to all roles. Saving permanent changes requires Admin role.
        </div>
      )}

      {message && (
        <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-lg px-4 py-3 text-xs">
          {message}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Sliders Panel */}
        <div className="xl:col-span-5 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 space-y-5">
          <div>
            <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
              Target Session to Inspect
            </label>
            <select
              value={selectedSessionId}
              onChange={(e) => setSelectedSessionId(e.target.value)}
              className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-[#1E293B] text-xs text-[#F1F5F9] font-mono focus:outline-none focus:border-[#14B8A6]"
            >
              {data.sessions.map((s) => (
                <option key={s.session_id} value={s.session_id}>
                  {s.source_pseudonym} · {s.features.primary_service} · {s.features.event_count} events
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">Profiler Model</label>
              <select
                value={profilerMode}
                onChange={(e) => setProfilerMode(e.target.value as typeof profilerMode)}
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-[#1E293B] text-xs text-[#F1F5F9]"
              >
                <option value="gbdt_lightgbm_v1">GBDT (LightGBM-style)</option>
                <option value="logreg_ml_v1">Multinomial LogReg</option>
                <option value="rule_engine_v1">Rule Engine Baseline</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">Network Zone</label>
              <select
                value={zone}
                onChange={(e) => setZone(e.target.value as typeof zone)}
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-[#1E293B] text-xs text-[#F1F5F9]"
              >
                <option value="dmz">dmz</option>
                <option value="internal">internal</option>
                <option value="research_lab">research_lab</option>
              </select>
            </div>
          </div>

          <div className="space-y-3 pt-2 border-t border-[#1E293B]">
            <div className="text-xs font-semibold text-[#E2E8F0]">Scoring Weights</div>
            {([
              ['w1', 'w1 · Behaviour Fit B(h,b)'],
              ['w2', 'w2 · Context Relevance C(h,c)'],
              ['w3', 'w3 · Telemetry Value T(h)'],
              ['w4', 'w4 · Cost / Risk Penalty K(h)'],
            ] as const).map(([key, label]) => (
              <div key={key} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="text-[#94A3B8]">{label}</span>
                  <span className="font-mono tabular-nums text-[#2DD4BF]">
                    {weights[key].toFixed(2)}
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={weights[key]}
                  onChange={(e) => setWeights({ ...weights, [key]: Number(e.target.value) })}
                  className="w-full accent-[#14B8A6]"
                />
              </div>
            ))}
          </div>

          <div className="space-y-3 pt-2 border-t border-[#1E293B]">
            <div className="text-xs font-semibold text-[#E2E8F0]">Environment Context</div>
            {[
              { label: 'Host CPU Utilization', val: cpu, set: setCpu },
              { label: 'Asset Criticality', val: criticality, set: setCriticality },
              { label: 'Current Alert Severity', val: alertSeverity, set: setAlertSeverity },
            ].map((s) => (
              <div key={s.label} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="text-[#94A3B8]">{s.label}</span>
                  <span className={`font-mono tabular-nums ${s.label.includes('CPU') && s.val > 0.85 ? 'text-[#F87171]' : 'text-[#E2E8F0]'}`}>
                    {Math.round(s.val * 100)}%
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={s.val}
                  onChange={(e) => s.set(Number(e.target.value))}
                  className="w-full accent-[#14B8A6]"
                />
              </div>
            ))}

            <div className="pt-2 space-y-2 text-xs">
              <label className="flex items-center gap-2.5 text-[#CBD5E1] cursor-pointer">
                <input
                  type="checkbox"
                  checked={highApproved}
                  onChange={(e) => setHighApproved(e.target.checked)}
                  className="accent-[#14B8A6]"
                />
                <span>Approve High-Interaction KVM VM (Scope Gate 5.6)</span>
              </label>
              <label className="flex items-center gap-2.5 text-[#CBD5E1] cursor-pointer">
                <input
                  type="checkbox"
                  checked={missingContext}
                  onChange={(e) => setMissingContext(e.target.checked)}
                  className="accent-[#F59E0B]"
                />
                <span>Simulate Missing Context Fallback</span>
              </label>
            </div>
          </div>
        </div>

        {/* Live Breakdown & Explainability */}
        <div className="xl:col-span-7 space-y-6">
          <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2 mb-4">
              <div>
                <div className="text-xs text-[#94A3B8]">Recommended Selection</div>
                <div className="font-mono text-xl font-semibold text-[#2DD4BF] mt-0.5">
                  {preview?.decision.selected_decoy || '—'}
                </div>
              </div>
              {preview && (
                <div className="text-right text-xs text-[#94A3B8]">
                  <div>
                    Stage: <span className="text-[#F1F5F9] font-medium">{preview.profile.stage}</span>
                  </div>
                  <div className="font-mono tabular-nums">
                    Confidence {(preview.profile.confidence * 100).toFixed(1)}%
                  </div>
                </div>
              )}
            </div>
            {preview && (
              <p className="text-xs text-[#CBD5E1] leading-relaxed mb-4">
                {preview.decision.rationale}
              </p>
            )}
            <div className="h-[220px]">
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={chartData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" horizontal={false} />
                  <XAxis type="number" tick={{ fill: '#64748B', fontSize: 11 }} axisLine={false} />
                  <YAxis type="category" dataKey="name" width={115} tick={{ fill: '#CBD5E1', fontSize: 11 }} axisLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B111C',
                      borderColor: '#1E293B',
                      fontSize: '12px',
                      color: '#F1F5F9',
                    }}
                  />
                  <Bar dataKey="B" stackId="a" fill="#14B8A6" name="w1·B Behaviour" />
                  <Bar dataKey="C" stackId="a" fill="#3B82F6" name="w2·C Context" />
                  <Bar dataKey="T" stackId="a" fill="#8B5CF6" name="w3·T Telemetry" />
                  <Bar dataKey="K" stackId="a" fill="#EF4444" name="−w4·K Cost/Risk" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
            <div className="px-5 py-3 border-b border-[#1E293B] text-sm font-semibold text-[#F1F5F9]">
              Gated &amp; Rejected Candidates
            </div>
            <div className="divide-y divide-[#1E293B] text-xs">
              {(preview?.decision.rejected_candidates || []).length === 0 ? (
                <div className="px-5 py-4 text-[#64748B]">
                  All candidate decoys passed allowlist, health, CPU, and Scope Gate 5.6 checks.
                </div>
              ) : (
                preview!.decision.rejected_candidates.map((r) => (
                  <div key={r.decoy_id} className="px-5 py-3 flex items-center justify-between gap-4">
                    <div>
                      <span className="font-mono text-[#F87171]">{r.decoy_id}</span>
                      <span className="text-[#94A3B8] ml-2">{r.reason}</span>
                    </div>
                    <span className="font-mono text-[11px] text-[#FBBF24] shrink-0">{r.gate}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
