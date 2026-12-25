import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  BookOpen,
  Check,
  Copy,
  Download,
  Film,
  Link2,
  MessageSquarePlus,
  RefreshCw,
  Search,
  Sparkles,
  Target,
  Unlink2,
} from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type {
  IncidentDetailPayload,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
} from '../types/v2.ts';
import { authFetch } from '../lib/firebase.ts';

interface AttackStoriesViewProps {
  data: OverviewPayload;
  initialIncidentId?: string | null;
  onClearInitial?: () => void;
  onOpenReplay: (sessionId: string) => void;
  onOpenBait: (baitId: string) => void;
  onRefreshOverview: () => Promise<void>;
}

const SEVERITY_GLOW: Record<IncidentSeverity, string> = {
  critical: 'hm-glow-rose',
  high: 'hm-glow-amber',
  medium: 'hm-glow-amber',
  low: 'hm-glow-sky',
};

const SEVERITY_TEXT: Record<IncidentSeverity, string> = {
  critical: 'text-[#F87171]',
  high: 'text-[#FB923C]',
  medium: 'text-[#FBBF24]',
  low: 'text-[#94A3B8]',
};

const STATUS_TEXT: Record<IncidentStatus, string> = {
  new: 'text-[#2DD4BF]',
  investigating: 'text-[#FBBF24]',
  resolved: 'text-[#34D399]',
  dismissed: 'text-[#64748B]',
};

export function AttackStoriesView({
  data,
  initialIncidentId,
  onClearInitial,
  onOpenReplay,
  onOpenBait,
  onRefreshOverview,
}: AttackStoriesViewProps) {
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';

  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [websiteFilter, setWebsiteFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [attackFilter, setAttackFilter] = useState('all');
  const [dateFrom, setDateFrom] = useState('');

  // Selected detail
  const [selectedId, setSelectedId] = useState<string | null>(initialIncidentId ?? null);
  const [detail, setDetail] = useState<IncidentDetailPayload | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Actions
  const [explaining, setExplaining] = useState(false);
  const [explainNotice, setExplainNotice] = useState<string | null>(null);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [noteBody, setNoteBody] = useState('');
  const [savingNote, setSavingNote] = useState(false);
  const [linkTargetId, setLinkTargetId] = useState('');
  const [linkReason, setLinkReason] = useState('');
  const [updatingStatus, setUpdatingStatus] = useState(false);

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const qs = new URLSearchParams();
      if (search.trim()) qs.set('search', search.trim());
      if (websiteFilter !== 'all') qs.set('websiteId', websiteFilter);
      if (severityFilter !== 'all') qs.set('severity', severityFilter);
      if (statusFilter !== 'all') qs.set('status', statusFilter);
      if (attackFilter !== 'all') qs.set('attackType', attackFilter);
      if (dateFrom) qs.set('dateFrom', dateFrom);
      qs.set('limit', '100');

      const resp = await authFetch(`/api/incidents?${qs.toString()}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = (await resp.json()) as { items: IncidentRecord[]; total: number };
      setIncidents(json.items);
      setTotal(json.total);
    } catch (err) {
      setListError(err instanceof Error ? err.message : 'Unable to load attack stories.');
    } finally {
      setLoadingList(false);
    }
  }, [search, websiteFilter, severityFilter, statusFilter, attackFilter, dateFrom]);

  const loadDetail = useCallback(async (id: string) => {
    setLoadingDetail(true);
    setDetailError(null);
    setExplainNotice(null);
    try {
      const resp = await authFetch(`/api/incidents/${encodeURIComponent(id)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setDetail((await resp.json()) as IncidentDetailPayload);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : 'Failed to load incident.');
      setDetail(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (initialIncidentId) {
      setSelectedId(initialIncidentId);
      onClearInitial?.();
    }
  }, [initialIncidentId, onClearInitial]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const attackTypeOptions = useMemo(() => {
    const s = new Set<string>();
    for (const inc of incidents) {
      for (const t of inc.attack_types) s.add(t);
    }
    return Array.from(s).sort();
  }, [incidents]);

  const handleStatusChange = async (nextStatus: IncidentStatus) => {
    if (!detail || !canMutate) return;
    setUpdatingStatus(true);
    try {
      const resp = await authFetch(`/api/incidents/${detail.incident.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      if (!resp.ok) throw new Error('Could not update status.');
      await Promise.all([loadDetail(detail.incident.id), loadList(), onRefreshOverview()]);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : 'Status update failed.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleExplain = async (mode: 'ai' | 'rules') => {
    if (!detail || !canMutate) return;
    setExplaining(true);
    setExplainNotice(null);
    try {
      const resp = await authFetch(`/api/incidents/${detail.incident.id}/explain`, {
        method: 'POST',
        body: JSON.stringify({ mode }),
      });
      if (!resp.ok) throw new Error('Explanation request failed.');
      const res = (await resp.json()) as {
        explanation: IncidentDetailPayload['explanation'];
        fallbackReason?: string;
      };
      if (mode === 'ai' && res.explanation?.source === 'rules_fallback') {
        setExplainNotice(
          `AI explanation unavailable (${res.fallbackReason || 'offline'}). Saved deterministic rules-based explanation instead.`,
        );
      } else if (res.explanation?.source === 'gemini_ai') {
        setExplainNotice(`Generated with ${res.explanation.model_version} from redacted incident evidence.`);
      } else {
        setExplainNotice('Refreshed deterministic rules-based explanation.');
      }
      await loadDetail(detail.incident.id);
    } catch (err) {
      setExplainNotice(err instanceof Error ? err.message : 'Failed to generate explanation.');
    } finally {
      setExplaining(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !canMutate || !noteBody.trim()) return;
    setSavingNote(true);
    try {
      const resp = await authFetch(`/api/incidents/${detail.incident.id}/notes`, {
        method: 'POST',
        body: JSON.stringify({ body: noteBody.trim() }),
      });
      if (!resp.ok) throw new Error('Failed to save note.');
      setNoteBody('');
      await loadDetail(detail.incident.id);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : 'Note save failed.');
    } finally {
      setSavingNote(false);
    }
  };

  const handleLinkIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !canMutate || !linkTargetId.trim()) return;
    try {
      const resp = await authFetch(`/api/incidents/${detail.incident.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          link_incident_id: linkTargetId.trim(),
          reason: linkReason.trim() || undefined,
        }),
      });
      if (!resp.ok) {
        const err = (await resp.json().catch(() => ({}))) as { error?: string };
        throw new Error(err.error || 'Could not link incident.');
      }
      setLinkTargetId('');
      setLinkReason('');
      await loadDetail(detail.incident.id);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : 'Link failed.');
    }
  };

  const handleUnlinkIncident = async (otherId: string) => {
    if (!detail || !canMutate) return;
    await authFetch(`/api/incidents/${detail.incident.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ unlink_incident_id: otherId }),
    });
    await loadDetail(detail.incident.id);
  };

  const handleCopySummary = async () => {
    if (!detail) return;
    const exp = detail.explanation;
    const text = [
      `HoneyMux 2.0 Incident ${detail.incident.id}: ${detail.incident.title}`,
      `Website: ${detail.incident.website_name} | Severity: ${detail.incident.severity.toUpperCase()} | Status: ${detail.incident.status}`,
      `Visitor: ${detail.incident.source_pseudonym} | Events: ${detail.incident.event_count} | Bait hits: ${detail.incident.bait_interaction_count}`,
      '',
      exp?.narrative || detail.incident.rule_summary.narrative,
      '',
      `Assessment: ${exp?.assessment || detail.incident.rule_summary.assessment}`,
    ].join('\n');
    await navigator.clipboard.writeText(text);
    setCopiedSummary(true);
    setTimeout(() => setCopiedSummary(false), 1800);
  };

  const handleDownloadReport = async (format: 'md' | 'json') => {
    if (!detail) return;
    const resp = await authFetch(
      `/api/incidents/${encodeURIComponent(detail.incident.id)}/report?format=${format}`,
    );
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${detail.incident.id.toLowerCase()}-report.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  /* --------------------------- Detail View --------------------------- */
  if (selectedId) {
    const exp = detail?.explanation ?? null;
    const summary = exp ?? detail?.incident.rule_summary ?? null;
    const firstSessionId =
      detail?.incident.session_ids[0] ||
      detail?.events.find((e) => e.session_id)?.session_id ||
      null;

    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setSelectedId(null)}
            className="text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Attack Stories</span>
          </button>

          {detail && (
            <div className="flex flex-wrap items-center gap-2">
              {firstSessionId && (
                <button
                  type="button"
                  onClick={() => onOpenReplay(firstSessionId)}
                  className="px-3 py-1.5 rounded-lg bg-[#14B8A6]/12 border border-[#14B8A6]/35 hover:border-[#2DD4BF] hover:bg-[#14B8A6]/20 text-xs font-medium text-[#5EEAD4] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
                >
                  <Film className="w-3.5 h-3.5" />
                  <span>Open Replay</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleCopySummary()}
                className="px-3 py-1.5 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
              >
                {copiedSummary ? <Check className="w-3.5 h-3.5 text-[#34D399]" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedSummary ? 'Copied' : 'Copy Summary'}</span>
              </button>
              <button
                type="button"
                onClick={() => void handleDownloadReport('md')}
                className="px-3 py-1.5 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Report (.md)</span>
              </button>
              <button
                type="button"
                onClick={() => void handleDownloadReport('json')}
                className="px-3 py-1.5 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
              >
                <span>JSON</span>
              </button>
            </div>
          )}
        </div>

        {detailError && (
          <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
            {detailError}
          </div>
        )}

        {loadingDetail && !detail ? (
          <div className="h-64 rounded-xl hm-surface animate-pulse" />
        ) : detail ? (
          <>
            {/* Overview Header */}
            <div className={`hm-surface ${SEVERITY_GLOW[detail.incident.severity]} rounded-xl p-6`}>
              <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
                <div className="space-y-2 min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono">
                    <span className="text-[#2DD4BF] font-semibold">{detail.incident.id}</span>
                    <span className="text-slate-600">·</span>
                    <span className={`font-semibold uppercase ${SEVERITY_TEXT[detail.incident.severity]}`}>
                      {detail.incident.severity}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className={`capitalize ${STATUS_TEXT[detail.incident.status]}`}>
                      {detail.incident.status}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="text-[#CBD5E1]">{detail.incident.website_name}</span>
                  </div>
                  <h1 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">
                    {detail.incident.title}
                  </h1>
                  <p className="text-xs text-[#94A3B8] font-mono tabular-nums">
                    Visitor {detail.incident.source_pseudonym} · {detail.incident.event_count} events ·{' '}
                    {detail.incident.bait_interaction_count} bait hit(s) · First{' '}
                    {detail.incident.first_seen_at.replace('T', ' ').slice(0, 19)} UTC · Last{' '}
                    {detail.incident.last_seen_at.replace('T', ' ').slice(0, 19)} UTC
                  </p>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <label className="text-xs text-[#94A3B8]" htmlFor="incident-status-select">
                    Status
                  </label>
                  <select
                    id="incident-status-select"
                    disabled={!canMutate || updatingStatus}
                    value={detail.incident.status}
                    onChange={(e) => void handleStatusChange(e.target.value as IncidentStatus)}
                    className="bg-[#0B111C] border border-slate-400/20 hover:border-slate-300/35 rounded-lg px-3 py-1.5 text-xs text-[#F1F5F9] cursor-pointer disabled:opacity-50 outline-none focus:border-[#2DD4BF]"
                  >
                    <option value="new">New</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="dismissed">Dismissed</option>
                  </select>
                </div>
              </div>
            </div>

            {/* Plain-Language Hybrid Story */}
            <div className="hm-surface hm-glow-teal rounded-xl p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="font-display text-base font-bold text-[#F8FAFC] flex items-center gap-2">
                    <BookOpen className="w-4 h-4 text-[#2DD4BF]" />
                    <span>Attack Story</span>
                  </h2>
                  <p className="text-xs text-[#94A3B8] mt-0.5">
                    Source:{' '}
                    {exp?.source === 'gemini_ai'
                      ? `Gemini AI (${exp.model_version})`
                      : 'Deterministic rules engine (offline fallback)'}
                    {exp ? ` · Updated ${exp.generated_at.replace('T', ' ').slice(0, 16)} UTC` : ''}
                  </p>
                </div>
                {canMutate && (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={explaining}
                      onClick={() => void handleExplain('rules')}
                      className="px-3 py-1.5 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50 transition-colors"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${explaining ? 'animate-spin' : ''}`} />
                      <span>Rebuild Rules Story</span>
                    </button>
                    <button
                      type="button"
                      disabled={explaining}
                      onClick={() => void handleExplain('ai')}
                      className="hm-btn-primary px-3.5 py-1.5 rounded-lg text-xs inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      <span>{explaining ? 'Generating...' : 'Explain with AI'}</span>
                    </button>
                  </div>
                )}
              </div>

              {explainNotice && (
                <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-md px-3.5 py-2.5 text-xs">
                  {explainNotice}
                </div>
              )}

              <p className="text-sm text-[#E2E8F0] leading-relaxed max-w-4xl">
                {summary?.narrative}
              </p>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 pt-4 border-t border-slate-400/10">
                <div className="space-y-2.5 pt-2.5 border-t border-emerald-400/40">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#34D399]">
                    Observed Facts
                  </div>
                  <ul className="space-y-1.5 text-xs text-[#CBD5E1] leading-relaxed">
                    {(summary?.observed_facts ?? []).map((fact, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span className="text-emerald-400/70 shrink-0">•</span>
                        <span>{fact}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-2.5 pt-2.5 border-t border-amber-400/40">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#FBBF24]">
                    Inferred Interpretations
                  </div>
                  <ul className="space-y-1.5 text-xs text-[#CBD5E1] leading-relaxed">
                    {(summary?.inferred_interpretations ?? []).map((item, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span className="text-amber-400/70 shrink-0">•</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-2.5 pt-2.5 border-t border-slate-400/30">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Unknown / Not Captured
                  </div>
                  <ul className="space-y-1.5 text-xs text-[#94A3B8] leading-relaxed">
                    {(summary?.unknown_missing ?? []).map((item, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span className="text-slate-500 shrink-0">•</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-4 border-t border-slate-400/10">
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold text-[#F8FAFC]">Why This Was Flagged</div>
                  <p className="text-xs text-[#CBD5E1] leading-relaxed">{summary?.assessment}</p>
                </div>
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold text-[#F8FAFC]">Suggested Next Steps</div>
                  <ul className="space-y-1 text-xs text-[#CBD5E1] leading-relaxed">
                    {(summary?.recommendations ?? []).map((rec, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span className="text-teal-400/75 shrink-0">•</span>
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            {/* Chronological Timeline & Evidence */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
              <div className="xl:col-span-8 hm-surface rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-400/10 flex items-center justify-between gap-2">
                  <div>
                    <h2 className="font-display text-base font-bold text-[#F8FAFC]">
                      Chronological Evidence Timeline
                    </h2>
                    <p className="text-xs text-[#94A3B8] mt-0.5">
                      Real persisted events linked to {detail.incident.id} (sensitive values redacted)
                    </p>
                  </div>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
                      <tr>
                        <th className="text-left font-medium px-4 py-2.5">Time (UTC)</th>
                        <th className="text-left font-medium px-3 py-2.5">Request</th>
                        <th className="text-left font-medium px-3 py-2.5">Detector</th>
                        <th className="text-left font-medium px-3 py-2.5">Evidence ID</th>
                        <th className="text-right font-medium px-4 py-2.5">Session</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-400/8">
                      {detail.events.map((ev) => (
                        <tr key={ev.event_id} className="hover:bg-slate-800/35 transition-colors">
                          <td className="px-4 py-2.5 font-mono text-[#94A3B8] whitespace-nowrap tabular-nums">
                            {ev.event_time.replace('T', ' ').slice(11, 19)}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="font-mono text-[#E2E8F0] truncate max-w-[260px]">
                              <span className="text-[#64748B] mr-1.5">{ev.method}</span>
                              {ev.path}
                            </div>
                            {ev.bait_name && (
                              <div className="text-[11px] text-[#FBBF24] mt-0.5">
                                Bait hit: {ev.bait_name}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 text-[#CBD5E1] font-mono text-[11px]">
                            {ev.event_type}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px] text-[#64748B]">
                            {ev.event_id.slice(0, 14)}
                          </td>
                          <td className="px-4 py-2.5 text-right whitespace-nowrap">
                            {ev.session_id ? (
                              <button
                                type="button"
                                onClick={() => onOpenReplay(ev.session_id!)}
                                className="text-[#2DD4BF] hover:underline font-mono text-[11px] cursor-pointer"
                              >
                                Replay
                              </button>
                            ) : (
                              <span className="text-[#64748B]">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Right Column: Bait Hits + Linked Incidents */}
              <div className="xl:col-span-4 space-y-5">
                <div className="hm-surface hm-glow-amber rounded-xl p-5 space-y-3">
                  <h2 className="font-display text-sm font-bold text-[#F8FAFC] flex items-center gap-2">
                    <Target className="w-4 h-4 text-[#FBBF24]" />
                    <span>Associated Bait Interactions</span>
                  </h2>
                  {detail.bait_interactions.length === 0 ? (
                    <p className="text-xs text-[#64748B]">
                      No controlled bait asset was triggered during this incident.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-400/10">
                      {detail.bait_interactions.map((hit) => (
                        <div key={hit.id} className="py-2.5 space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-[#FBBF24] truncate">
                              {hit.bait_name}
                            </span>
                            {hit.bait_asset_id && (
                              <button
                                type="button"
                                onClick={() => onOpenBait(hit.bait_asset_id!)}
                                className="text-[11px] text-[#2DD4BF] hover:underline whitespace-nowrap cursor-pointer"
                              >
                                View bait
                              </button>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-[#94A3B8] truncate">
                            {hit.request_method} {hit.request_path}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Manual Incident Linking */}
                <div className="hm-surface rounded-xl p-5 space-y-3">
                  <h2 className="font-display text-sm font-bold text-[#F8FAFC] flex items-center gap-2">
                    <Link2 className="w-4 h-4 text-[#2DD4BF]" />
                    <span>Manually Linked Incidents</span>
                  </h2>
                  {detail.linked_incidents.length === 0 ? (
                    <p className="text-xs text-[#64748B]">
                      No manual links. Separate visitors are never merged automatically.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-400/10">
                      {detail.linked_incidents.map((li) => (
                        <div key={li.id} className="py-2 flex items-center justify-between gap-2">
                          <button
                            type="button"
                            onClick={() => setSelectedId(li.id)}
                            className="text-left min-w-0 cursor-pointer"
                          >
                            <div className="font-mono text-xs text-[#2DD4BF]">{li.id}</div>
                            <div className="text-[11px] text-[#94A3B8] truncate">{li.title}</div>
                          </button>
                          {canMutate && (
                            <button
                              type="button"
                              onClick={() => void handleUnlinkIncident(li.id)}
                              className="p-1 text-[#64748B] hover:text-[#F87171] cursor-pointer"
                              title="Unlink incident"
                            >
                              <Unlink2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  {canMutate && (
                    <form onSubmit={(e) => void handleLinkIncident(e)} className="pt-2 space-y-2">
                      <input
                        type="text"
                        value={linkTargetId}
                        onChange={(e) => setLinkTargetId(e.target.value)}
                        placeholder="Incident ID (e.g. HM-1002)"
                        className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                      />
                      <input
                        type="text"
                        value={linkReason}
                        onChange={(e) => setLinkReason(e.target.value)}
                        placeholder="Evidence-backed reason"
                        className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                      />
                      <button
                        type="submit"
                        className="w-full px-3 py-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-[#2DD4BF]/50 text-xs font-medium text-[#E2E8F0] cursor-pointer transition-colors"
                      >
                        Link Incident
                      </button>
                    </form>
                  )}
                </div>
              </div>
            </div>

            {/* Analyst Notes */}
            <div className="hm-surface rounded-xl p-5 space-y-4">
              <h2 className="font-display text-sm font-bold text-[#F8FAFC] flex items-center gap-2">
                <MessageSquarePlus className="w-4 h-4 text-[#2DD4BF]" />
                <span>Investigation Notes &amp; History</span>
              </h2>

              {canMutate && (
                <form onSubmit={(e) => void handleAddNote(e)} className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={noteBody}
                    onChange={(e) => setNoteBody(e.target.value)}
                    placeholder="Record analyst observation, verification step, or follow-up..."
                    className="flex-1 bg-[#0B111C] border border-slate-400/15 rounded-lg px-3.5 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                  />
                  <button
                    type="submit"
                    disabled={savingNote || !noteBody.trim()}
                    className="hm-btn-primary px-4 py-2 rounded-lg text-xs cursor-pointer whitespace-nowrap disabled:opacity-45"
                  >
                    {savingNote ? 'Saving...' : 'Add Note'}
                  </button>
                </form>
              )}

              {detail.notes.length === 0 ? (
                <p className="text-xs text-[#64748B]">No analyst notes logged yet.</p>
              ) : (
                <div className="divide-y divide-slate-400/10">
                  {detail.notes.map((n) => (
                    <div key={n.id} className="py-3 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#94A3B8]">
                        <span className="text-[#E2E8F0]">{n.author_email}</span>
                        <span>·</span>
                        <span className="capitalize">{n.author_role}</span>
                        <span>·</span>
                        <span className="text-[#64748B]">{n.note_type.replace('_', ' ')}</span>
                        <span>·</span>
                        <span className="text-[#64748B]">
                          {n.created_at.replace('T', ' ').slice(0, 19)} UTC
                        </span>
                      </div>
                      <p className="text-xs text-[#CBD5E1]">{n.body}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        ) : null}
      </div>
    );
  }

  /* ---------------------------- List View ---------------------------- */
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">Attack Stories</h1>
          <p className="text-xs text-[#94A3B8] mt-1">
            Related suspicious events grouped per website and pseudonymized visitor into explainable incidents.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadList()}
          className="px-3.5 py-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingList ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filters */}
      <div className="hm-surface rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="relative lg:col-span-2">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search ID, title, visitor, or site..."
            className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg pl-8 pr-3 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
          />
        </div>
        <select
          value={websiteFilter}
          onChange={(e) => setWebsiteFilter(e.target.value)}
          className="bg-[#0B111C] border border-slate-400/15 rounded-lg px-2.5 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
        >
          <option value="all">All websites</option>
          <option value="global">Live Trap Gateway</option>
          {data.websites.map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}
            </option>
          ))}
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="bg-[#0B111C] border border-slate-400/15 rounded-lg px-2.5 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="bg-[#0B111C] border border-slate-400/15 rounded-lg px-2.5 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
        >
          <option value="all">All statuses</option>
          <option value="new">New</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
        </select>
        <div className="flex gap-2">
          <select
            value={attackFilter}
            onChange={(e) => setAttackFilter(e.target.value)}
            className="flex-1 min-w-0 bg-[#0B111C] border border-slate-400/15 rounded-lg px-2 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
          >
            <option value="all">All attacks</option>
            {attackTypeOptions.map((t) => (
              <option key={t} value={t}>
                {t.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="w-28 bg-[#0B111C] border border-slate-400/15 rounded-lg px-2 py-2 text-xs text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
            title="From date"
          />
        </div>
      </div>

      {listError && (
        <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
          {listError}
        </div>
      )}

      {/* Table */}
      <div className="hm-surface rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-400/10 text-xs text-[#94A3B8] tabular-nums">
          {total} incident{total === 1 ? '' : 's'} matched
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
              <tr>
                <th className="text-left font-medium px-5 py-3">Incident</th>
                <th className="text-left font-medium px-4 py-3">Severity</th>
                <th className="text-left font-medium px-4 py-3">Website</th>
                <th className="text-left font-medium px-4 py-3">Visitor</th>
                <th className="text-left font-medium px-4 py-3">Evidence</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-5 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-400/8">
              {loadingList ? (
                <tr>
                  <td colSpan={7} className="px-5 py-10 text-center text-[#64748B]">
                    Loading attack stories...
                  </td>
                </tr>
              ) : incidents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-5 py-10 text-center text-[#64748B]">
                    No attack stories match your filters. Fire a live trap or run a scenario in Command Center to generate evidence.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => setSelectedId(inc.id)}
                    className="hover:bg-slate-800/35 transition-colors cursor-pointer group"
                  >
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[#2DD4BF] font-semibold">{inc.id}</span>
                        <span className="text-[#F1F5F9] font-medium group-hover:text-white">{inc.title}</span>
                      </div>
                      <div className="text-[11px] text-[#64748B] mt-0.5">{inc.short_description}</div>
                    </td>
                    <td className={`px-4 py-3.5 font-medium capitalize ${SEVERITY_TEXT[inc.severity]}`}>
                      {inc.severity}
                    </td>
                    <td className="px-4 py-3.5 text-[#CBD5E1]">{inc.website_name}</td>
                    <td className="px-4 py-3.5 font-mono text-[#94A3B8]">{inc.source_pseudonym}</td>
                    <td className="px-4 py-3.5 font-mono text-[#CBD5E1] tabular-nums whitespace-nowrap">
                      {inc.event_count} ev
                      {inc.bait_interaction_count > 0 && (
                        <span className="text-[#FBBF24]"> · {inc.bait_interaction_count} bait</span>
                      )}
                    </td>
                    <td className={`px-4 py-3.5 capitalize font-medium ${STATUS_TEXT[inc.status]}`}>
                      {inc.status}
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap">
                      <span className="text-[#2DD4BF] group-hover:text-[#5EEAD4] font-medium">Open Story</span>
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
