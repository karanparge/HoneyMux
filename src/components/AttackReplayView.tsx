import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  BookOpen,
  Film,
  Globe,
  Pause,
  Play,
  RefreshCw,
  SkipBack,
  SkipForward,
  Target,
} from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type {
  RecordingLevel,
  ReplayDetailPayload,
  SessionReplaySummary,
} from '../types/v2.ts';
import { authFetch } from '../lib/firebase.ts';

interface AttackReplayViewProps {
  data: OverviewPayload;
  initialSessionId?: string | null;
  onClearInitial?: () => void;
  onOpenIncident: (incidentId: string) => void;
  onOpenBait: (baitId: string) => void;
}

const LEVEL_LABELS: Record<RecordingLevel, string> = {
  event_only: 'Event-only',
  metadata_enhanced: 'Metadata-enhanced',
  snapshot_enabled: 'Snapshot-enabled',
};

const SPEEDS = [0.5, 1, 2, 4] as const;

export function AttackReplayView({
  data,
  initialSessionId,
  onClearInitial,
  onOpenIncident,
  onOpenBait,
}: AttackReplayViewProps) {
  const [sessions, setSessions] = useState<SessionReplaySummary[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [websiteFilter, setWebsiteFilter] = useState('all');
  const [onlySuspicious, setOnlySuspicious] = useState(false);
  const [onlyBait, setOnlyBait] = useState(false);

  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(
    initialSessionId ?? null,
  );
  const [detail, setDetail] = useState<ReplayDetailPayload | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Player state
  const [mode, setMode] = useState<'timeline' | 'browser'>('timeline');
  const [currentIndex, setCurrentIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1);

  const loadSessions = useCallback(async () => {
    setLoadingList(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (websiteFilter !== 'all') qs.set('websiteId', websiteFilter);
      if (onlySuspicious) qs.set('onlySuspicious', 'true');
      if (onlyBait) qs.set('onlyBait', 'true');
      const resp = await authFetch(`/api/replays?${qs.toString()}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = (await resp.json()) as { replays: SessionReplaySummary[] };
      setSessions(json.replays);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load recorded sessions.');
    } finally {
      setLoadingList(false);
    }
  }, [websiteFilter, onlySuspicious, onlyBait]);

  const loadDetail = useCallback(async (sessionId: string) => {
    setLoadingDetail(true);
    setPlaying(false);
    setCurrentIndex(0);
    setError(null);
    try {
      const resp = await authFetch(`/api/replays/${encodeURIComponent(sessionId)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setDetail((await resp.json()) as ReplayDetailPayload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load replay timeline.');
      setDetail(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    if (initialSessionId) {
      setSelectedSessionId(initialSessionId);
      onClearInitial?.();
    }
  }, [initialSessionId, onClearInitial]);

  useEffect(() => {
    if (selectedSessionId) {
      void loadDetail(selectedSessionId);
    } else {
      setDetail(null);
      setPlaying(false);
    }
  }, [selectedSessionId, loadDetail]);

  // Playback timer
  useEffect(() => {
    if (!playing || !detail || detail.events.length === 0) return;
    const intervalMs = Math.max(250, Math.round(1200 / speed));
    const timer = window.setInterval(() => {
      setCurrentIndex((prev) => {
        if (prev >= detail.events.length - 1) {
          setPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [playing, speed, detail]);

  const activeFrame = detail?.events[currentIndex] ?? null;
  const activeSnapshot = useMemo(() => {
    if (!detail || !activeFrame) return null;
    return detail.snapshots.find((s) => s.replay_event_id === activeFrame.id) ?? null;
  }, [detail, activeFrame]);

  /* --------------------------- Replay Player --------------------------- */
  if (selectedSessionId) {
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setSelectedSessionId(null)}
            className="text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Recorded Sessions</span>
          </button>

          {detail && (
            <div className="flex flex-wrap items-center gap-2">
              {detail.session.incident_id && (
                <button
                  type="button"
                  onClick={() => onOpenIncident(detail.session.incident_id!)}
                  className="px-3 py-1.5 rounded-lg bg-[#14B8A6]/12 border border-[#14B8A6]/35 hover:border-[#2DD4BF] text-xs text-[#5EEAD4] inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                >
                  <BookOpen className="w-3.5 h-3.5" />
                  <span>Story {detail.session.incident_id}</span>
                </button>
              )}
              {activeFrame?.bait_asset_id && (
                <button
                  type="button"
                  onClick={() => onOpenBait(activeFrame.bait_asset_id!)}
                  className="px-3 py-1.5 rounded-lg bg-[#FBBF24]/10 border border-[#FBBF24]/35 hover:border-[#FBBF24] text-xs text-[#FCD34D] inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                >
                  <Target className="w-3.5 h-3.5" />
                  <span>Inspect Bait</span>
                </button>
              )}
            </div>
          )}
        </div>

        {error && (
          <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
            {error}
          </div>
        )}

        {loadingDetail && !detail ? (
          <div className="h-64 rounded-xl hm-surface animate-pulse" />
        ) : detail ? (
          <>
            {/* Session Header */}
            <div className="hm-surface hm-glow-sky rounded-xl p-5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-mono text-[#94A3B8] flex flex-wrap items-center gap-2">
                    <span className="text-[#2DD4BF] font-semibold">
                      {detail.session.session_id}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span>{detail.session.website_name}</span>
                    <span className="text-slate-600">·</span>
                    <span>Visitor {detail.session.source_pseudonym}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-[#34D399]">
                      {LEVEL_LABELS[detail.session.recording_level]}
                    </span>
                  </div>
                  <h1 className="font-display text-xl font-bold tracking-tight text-[#F8FAFC] mt-1">
                    {detail.session.incident_title || 'Recorded Session Replay'}
                  </h1>
                </div>

                {/* Mode toggle */}
                <div className="flex rounded-lg border border-slate-400/15 bg-[#0B111C] p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setMode('timeline')}
                    className={`px-3 py-1.5 rounded-md cursor-pointer whitespace-nowrap transition-colors ${
                      mode === 'timeline'
                        ? 'bg-[#14B8A6]/18 text-[#5EEAD4] font-medium'
                        : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    Timeline Replay
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('browser')}
                    className={`px-3 py-1.5 rounded-md cursor-pointer whitespace-nowrap transition-colors ${
                      mode === 'browser'
                        ? 'bg-[#14B8A6]/18 text-[#5EEAD4] font-medium'
                        : 'text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    Browser Reconstruction
                  </button>
                </div>
              </div>
              <p className="text-[11px] text-[#64748B]">
                Offline reconstruction built strictly from sanitized recorded events and metadata. Live requests are never resent.
              </p>
            </div>

            {/* Playback Controls */}
            <div className="hm-surface rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={currentIndex <= 0}
                    onClick={() => {
                      setPlaying(false);
                      setCurrentIndex((i) => Math.max(0, i - 1));
                    }}
                    className="p-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-[#E2E8F0] disabled:opacity-40 cursor-pointer transition-colors"
                    aria-label="Previous event"
                  >
                    <SkipBack className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    disabled={detail.events.length <= 1}
                    onClick={() => {
                      if (currentIndex >= detail.events.length - 1 && !playing) {
                        setCurrentIndex(0);
                      }
                      setPlaying((p) => !p);
                    }}
                    title={
                      detail.events.length <= 1
                        ? 'This session has only 1 recorded frame. Multiple events are needed to animate playback.'
                        : undefined
                    }
                    className="hm-btn-primary px-4 py-2 rounded-lg text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                  >
                    {playing ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                    <span>{playing ? 'Pause' : 'Play'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={currentIndex >= detail.events.length - 1}
                    onClick={() => {
                      setPlaying(false);
                      setCurrentIndex((i) => Math.min(detail.events.length - 1, i + 1));
                    }}
                    className="p-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-[#E2E8F0] disabled:opacity-40 cursor-pointer transition-colors"
                    aria-label="Next event"
                  >
                    <SkipForward className="w-4 h-4" />
                  </button>
                  <span className="font-mono text-xs text-[#94A3B8] ml-2 tabular-nums">
                    Frame {detail.events.length > 0 ? currentIndex + 1 : 0} / {detail.events.length}
                  </span>
                  {detail.events.length === 1 && (
                    <span className="text-[11px] text-[#FBBF24] ml-2">
                      Single-frame session — send more requests from this visitor to animate replay
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-1.5 text-xs">
                  <span className="text-[#64748B] mr-1">Speed</span>
                  {SPEEDS.map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setSpeed(s)}
                      className={`px-2.5 py-1 rounded-md border font-mono cursor-pointer transition-colors ${
                        speed === s
                          ? 'bg-[#14B8A6]/15 border-[#14B8A6]/50 text-[#5EEAD4]'
                          : 'border-slate-400/15 text-[#94A3B8] hover:text-[#E2E8F0]'
                      }`}
                    >
                      {s}x
                    </button>
                  ))}
                </div>
              </div>

              <input
                type="range"
                min={0}
                max={Math.max(0, detail.events.length - 1)}
                value={currentIndex}
                onChange={(e) => {
                  setPlaying(false);
                  setCurrentIndex(Number(e.target.value));
                }}
                className="w-full accent-[#14B8A6] cursor-pointer"
                aria-label="Seek timeline frame"
              />
            </div>

            {/* Active View: Timeline vs Browser-like Reconstruction */}
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
              {/* Left: Event Sequence List */}
              <div className="xl:col-span-5 hm-surface rounded-xl overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-400/10 text-xs font-display font-bold text-[#F8FAFC]">
                  Chronological Sequence
                </div>
                <div className="divide-y divide-slate-400/8 max-h-[460px] overflow-y-auto">
                  {detail.events.map((ev, idx) => {
                    const active = idx === currentIndex;
                    return (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => {
                          setPlaying(false);
                          setCurrentIndex(idx);
                        }}
                        className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                          active
                            ? 'bg-gradient-to-r from-[#14B8A6]/18 to-transparent shadow-[inset_0_0_0_1px_rgba(45,212,191,0.2)]'
                            : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                          <span className={active ? 'text-[#5EEAD4]' : 'text-[#64748B]'}>
                            #{idx + 1} · {ev.timestamp.replace('T', ' ').slice(11, 19)}
                          </span>
                          <span
                            className={
                              ev.is_bait_hit
                                ? 'text-[#FBBF24]'
                                : ev.classification === 'suspicious'
                                  ? 'text-[#F87171]'
                                  : 'text-[#34D399]'
                            }
                          >
                            {ev.is_bait_hit ? 'BAIT HIT' : ev.classification.toUpperCase()}
                          </span>
                        </div>
                        <div className="font-mono text-xs text-[#E2E8F0] truncate mt-1">
                          {ev.method} {ev.path}
                        </div>
                        {ev.attack_type && (
                          <div className="text-[11px] text-[#94A3B8] mt-0.5">
                            {ev.attack_type.replace(/_/g, ' ')}
                          </div>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Right: Frame Inspector OR Safe Browser-like Mockup */}
              <div className="xl:col-span-7 hm-surface hm-glow-teal rounded-xl overflow-hidden flex flex-col">
                {!activeFrame ? (
                  <div className="p-8 text-center text-xs text-[#64748B]">
                    No events recorded in this session.
                  </div>
                ) : mode === 'browser' ? (
                  <div className="flex flex-col flex-1">
                    {/* Static Safe Browser Chrome */}
                    <div className="px-4 py-3 bg-[#080D16] border-b border-slate-400/12 flex items-center gap-3">
                      <div className="flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 rounded-full bg-rose-500/45" />
                        <span className="w-2.5 h-2.5 rounded-full bg-amber-400/45" />
                        <span className="w-2.5 h-2.5 rounded-full bg-emerald-400/45" />
                      </div>
                      <div className="flex-1 bg-[#0F172A] border border-slate-400/15 rounded-lg px-3 py-1.5 font-mono text-[11px] text-[#CBD5E1] truncate flex items-center gap-2">
                        <Globe className="w-3 h-3 text-[#64748B] shrink-0" />
                        <span className="truncate">
                          {detail.session.website_name} · {activeFrame.path}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-[#2DD4BF] whitespace-nowrap tabular-nums">
                        HTTP {activeFrame.response_status}
                      </span>
                    </div>

                    <div className="p-6 space-y-4 flex-1">
                      <div className="text-[11px] font-mono text-[#64748B]">
                        Safe visual mockup reconstructed from sanitized metadata (not a live page render).
                      </div>

                      {activeSnapshot ? (
                        <div className="space-y-3">
                          {activeSnapshot.sanitized_elements.map((el, i) => (
                            <div
                              key={i}
                              className={`rounded-md border p-3.5 ${
                                el.tone === 'warning'
                                  ? 'bg-[#2A2010] border-[#854D0E] text-[#FDE68A]'
                                  : el.tone === 'danger'
                                    ? 'bg-[#2A1215] border-[#7F1D1D] text-[#FCA5A5]'
                                    : el.tone === 'teal'
                                      ? 'bg-[#0F2526] border-[#115E59] text-[#CCFBF1]'
                                      : 'bg-[#111827] border-[#1E293B] text-[#E2E8F0]'
                              }`}
                            >
                              <div className="text-[10px] font-mono uppercase opacity-75">
                                {el.label}
                              </div>
                              <div
                                className={`mt-1 text-xs ${
                                  el.kind === 'code_preview' ? 'font-mono break-all' : 'font-medium'
                                }`}
                              >
                                {el.value}
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="rounded-md bg-[#111827] border border-[#1E293B] p-4 text-xs text-[#94A3B8]">
                          Snapshot unavailable for this frame. Recorded request: {activeFrame.method}{' '}
                          {activeFrame.path} (HTTP {activeFrame.response_status}).
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="p-6 space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="font-mono text-xs text-[#2DD4BF]">
                          Frame #{currentIndex + 1} · {activeFrame.timestamp.replace('T', ' ').slice(0, 19)} UTC
                        </div>
                        <h2 className="text-base font-semibold text-[#F1F5F9] mt-1 font-mono break-all">
                          {activeFrame.method} {activeFrame.path}
                        </h2>
                      </div>
                      <span className="font-mono text-xs text-[#94A3B8] whitespace-nowrap">
                        HTTP {activeFrame.response_status}
                      </span>
                    </div>

                    <div className="grid grid-cols-2 gap-3 text-xs border-y border-[#1E293B] py-3">
                      <div>
                        <div className="text-[#64748B]">Classification</div>
                        <div className="text-[#E2E8F0] capitalize mt-0.5">
                          {activeFrame.classification.replace(/_/g, ' ')}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Detector Match</div>
                        <div className="text-[#E2E8F0] font-mono mt-0.5">
                          {activeFrame.attack_type || 'none'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Digital Bait</div>
                        <div className={activeFrame.is_bait_hit ? 'text-[#FBBF24] mt-0.5' : 'text-[#64748B] mt-0.5'}>
                          {activeFrame.bait_name || 'No bait triggered'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Event Evidence ID</div>
                        <div className="font-mono text-[#94A3B8] mt-0.5">
                          {activeFrame.event_id || '—'}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-[#F1F5F9]">
                        Redacted Event Metadata
                      </div>
                      <pre className="bg-[#06090F] border border-slate-400/12 rounded-lg p-3.5 font-mono text-[11px] text-[#CBD5E1] overflow-x-auto max-h-56">
                        {JSON.stringify(activeFrame.redacted_payload, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}

                <div className="px-5 py-3 border-t border-slate-400/10 bg-[#080D16]/75 text-[11px] text-[#64748B]">
                  {detail.missing_information[0]}
                </div>
              </div>
            </div>
          </>
        ) : null}
      </div>
    );
  }

  /* --------------------------- Sessions List --------------------------- */
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">Attack Replay</h1>
          <p className="text-xs text-[#94A3B8] mt-1">
            Step chronologically through recorded visitor sessions with timeline controls and safe offline browser reconstruction.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadSessions()}
          className="px-3.5 py-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loadingList ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filters */}
      <div className="hm-surface rounded-xl p-4 flex flex-wrap items-center gap-4 text-xs">
        <select
          value={websiteFilter}
          onChange={(e) => setWebsiteFilter(e.target.value)}
          className="bg-[#0B111C] border border-slate-400/15 rounded-lg px-2.5 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
        >
          <option value="all">All websites</option>
          {data.websites.map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}
            </option>
          ))}
        </select>
        <label className="inline-flex items-center gap-2 text-[#CBD5E1] cursor-pointer">
          <input
            type="checkbox"
            checked={onlySuspicious}
            onChange={(e) => setOnlySuspicious(e.target.checked)}
            className="accent-[#14B8A6]"
          />
          <span>Suspicious only</span>
        </label>
        <label className="inline-flex items-center gap-2 text-[#CBD5E1] cursor-pointer">
          <input
            type="checkbox"
            checked={onlyBait}
            onChange={(e) => setOnlyBait(e.target.checked)}
            className="accent-[#14B8A6]"
          />
          <span>With bait hits</span>
        </label>
      </div>

      {error && (
        <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
          {error}
        </div>
      )}

      <div className="hm-surface rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
              <tr>
                <th className="text-left font-medium px-5 py-3">Session</th>
                <th className="text-left font-medium px-4 py-3">Website</th>
                <th className="text-left font-medium px-4 py-3">Visitor</th>
                <th className="text-left font-medium px-4 py-3">Events</th>
                <th className="text-left font-medium px-4 py-3">Recording Level</th>
                <th className="text-left font-medium px-4 py-3">Story</th>
                <th className="text-right font-medium px-5 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-400/8">
              {loadingList ? (
                <tr>
                  <td colSpan={7} className="px-5 py-10 text-center text-[#64748B]">
                    Loading recorded sessions...
                  </td>
                </tr>
              ) : sessions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-5 py-10 text-center text-[#64748B]">
                    No sessions match your filters yet.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => (
                  <tr
                    key={s.session_id}
                    onClick={() => setSelectedSessionId(s.session_id)}
                    className="hover:bg-slate-800/35 transition-colors cursor-pointer group"
                  >
                    <td className="px-5 py-3">
                      <div className="font-mono text-[#2DD4BF] group-hover:text-[#5EEAD4] font-medium flex items-center gap-1.5">
                        <Film className="w-3.5 h-3.5" />
                        <span>{s.session_id}</span>
                      </div>
                      <div className="text-[11px] text-[#64748B] tabular-nums">
                        {s.last_event_at.replace('T', ' ').slice(0, 19)} UTC
                      </div>
                    </td>
                    <td className="px-4 py-3 text-[#CBD5E1]">{s.website_name}</td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">{s.source_pseudonym}</td>
                    <td className="px-4 py-3 font-mono tabular-nums text-[#E2E8F0]">
                      {s.event_count}
                      {s.bait_hit_count > 0 && (
                        <span className="text-[#FBBF24]"> · {s.bait_hit_count} bait</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-[#34D399]">
                      {LEVEL_LABELS[s.recording_level]}
                    </td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">
                      {s.incident_id || '—'}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <span className="text-[#2DD4BF] group-hover:text-[#5EEAD4] font-medium">Play Replay</span>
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
