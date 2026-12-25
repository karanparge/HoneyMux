import React, { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Activity,
  BarChart3,
  BookOpen,
  Brain,
  Film,
  Globe,
  LogOut,
  Menu,
  Play,
  Shield,
  ShieldCheck,
  Sliders,
  Target,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut } from './lib/firebase';
import type { OverviewPayload } from './types/api';
import { HoneyMuxMark } from './components/BrandAndVisuals';
import { SignInScreen } from './components/SignInScreen';
import { OverviewView } from './components/OverviewView';
import { AttackStoriesView } from './components/AttackStoriesView';
import { BaitStudioView } from './components/BaitStudioView';
import { AttackReplayView } from './components/AttackReplayView';
import { ConsistencyAuditorView } from './components/ConsistencyAuditorView';
import { PolicyStudioView } from './components/PolicyStudioView';
import { MlLabView } from './components/MlLabView';
import { EvaluationAuditView } from './components/EvaluationAuditView';
import { WebsitesView } from './components/WebsitesView';

export type TabId =
  | 'overview'
  | 'stories'
  | 'replay'
  | 'baits'
  | 'consistency'
  | 'policy'
  | 'ml'
  | 'evaluation'
  | 'websites';

interface NavGroup {
  label: string;
  items: Array<{
    id: TabId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Monitoring',
    items: [
      { id: 'overview', label: 'Command Center', icon: Shield },
      { id: 'websites', label: 'Websites & RBAC', icon: Globe },
    ],
  },
  {
    label: 'Investigation',
    items: [
      { id: 'stories', label: 'Attack Stories', icon: BookOpen },
      { id: 'replay', label: 'Attack Replay', icon: Film },
    ],
  },
  {
    label: 'Deception',
    items: [{ id: 'baits', label: 'Bait Studio', icon: Target }],
  },
  {
    label: 'Research & Ops',
    items: [
      { id: 'consistency', label: 'Consistency & Health', icon: ShieldCheck },
      { id: 'policy', label: 'Policy & Context', icon: Sliders },
      { id: 'ml', label: 'ML Behaviour Lab', icon: Brain },
      { id: 'evaluation', label: 'Evaluation & Audit', icon: BarChart3 },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function App() {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [data, setData] = useState<OverviewPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [forbidden, setForbidden] = useState<string | null>(null);
  const [runningPipeline, setRunningPipeline] = useState(false);

  // Cross-view deep links (Story <-> Replay <-> Bait)
  const [targetIncidentId, setTargetIncidentId] = useState<string | null>(null);
  const [targetReplaySessionId, setTargetReplaySessionId] = useState<string | null>(null);
  const [targetBaitId, setTargetBaitId] = useState<string | null>(null);

  const openStory = useCallback((incidentId: string) => {
    setTargetIncidentId(incidentId);
    setActiveTab('stories');
    setMobileOpen(false);
  }, []);

  const openReplay = useCallback((sessionId: string) => {
    setTargetReplaySessionId(sessionId);
    setActiveTab('replay');
    setMobileOpen(false);
  }, []);

  const openBait = useCallback((baitId: string) => {
    setTargetBaitId(baitId);
    setActiveTab('baits');
    setMobileOpen(false);
  }, []);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setFirebaseUser(u);
      setAuthReady(true);
      if (!u) {
        setData(null);
        setError(null);
        setForbidden(null);
      }
    });
    return () => unsub();
  }, []);

  const loadOverview = useCallback(async () => {
    if (!auth.currentUser) return;
    setLoading((prev) => (!data ? true : prev));
    try {
      const resp = await authFetch('/api/overview');
      if (resp.status === 403) {
        const errBody = (await resp.json().catch(() => ({}))) as { error?: string };
        setForbidden(
          errBody.error ||
            'Access denied. This SOC console is restricted to authorized operators only.',
        );
        setData(null);
        return;
      }
      if (!resp.ok) {
        const errBody = (await resp.json().catch(() => ({}))) as { error?: string };
        throw new Error(errBody.error || `HTTP ${resp.status}`);
      }
      setData((await resp.json()) as OverviewPayload);
      setForbidden(null);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load platform state.');
    } finally {
      setLoading(false);
    }
  }, [data]);

  useEffect(() => {
    if (firebaseUser) {
      void loadOverview();
    }
  }, [firebaseUser]);

  const handleRunPipeline = async () => {
    setRunningPipeline(true);
    try {
      const resp = await authFetch('/api/pipeline/run', { method: 'POST' });
      if (!resp.ok) throw new Error('Pipeline execution failed.');
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Pipeline error.');
    } finally {
      setRunningPipeline(false);
    }
  };

  if (!authReady) {
    return (
      <div className="min-h-screen hm-app-bg flex items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <HoneyMuxMark className="w-10 h-10" />
          <span className="text-xs text-[#94A3B8] font-medium tracking-wide">
            Initializing HoneyMux…
          </span>
        </div>
      </div>
    );
  }

  if (!firebaseUser) {
    return <SignInScreen />;
  }

  if (forbidden) {
    return (
      <div className="min-h-screen hm-app-bg text-[#F1F5F9] flex items-center justify-center p-6">
        <div className="max-w-md w-full hm-surface hm-glow-rose rounded-xl p-8 space-y-5">
          <div className="flex items-center gap-2.5 text-[#FDA4AF]">
            <Shield className="w-5 h-5" />
            <h1 className="font-display text-lg font-semibold">Access Restricted</h1>
          </div>
          <p className="text-sm text-[#CBD5E1] leading-relaxed">{forbidden}</p>
          <p className="text-xs text-[#94A3B8] font-mono">
            Signed in as: {firebaseUser.email}
          </p>
          <button
            type="button"
            onClick={() => void logOut()}
            className="w-full px-4 py-2.5 rounded-lg bg-[#1E293B] hover:bg-[#334155] text-sm font-medium text-[#F1F5F9] inline-flex items-center justify-center gap-2 cursor-pointer transition-colors"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    );
  }

  const activeLabel = ALL_NAV_ITEMS.find((n) => n.id === activeTab)?.label || 'Command Center';
  const canMutate = data?.user.role === 'admin' || data?.user.role === 'analyst';

  const navCounts: Partial<Record<TabId, number>> = data?.v2
    ? {
        stories: data.v2.open_incidents,
        baits: data.v2.active_baits,
        replay: data.v2.recorded_replays,
      }
    : {};

  const SidebarContent = (
    <div className="h-full flex flex-col bg-[#070B13]/95 backdrop-blur-md border-r border-slate-400/10">
      <div className="h-16 px-5 flex items-center gap-3 border-b border-slate-400/10">
        <HoneyMuxMark className="w-8 h-8 shrink-0" />
        <div className="min-w-0 leading-tight">
          <div className="font-display text-[15px] font-bold tracking-tight text-[#F8FAFC] whitespace-nowrap">
            HoneyMux
          </div>
          <div className="text-[11px] text-[#64748B] whitespace-nowrap">
            Adaptive Deception
          </div>
        </div>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-5 overflow-y-auto">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="space-y-1">
            <div className="px-3 pb-1 text-[11px] font-medium text-[#64748B]">
              {group.label}
            </div>
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              const count = navCounts[item.id];
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id);
                    setMobileOpen(false);
                  }}
                  className={`w-full px-3 py-2 rounded-lg text-[13px] font-medium flex items-center justify-between gap-2 transition-all duration-150 whitespace-nowrap cursor-pointer border ${
                    active
                      ? 'hm-nav-active'
                      : 'border-transparent text-[#94A3B8] hover:bg-slate-800/45 hover:text-[#F1F5F9]'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      className={`w-4 h-4 shrink-0 ${active ? 'text-[#2DD4BF]' : 'text-[#64748B]'}`}
                    />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {typeof count === 'number' && count > 0 && (
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active ? 'text-[#5EEAD4]' : 'text-[#64748B]'
                      }`}
                    >
                      {count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-slate-400/10 space-y-3">
        {data && (
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-[#14B8A6]/30 to-[#0E7490]/20 border border-[#2DD4BF]/25 flex items-center justify-center font-display text-xs font-bold text-[#5EEAD4] shrink-0">
              {data.user.displayName.slice(0, 1).toUpperCase()}
            </div>
            <div className="min-w-0 text-xs">
              <div className="font-medium text-[#F1F5F9] truncate">{data.user.displayName}</div>
              <div className="text-[#64748B] truncate font-mono text-[11px]">
                {data.user.role}
              </div>
            </div>
          </div>
        )}
        <button
          type="button"
          onClick={() => void logOut()}
          className="w-full px-3 py-2 rounded-lg border border-slate-400/12 hover:border-slate-400/25 bg-slate-900/50 hover:bg-slate-800/60 text-xs font-medium text-[#CBD5E1] inline-flex items-center justify-center gap-2 cursor-pointer transition-colors"
        >
          <LogOut className="w-3.5 h-3.5" />
          <span>Sign out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen hm-app-bg text-[#F1F5F9] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 fixed inset-y-0 left-0 z-30">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="w-64 relative z-10">{SidebarContent}</div>
          <div className="flex-1 bg-black/65 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="absolute top-4 right-4 p-2 rounded-lg hm-surface text-[#F1F5F9]"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 lg:pl-60 flex flex-col min-w-0">
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-slate-400/10 bg-[#06090F]/80 backdrop-blur-md sticky top-0 z-20 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-slate-400/15 text-[#CBD5E1]"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#64748B] whitespace-nowrap">HoneyMux</span>
              <span className="text-[#334155]">/</span>
              <span className="font-display font-semibold text-[#F8FAFC] truncate">
                {activeLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              disabled={!canMutate || runningPipeline}
              onClick={() => void handleRunPipeline()}
              className="hm-btn-primary px-4 py-2 rounded-lg text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-45"
            >
              {runningPipeline ? (
                <Activity className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5 fill-current" />
              )}
              <span>{runningPipeline ? 'Evaluating…' : 'Run Pipeline'}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {error && (
            <div className="mb-6 hm-surface hm-glow-rose border-rose-500/30 text-[#FDA4AF] rounded-xl px-4 py-3 text-xs flex items-center justify-between">
              <span>{error}</span>
              <button
                type="button"
                onClick={() => void loadOverview()}
                className="underline cursor-pointer hover:text-white"
              >
                Retry
              </button>
            </div>
          )}

          {loading && !data ? (
            <div className="space-y-6">
              <div className="h-24 rounded-xl hm-surface animate-pulse" />
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="h-32 rounded-xl hm-surface animate-pulse" />
                ))}
              </div>
              <div className="h-72 rounded-xl hm-surface animate-pulse" />
            </div>
          ) : data ? (
            <div key={activeTab} className="hm-animate-in">
              {activeTab === 'overview' && (
                <OverviewView
                  data={data}
                  onRefresh={loadOverview}
                  onNavigate={(tab) => setActiveTab(tab)}
                  onOpenIncident={openStory}
                  onOpenReplay={openReplay}
                  onOpenBait={openBait}
                />
              )}
              {activeTab === 'stories' && (
                <AttackStoriesView
                  data={data}
                  initialIncidentId={targetIncidentId}
                  onClearInitial={() => setTargetIncidentId(null)}
                  onOpenReplay={openReplay}
                  onOpenBait={openBait}
                  onRefreshOverview={loadOverview}
                />
              )}
              {activeTab === 'replay' && (
                <AttackReplayView
                  data={data}
                  initialSessionId={targetReplaySessionId}
                  onClearInitial={() => setTargetReplaySessionId(null)}
                  onOpenIncident={openStory}
                  onOpenBait={openBait}
                />
              )}
              {activeTab === 'baits' && (
                <BaitStudioView
                  data={data}
                  initialBaitId={targetBaitId}
                  onClearInitial={() => setTargetBaitId(null)}
                  onOpenIncident={openStory}
                  onOpenReplay={openReplay}
                  onRefreshOverview={loadOverview}
                />
              )}
              {activeTab === 'consistency' && (
                <ConsistencyAuditorView data={data} onRefresh={loadOverview} />
              )}
              {activeTab === 'policy' && (
                <PolicyStudioView data={data} onRefresh={loadOverview} />
              )}
              {activeTab === 'ml' && (
                <MlLabView data={data} onRefresh={loadOverview} />
              )}
              {activeTab === 'evaluation' && (
                <EvaluationAuditView data={data} onRefresh={loadOverview} />
              )}
              {activeTab === 'websites' && (
                <WebsitesView data={data} onRefresh={loadOverview} />
              )}
            </div>
          ) : null}
        </main>
      </div>
    </div>
  );
}
