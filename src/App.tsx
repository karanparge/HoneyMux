import React, { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Activity,
  BarChart3,
  Brain,
  Globe,
  LogOut,
  Menu,
  Play,
  Shield,
  ShieldCheck,
  Sliders,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut } from './lib/firebase';
import type { OverviewPayload } from './types/api';
import { SignInScreen } from './components/SignInScreen';
import { OverviewView } from './components/OverviewView';
import { ConsistencyAuditorView } from './components/ConsistencyAuditorView';
import { PolicyStudioView } from './components/PolicyStudioView';
import { MlLabView } from './components/MlLabView';
import { EvaluationAuditView } from './components/EvaluationAuditView';
import { WebsitesView } from './components/WebsitesView';

type TabId = 'overview' | 'consistency' | 'policy' | 'ml' | 'evaluation' | 'websites';

const NAV_ITEMS: Array<{
  id: TabId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Command Center', icon: Shield },
  { id: 'consistency', label: 'Consistency & Health', icon: ShieldCheck },
  { id: 'policy', label: 'Policy & Context', icon: Sliders },
  { id: 'ml', label: 'ML Behaviour Lab', icon: Brain },
  { id: 'evaluation', label: 'Evaluation & Audit', icon: BarChart3 },
  { id: 'websites', label: 'Websites & RBAC', icon: Globe },
];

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
      <div className="min-h-screen bg-[#080C14] flex items-center justify-center text-sm text-[#94A3B8]">
        Initializing HoneyMux SOC...
      </div>
    );
  }

  if (!firebaseUser) {
    return <SignInScreen />;
  }

  if (forbidden) {
    return (
      <div className="min-h-screen bg-[#080C14] text-[#F1F5F9] flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-[#0E1420] border border-[#7F1D1D] rounded-lg p-8 space-y-5">
          <div className="flex items-center gap-2.5 text-[#F87171]">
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
            className="w-full px-4 py-2.5 rounded-lg bg-[#1E293B] hover:bg-[#334155] text-sm font-medium text-[#F1F5F9] inline-flex items-center justify-center gap-2 cursor-pointer"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    );
  }

  const activeLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label || 'Command Center';
  const canMutate = data?.user.role === 'admin' || data?.user.role === 'analyst';

  const SidebarContent = (
    <div className="h-full flex flex-col bg-[#0B111C] border-r border-[#1E293B]">
      <div className="h-16 px-5 flex items-center gap-2.5 border-b border-[#1E293B]">
        <Shield className="w-5 h-5 text-[#14B8A6] shrink-0" />
        <span className="font-display text-base font-bold tracking-tight text-[#F1F5F9] whitespace-nowrap">
          HoneyMux
        </span>
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveTab(item.id);
                setMobileOpen(false);
              }}
              className={`w-full px-3.5 py-2.5 rounded-lg text-sm font-medium flex items-center gap-3 transition-colors whitespace-nowrap cursor-pointer ${
                active
                  ? 'bg-[#0F2526] text-[#2DD4BF]'
                  : 'text-[#94A3B8] hover:bg-[#111827] hover:text-[#F1F5F9]'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-[#1E293B] space-y-3">
        {data && (
          <div className="text-xs">
            <div className="font-medium text-[#E2E8F0] truncate">{data.user.displayName}</div>
            <div className="text-[#64748B] truncate font-mono text-[11px]">
              {data.user.email}
            </div>
            <div className="mt-1 text-[11px] text-[#2DD4BF] capitalize">
              Role: {data.user.role}
            </div>
          </div>
        )}
        <button
          type="button"
          onClick={() => void logOut()}
          className="w-full px-3 py-2 rounded-md border border-[#1E293B] hover:border-[#334155] text-xs text-[#CBD5E1] inline-flex items-center justify-center gap-2 cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          <span>Sign out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#080C14] text-[#F1F5F9] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 fixed inset-y-0 left-0 z-30">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="w-64 relative z-10">{SidebarContent}</div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileOpen(false)} />
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="absolute top-4 right-4 p-2 rounded-lg bg-[#0E1420] border border-[#1E293B] text-[#F1F5F9]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 lg:pl-60 flex flex-col min-w-0">
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-[#1E293B] bg-[#080C14]/95 backdrop-blur sticky top-0 z-20 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-md border border-[#1E293B] text-[#CBD5E1]"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#64748B] whitespace-nowrap">HoneyMux</span>
              <span className="text-[#334155]">/</span>
              <span className="font-medium text-[#F1F5F9] truncate">{activeLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              disabled={!canMutate || runningPipeline}
              onClick={() => void handleRunPipeline()}
              className="px-3.5 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-45"
            >
              {runningPipeline ? <Activity className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
              <span>{runningPipeline ? 'Evaluating...' : 'Run Pipeline'}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {error && (
            <div className="mb-6 bg-[#2A1215] border border-[#7F1D1D] text-[#FCA5A5] rounded-lg px-4 py-3 text-xs flex items-center justify-between">
              <span>{error}</span>
              <button
                type="button"
                onClick={() => void loadOverview()}
                className="underline cursor-pointer"
              >
                Retry
              </button>
            </div>
          )}

          {loading && !data ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="h-28 rounded-lg bg-[#0E1420] border border-[#1E293B] animate-pulse" />
              ))}
            </div>
          ) : data ? (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  data={data}
                  onRefresh={loadOverview}
                  onNavigate={(tab) => setActiveTab(tab)}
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
            </>
          ) : null}
        </main>
      </div>
    </div>
  );
}
