import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  Archive,
  Check,
  Cloud,
  Copy,
  Database,
  ExternalLink,
  FileKey2,
  FileText,
  KeyRound,
  Lock,
  Play,
  Plus,
  Power,
  RefreshCw,
  Target,
  X,
} from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type {
  BaitAssetRecord,
  BaitAssetType,
  BaitDetailPayload,
  BaitTemplateDefinition,
} from '../types/v2.ts';
import { authFetch } from '../lib/firebase.ts';

interface BaitStudioViewProps {
  data: OverviewPayload;
  initialBaitId?: string | null;
  onClearInitial?: () => void;
  onOpenIncident: (incidentId: string) => void;
  onOpenReplay: (sessionId: string) => void;
  onRefreshOverview: () => Promise<void>;
}

const ASSET_TYPE_LABELS: Record<BaitAssetType, string> = {
  fake_config: 'Fake Config',
  fake_database: 'Fake DB Backup',
  fake_admin_portal: 'Fake Admin Portal',
  fake_credentials: 'Fake Credentials',
  fake_cloud_resource: 'Fake Cloud Resource',
  fake_document: 'Fake Document',
};

const ASSET_TYPE_ICONS: Record<BaitAssetType, React.ComponentType<{ className?: string }>> = {
  fake_config: FileKey2,
  fake_database: Database,
  fake_admin_portal: Lock,
  fake_credentials: KeyRound,
  fake_cloud_resource: Cloud,
  fake_document: FileText,
};

function getPublicBaitPath(asset: BaitAssetRecord): string {
  return asset.is_builtin ? asset.resource_path.replace(/^\/trap(?=\/)/, '') : asset.resource_path;
}

export function BaitStudioView({
  data,
  initialBaitId,
  onClearInitial,
  onOpenIncident,
  onOpenReplay,
  onRefreshOverview,
}: BaitStudioViewProps) {
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';
  const isAdmin = data.user.role === 'admin';

  const [baits, setBaits] = useState<BaitAssetRecord[]>([]);
  const [templates, setTemplates] = useState<BaitTemplateDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Selected detail view
  const [selectedId, setSelectedId] = useState<string | null>(initialBaitId ?? null);
  const [detail, setDetail] = useState<BaitDetailPayload | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  // Create modal
  const [showCreate, setShowCreate] = useState(false);
  const [createMode, setCreateMode] = useState<'template' | 'custom'>('template');
  const [selectedTplId, setSelectedTplId] = useState('');
  const [formName, setFormName] = useState('');
  const [formType, setFormType] = useState<BaitAssetType>('fake_config');
  const [formWebsiteId, setFormWebsiteId] = useState('global');
  const [formPath, setFormPath] = useState('/config/.env.staging');
  const [formDescription, setFormDescription] = useState('');
  const [formFormat, setFormFormat] = useState<'text' | 'json' | 'html_mock'>('json');
  const [formKeyValue, setFormKeyValue] = useState('APP_ENV=staging\nSERVICE_NAME=portal-api');
  const [submitting, setSubmitting] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const loadBaits = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [bResp, tResp] = await Promise.all([
        authFetch('/api/baits'),
        authFetch('/api/baits/templates'),
      ]);
      if (!bResp.ok) throw new Error(`HTTP ${bResp.status}`);
      const bJson = (await bResp.json()) as { baits: BaitAssetRecord[] };
      const tJson = (await tResp.json()) as { templates: BaitTemplateDefinition[] };
      setBaits(bJson.baits);
      setTemplates(tJson.templates);
      if (tJson.templates[0] && !selectedTplId) {
        setSelectedTplId(tJson.templates[0].template_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load bait assets.');
    } finally {
      setLoading(false);
    }
  }, [selectedTplId]);

  const loadDetail = useCallback(async (id: string) => {
    setLoadingDetail(true);
    try {
      const resp = await authFetch(`/api/baits/${encodeURIComponent(id)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setDetail((await resp.json()) as BaitDetailPayload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load bait history.');
      setDetail(null);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    void loadBaits();
  }, [loadBaits]);

  useEffect(() => {
    if (initialBaitId) {
      setSelectedId(initialBaitId);
      onClearInitial?.();
    }
  }, [initialBaitId, onClearInitial]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const openFromTemplate = (tpl: BaitTemplateDefinition) => {
    setCreateMode('template');
    setSelectedTplId(tpl.template_id);
    setFormName(tpl.default_name);
    setFormType(tpl.asset_type);
    setFormPath(tpl.default_path);
    setFormDescription(tpl.default_description);
    setFormFormat(tpl.response_format);
    setFormKeyValue(
      Object.entries(tpl.sample_fields)
        .map(([k, v]) => `${k}=${v}`)
        .join('\n'),
    );
    setShowCreate(true);
    setError(null);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canMutate) return;
    setSubmitting(true);
    setError(null);
    setNotice(null);

    const fields: Record<string, string> = {};
    for (const line of formKeyValue.split('\n')) {
      const idx = line.indexOf('=');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) fields[k] = v;
      }
    }

    try {
      const resp = await authFetch('/api/baits', {
        method: 'POST',
        body: JSON.stringify({
          template_id: createMode === 'template' ? selectedTplId : undefined,
          name: formName.trim(),
          asset_type: formType,
          description: formDescription.trim(),
          website_id: formWebsiteId === 'global' ? null : formWebsiteId,
          resource_path: formPath.trim(),
          status: 'active',
          response_format: formFormat,
          fields,
        }),
      });
      const json = (await resp.json().catch(() => ({}))) as {
        bait?: BaitAssetRecord;
        error?: string;
      };
      if (!resp.ok || !json.bait) {
        throw new Error(json.error || 'Failed to create bait asset.');
      }
      setShowCreate(false);
      setNotice(`Created "${json.bait.name}" with tracking ID ${json.bait.tracking_token}.`);
      await Promise.all([loadBaits(), onRefreshOverview()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Create failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleStatus = async (bait: BaitAssetRecord) => {
    if (!canMutate || bait.status === 'retired') return;
    const nextStatus = bait.status === 'active' ? 'inactive' : 'active';
    const resp = await authFetch(`/api/baits/${bait.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: nextStatus }),
    });
    if (resp.ok) {
      setNotice(`${bait.name} is now ${nextStatus}.`);
      await Promise.all([loadBaits(), onRefreshOverview()]);
      if (selectedId === bait.id) await loadDetail(bait.id);
    }
  };

  const handleRetire = async (bait: BaitAssetRecord) => {
    if (!isAdmin) return;
    const resp = await authFetch(`/api/baits/${bait.id}`, { method: 'DELETE' });
    if (resp.ok) {
      setNotice(`${bait.name} retired. Historical interactions and linked incidents remain preserved.`);
      await Promise.all([loadBaits(), onRefreshOverview()]);
      if (selectedId === bait.id) await loadDetail(bait.id);
    }
  };

  const handleTestHit = async (bait: BaitAssetRecord) => {
    if (!canMutate) return;
    setTestingId(bait.id);
    setError(null);
    setNotice(null);
    try {
      const resp = await authFetch(`/api/baits/${bait.id}/test-hit`, { method: 'POST' });
      const json = (await resp.json().catch(() => ({}))) as {
        incident_id?: string | null;
        error?: string;
      };
      if (!resp.ok) throw new Error(json.error || 'Test hit failed.');
      setNotice(
        `Recorded real bait interaction on ${bait.name}${json.incident_id ? ` and linked it to ${json.incident_id}` : ''}.`,
      );
      await Promise.all([loadBaits(), onRefreshOverview()]);
      if (selectedId === bait.id) await loadDetail(bait.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test hit failed.');
    } finally {
      setTestingId(null);
    }
  };

  const totalHits = baits.reduce((acc, b) => acc + b.trigger_count, 0);
  const activeCount = baits.filter((b) => b.status === 'active').length;
  const triggeredCount = baits.filter((b) => b.trigger_count > 0).length;

  /* --------------------------- Detail View --------------------------- */
  if (selectedId) {
    const asset = detail?.asset ?? null;
    const publicPath = asset ? getPublicBaitPath(asset) : '/.env';
    const internalUrl = asset?.hosted_trap_url ?? '/trap/.env';
    const syncSnippet = `// Forward real public path behind the scenes (attacker never sees /trap)\napp.all('${publicPath}', async (req, res) => {\n  const r = await fetch('<honeymux_url>${internalUrl}', { method: req.method });\n  res.status(r.status).type(r.headers.get('content-type') || 'text/plain').send(await r.text());\n});`;

    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setSelectedId(null)}
            className="text-xs font-medium text-[#94A3B8] hover:text-[#F1F5F9] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to Bait Studio</span>
          </button>
          {asset && canMutate && asset.status === 'active' && (
            <button
              type="button"
              disabled={testingId === asset.id}
              onClick={() => void handleTestHit(asset)}
              className="hm-btn-primary px-3.5 py-2 rounded-lg text-xs inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{testingId === asset.id ? 'Triggering...' : 'Trigger Test Hit'}</span>
            </button>
          )}
        </div>

        {notice && (
          <div className="bg-[#0F2526]/90 border border-[#14B8A6]/35 text-[#CCFBF1] rounded-xl px-4 py-3 text-xs">
            {notice}
          </div>
        )}
        {error && (
          <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
            {error}
          </div>
        )}

        {loadingDetail && !detail ? (
          <div className="h-56 rounded-xl hm-surface animate-pulse" />
        ) : detail && asset ? (
          <>
            <div className="hm-surface hm-glow-amber rounded-xl p-6 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="text-xs font-mono text-[#94A3B8] flex items-center gap-2">
                    <span className="text-[#2DD4BF] font-semibold">{asset.tracking_token}</span>
                    <span className="text-slate-600">·</span>
                    <span>{ASSET_TYPE_LABELS[asset.asset_type]}</span>
                    <span className="text-slate-600">·</span>
                    <span
                      className={`capitalize font-medium ${
                        asset.status === 'active'
                          ? 'text-[#34D399]'
                          : asset.status === 'inactive'
                            ? 'text-[#FBBF24]'
                            : 'text-[#64748B]'
                      }`}
                    >
                      {asset.status}
                    </span>
                  </div>
                  <h1 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">
                    {asset.name}
                  </h1>
                  <p className="text-xs text-[#94A3B8]">{asset.description}</p>
                </div>
                <div className="flex items-center gap-2">
                  <a
                    href={asset.hosted_trap_url}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-1.5 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-[#2DD4BF]/50 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Open Test URL</span>
                  </a>
                </div>
              </div>

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pt-4 border-t border-slate-400/10 text-xs">
                <div>
                  <div className="text-[#64748B]">Total Interactions</div>
                  <div className="font-display text-2xl font-bold text-[#F8FAFC] tabular-nums mt-0.5">
                    {asset.trigger_count}
                  </div>
                </div>
                <div>
                  <div className="text-[#64748B]">Unique Visitors</div>
                  <div className="font-display text-2xl font-bold text-[#2DD4BF] tabular-nums mt-0.5">
                    {detail.unique_visitors}
                  </div>
                </div>
                <div>
                  <div className="text-[#64748B]">Public Target Path</div>
                  <div className="font-mono text-[#2DD4BF] font-medium mt-1.5 truncate">
                    {publicPath}
                  </div>
                </div>
                <div>
                  <div className="text-[#64748B]">Internal Test Route</div>
                  <div className="font-mono text-[#94A3B8] mt-1.5 truncate">{asset.hosted_trap_url}</div>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
              <div className="xl:col-span-8 hm-surface rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-400/10">
                  <h2 className="font-display text-base font-bold text-[#F8FAFC]">Interaction History</h2>
                  <p className="text-xs text-[#94A3B8] mt-0.5">
                    Retained permanently even when the bait asset is paused or retired.
                  </p>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
                      <tr>
                        <th className="text-left font-medium px-4 py-2.5">Time (UTC)</th>
                        <th className="text-left font-medium px-3 py-2.5">Visitor</th>
                        <th className="text-left font-medium px-3 py-2.5">Request</th>
                        <th className="text-left font-medium px-3 py-2.5">Incident</th>
                        <th className="text-right font-medium px-4 py-2.5">Replay</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-400/8">
                      {detail.interactions.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="px-4 py-8 text-center text-[#64748B]">
                            No interactions captured yet. Use Trigger Test Hit or visit {asset.hosted_trap_url}.
                          </td>
                        </tr>
                      ) : (
                        detail.interactions.map((hit) => (
                          <tr key={hit.id} className="hover:bg-slate-800/35 transition-colors">
                            <td className="px-4 py-2.5 font-mono text-[#94A3B8] whitespace-nowrap tabular-nums">
                              {hit.triggered_at.replace('T', ' ').slice(0, 19)}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[#CBD5E1]">
                              {hit.source_pseudonym}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[#E2E8F0] truncate max-w-[240px]">
                              {hit.request_method} {hit.request_path}
                            </td>
                            <td className="px-3 py-2.5">
                              {hit.incident_id ? (
                                <button
                                  type="button"
                                  onClick={() => onOpenIncident(hit.incident_id!)}
                                  className="font-mono text-[#2DD4BF] hover:underline cursor-pointer"
                                >
                                  {hit.incident_id}
                                </button>
                              ) : (
                                <span className="text-[#64748B]">—</span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              {hit.session_id ? (
                                <button
                                  type="button"
                                  onClick={() => onOpenReplay(hit.session_id!)}
                                  className="text-[#2DD4BF] hover:underline font-mono cursor-pointer"
                                >
                                  Replay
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

              <div className="xl:col-span-4 space-y-5">
                <div className="hm-surface rounded-xl p-5 space-y-3">
                  <h2 className="font-display text-sm font-bold text-[#F8FAFC]">Synthetic Response Fields</h2>
                  <div className="space-y-2 font-mono text-[11px]">
                    {Object.entries(asset.content_template.fields).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2 border-b border-slate-400/10 pb-1.5">
                        <span className="text-[#94A3B8]">{k}</span>
                        <span className="text-[#E2E8F0] truncate">{v}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="hm-surface hm-glow-teal rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="font-display text-sm font-bold text-[#F8FAFC]">External Site Sync</h2>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(syncSnippet);
                        setCopiedKey(true);
                        setTimeout(() => setCopiedKey(false), 1600);
                      }}
                      className="text-[11px] text-[#2DD4BF] hover:underline inline-flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedKey ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <p className="text-xs text-[#94A3B8] leading-relaxed">
                    On your real website (e.g. NovaCampus), mount <span className="font-mono text-[#E2E8F0]">{publicPath}</span> and forward it behind the scenes so visitors never see <span className="font-mono text-[#94A3B8]">/trap</span> or HoneyMux:
                  </p>
                  <pre className="bg-[#06090F] border border-slate-400/12 rounded-lg p-3 font-mono text-[11px] text-[#CBD5E1] overflow-x-auto">
                    {syncSnippet}
                  </pre>
                </div>
              </div>
            </div>
          </>
        ) : null}
      </div>
    );
  }

  /* ---------------------------- Studio Home ---------------------------- */
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">Digital Bait Studio</h1>
          <p className="text-xs text-[#94A3B8] mt-1">
            Create and manage synthetic decoy assets that reveal reconnaissance and link directly to Attack Stories and Replay.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadBaits()}
            className="px-3.5 py-2 rounded-lg bg-slate-900/60 border border-slate-400/15 hover:border-slate-300/35 text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          {canMutate && (
            <button
              type="button"
              onClick={() => {
                setCreateMode('custom');
                setFormName('');
                setFormPath('/internal/decoy-config');
                setFormDescription('');
                setFormType('fake_config');
                setFormFormat('json');
                setFormKeyValue('APP_ENV=staging\nSERVICE_NAME=portal-api');
                setShowCreate(true);
              }}
              className="hm-btn-primary px-4 py-2 rounded-lg text-xs inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Create Bait</span>
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="bg-[#0F2526]/90 border border-[#14B8A6]/35 text-[#CCFBF1] rounded-xl px-4 py-3 text-xs flex items-center justify-between">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="text-[#5EEAD4] cursor-pointer">
            Dismiss
          </button>
        </div>
      )}
      {error && (
        <div className="bg-[#2A1215]/90 border border-[#7F1D1D]/70 text-[#FCA5A5] rounded-xl px-4 py-3 text-xs">
          {error}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="hm-surface hm-glow-sky rounded-xl p-5">
          <div className="text-xs text-[#94A3B8]">Total Bait Assets</div>
          <div className="font-display text-3xl font-bold text-[#F8FAFC] tabular-nums mt-2">
            {baits.length}
          </div>
        </div>
        <div className="hm-surface hm-glow-emerald rounded-xl p-5">
          <div className="text-xs text-[#94A3B8]">Active Assets</div>
          <div className="font-display text-3xl font-bold text-[#34D399] tabular-nums mt-2">
            {activeCount}
          </div>
        </div>
        <div className="hm-surface hm-glow-amber rounded-xl p-5">
          <div className="text-xs text-[#94A3B8]">Triggered Assets</div>
          <div className="font-display text-3xl font-bold text-[#FBBF24] tabular-nums mt-2">
            {triggeredCount}
          </div>
        </div>
        <div className="hm-surface hm-glow-teal rounded-xl p-5">
          <div className="text-xs text-[#94A3B8]">Total Interactions</div>
          <div className="font-display text-3xl font-bold text-[#2DD4BF] tabular-nums mt-2">
            {totalHits}
          </div>
        </div>
      </div>

      {/* Ready-Made Templates */}
      <div className="hm-surface rounded-xl p-6 space-y-4">
        <div>
          <h2 className="font-display text-base font-bold text-[#F8FAFC]">Ready-Made Bait Templates</h2>
          <p className="text-xs text-[#94A3B8] mt-0.5">
            Synthetic, isolated decoy templates with unique tracking IDs. Zero executable uploads or real credentials.
          </p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
          {templates.map((tpl) => {
            const Icon = ASSET_TYPE_ICONS[tpl.asset_type];
            return (
              <div
                key={tpl.template_id}
                className="hm-surface-interactive rounded-xl p-4 flex flex-col justify-between gap-4"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="w-8 h-8 rounded-lg bg-[#14B8A6]/12 border border-[#14B8A6]/25 flex items-center justify-center text-[#5EEAD4]">
                      <Icon className="w-4 h-4" />
                    </div>
                    <span className="text-[11px] font-mono text-[#94A3B8]">
                      {ASSET_TYPE_LABELS[tpl.asset_type]}
                    </span>
                  </div>
                  <div className="font-display text-sm font-bold text-[#F8FAFC]">{tpl.label}</div>
                  <p className="text-xs text-[#94A3B8] leading-relaxed">{tpl.summary}</p>
                </div>
                {canMutate && (
                  <button
                    type="button"
                    onClick={() => openFromTemplate(tpl)}
                    className="w-full px-3 py-2 rounded-lg bg-[#0B111C]/70 border border-slate-400/15 hover:border-[#2DD4BF]/55 hover:text-[#5EEAD4] text-xs font-medium text-[#E2E8F0] cursor-pointer transition-colors"
                  >
                    Use Template
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Asset Registry Table */}
      <div className="hm-surface rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-400/10 flex items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-bold text-[#F8FAFC]">Bait Asset Registry</h2>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Includes the 4 built-in HoneyMux canary routes plus all custom synthetic assets.
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
              <tr>
                <th className="text-left font-medium px-5 py-3">Asset</th>
                <th className="text-left font-medium px-4 py-3">Type</th>
                <th className="text-left font-medium px-4 py-3">Website</th>
                <th className="text-left font-medium px-4 py-3">Public Path</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-left font-medium px-4 py-3">Hits</th>
                <th className="text-right font-medium px-5 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-400/8">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-[#64748B]">
                    Loading bait assets...
                  </td>
                </tr>
              ) : (
                baits.map((b) => (
                  <tr key={b.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="px-5 py-3">
                      <button
                        type="button"
                        onClick={() => setSelectedId(b.id)}
                        className="text-left cursor-pointer group"
                      >
                        <div className="text-[#F1F5F9] font-medium group-hover:text-[#2DD4BF] flex items-center gap-1.5">
                          <Target className="w-3.5 h-3.5 text-[#FBBF24]" />
                          <span>{b.name}</span>
                        </div>
                        <div className="font-mono text-[11px] text-[#64748B]">
                          {b.tracking_token}
                        </div>
                      </button>
                    </td>
                    <td className="px-4 py-3 text-[#CBD5E1]">{ASSET_TYPE_LABELS[b.asset_type]}</td>
                    <td className="px-4 py-3 text-[#94A3B8]">{b.website_name}</td>
                    <td className="px-4 py-3 font-mono">
                      <div className="text-[#2DD4BF]">{getPublicBaitPath(b)}</div>
                      <div className="text-[10px] text-[#64748B]">
                        test: {b.hosted_trap_url}
                      </div>
                    </td>
                    <td
                      className={`px-4 py-3 capitalize font-medium ${
                        b.status === 'active'
                          ? 'text-[#34D399]'
                          : b.status === 'inactive'
                            ? 'text-[#FBBF24]'
                            : 'text-[#64748B]'
                      }`}
                    >
                      {b.status}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-[#F1F5F9]">
                      {b.trigger_count}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap space-x-2">
                      {canMutate && b.status === 'active' && (
                        <button
                          type="button"
                          disabled={testingId === b.id}
                          onClick={() => void handleTestHit(b)}
                          className="text-[#2DD4BF] hover:underline font-medium cursor-pointer"
                        >
                          {testingId === b.id ? 'Testing…' : 'Test Hit'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setSelectedId(b.id)}
                        className="text-[#CBD5E1] hover:text-white cursor-pointer"
                      >
                        History
                      </button>
                      {canMutate && b.status !== 'retired' && (
                        <button
                          type="button"
                          onClick={() => void handleToggleStatus(b)}
                          className="text-[#94A3B8] hover:text-[#FBBF24] cursor-pointer inline-flex items-center gap-0.5"
                          title={b.status === 'active' ? 'Pause bait' : 'Activate bait'}
                        >
                          <Power className="w-3.5 h-3.5" />
                        </button>
                      )}
                      {isAdmin && !b.is_builtin && b.status !== 'retired' && (
                        <button
                          type="button"
                          onClick={() => void handleRetire(b)}
                          className="text-[#94A3B8] hover:text-[#F87171] cursor-pointer inline-flex items-center gap-0.5"
                          title="Retire asset (preserves history)"
                        >
                          <Archive className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create Bait Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 bg-[#04070D]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg hm-surface hm-glow-teal rounded-2xl overflow-hidden shadow-2xl">
            <div className="px-5 py-4 border-b border-slate-400/12 flex items-center justify-between">
              <div>
                <h3 className="font-display text-base font-bold text-[#F8FAFC]">Create Digital Bait Asset</h3>
                <p className="text-xs text-[#94A3B8]">
                  {createMode === 'template' ? 'From ready-made template' : 'Custom safe configuration'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="p-1.5 rounded-lg text-[#94A3B8] hover:text-white hover:bg-slate-800/60 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={(e) => void handleCreate(e)} className="p-5 space-y-4">
              <div className="flex gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setCreateMode('template')}
                  className={`flex-1 py-2 rounded-lg border cursor-pointer transition-colors ${
                    createMode === 'template'
                      ? 'bg-[#14B8A6]/12 border-[#14B8A6]/50 text-[#5EEAD4] font-medium'
                      : 'border-slate-400/15 text-[#94A3B8] hover:text-[#E2E8F0]'
                  }`}
                >
                  Template
                </button>
                <button
                  type="button"
                  onClick={() => setCreateMode('custom')}
                  className={`flex-1 py-2 rounded-lg border cursor-pointer transition-colors ${
                    createMode === 'custom'
                      ? 'bg-[#14B8A6]/12 border-[#14B8A6]/50 text-[#5EEAD4] font-medium'
                      : 'border-slate-400/15 text-[#94A3B8] hover:text-[#E2E8F0]'
                  }`}
                >
                  Custom Safe Bait
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="text-[#94A3B8]">Asset Name</span>
                  <input
                    required
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    placeholder="Staging DB Backup"
                    className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-[#94A3B8]">Asset Type</span>
                  <select
                    value={formType}
                    onChange={(e) => setFormType(e.target.value as BaitAssetType)}
                    className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                  >
                    {Object.entries(ASSET_TYPE_LABELS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1 text-xs">
                  <span className="text-[#94A3B8]">Website Assignment</span>
                  <select
                    value={formWebsiteId}
                    onChange={(e) => setFormWebsiteId(e.target.value)}
                    className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                  >
                    <option value="global">Global / HoneyMux Hosted</option>
                    {data.websites.map((w) => (
                      <option key={w.id} value={w.id}>
                        {w.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-[#94A3B8]">Response Format</span>
                  <select
                    value={formFormat}
                    onChange={(e) =>
                      setFormFormat(e.target.value as 'text' | 'json' | 'html_mock')
                    }
                    className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                  >
                    <option value="json">JSON manifest</option>
                    <option value="text">Plain text (.env / memo)</option>
                    <option value="html_mock">Synthetic portal page</option>
                  </select>
                </label>
              </div>

              <label className="block space-y-1 text-xs">
                <span className="text-[#94A3B8]">Resource Path (validated — no traversal or executables)</span>
                <input
                  required
                  value={formPath}
                  onChange={(e) => setFormPath(e.target.value)}
                  placeholder="/config/.env.staging"
                  className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 font-mono text-[#2DD4BF] outline-none focus:border-[#2DD4BF]"
                />
              </label>

              <label className="block space-y-1 text-xs">
                <span className="text-[#94A3B8]">Description</span>
                <input
                  value={formDescription}
                  onChange={(e) => setFormDescription(e.target.value)}
                  placeholder="Why this decoy exists and what access indicates"
                  className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 text-[#F1F5F9] outline-none focus:border-[#2DD4BF]"
                />
              </label>

              <label className="block space-y-1 text-xs">
                <span className="text-[#94A3B8]">Synthetic Fields (one key=value per line)</span>
                <textarea
                  rows={4}
                  value={formKeyValue}
                  onChange={(e) => setFormKeyValue(e.target.value)}
                  className="w-full bg-[#0B111C] border border-slate-400/15 rounded-lg px-3 py-2 font-mono text-[11px] text-[#E2E8F0] outline-none focus:border-[#2DD4BF]"
                />
              </label>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="px-4 py-2 rounded-lg border border-slate-400/20 hover:border-slate-300/35 text-xs text-[#CBD5E1] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="hm-btn-primary px-4 py-2 rounded-lg text-xs cursor-pointer disabled:opacity-50"
                >
                  {submitting ? 'Creating...' : 'Create Bait Asset'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
