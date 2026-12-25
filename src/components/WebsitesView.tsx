import React, { useEffect, useState } from 'react';
import { Plus, KeyRound, Play, Copy, Check, UserPlus, Trash2, ExternalLink, Download, Globe } from 'lucide-react';
import type { OverviewPayload, UserRole } from '../types/api.ts';
import { authFetch } from '../lib/firebase.ts';

interface WebsitesViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
}

interface AdminUserRow {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
  lastSeenAt: string;
}

interface OperatorRow {
  email: string;
  role: UserRole;
  note: string;
  created_at: string;
  is_owner: boolean;
}

const MAX_WEBSITES = 10;

export function WebsitesView({ data, onRefresh }: WebsitesViewProps) {
  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const [environment, setEnvironment] = useState<'staging' | 'local_lab' | 'production_demo'>('staging');
  const [revealedKey, setRevealedKey] = useState<{ siteName: string; key: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [adminUsers, setAdminUsers] = useState<AdminUserRow[]>([]);
  const [operators, setOperators] = useState<OperatorRow[]>([]);
  const [newOpEmail, setNewOpEmail] = useState('');
  const [newOpRole, setNewOpRole] = useState<UserRole>('viewer');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const isAdmin = data.user.role === 'admin';
  const canMutate = isAdmin || data.user.role === 'analyst';
  const atLimit = data.websites.length >= MAX_WEBSITES;

  const loadOperators = () => {
    if (!isAdmin) return;
    authFetch('/api/operators')
      .then((r) => (r.ok ? r.json() : null))
      .then((payload) => {
        if (payload?.operators) setOperators(payload.operators as OperatorRow[]);
      })
      .catch(() => {});
  };

  useEffect(() => {
    if (!isAdmin) return;
    authFetch('/api/users')
      .then((r) => (r.ok ? r.json() : null))
      .then((payload) => {
        if (payload?.users) setAdminUsers(payload.users as AdminUserRow[]);
      })
      .catch(() => {});
    loadOperators();
  }, [isAdmin]);

  const handleApproveOperator = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !newOpEmail.trim()) return;
    const resp = await authFetch('/api/operators', {
      method: 'POST',
      body: JSON.stringify({ email: newOpEmail.trim(), role: newOpRole }),
    });
    const json = (await resp.json()) as { error?: string };
    if (!resp.ok) {
      setMessage(json.error || 'Could not approve email.');
      return;
    }
    setMessage(`Approved ${newOpEmail.trim().toLowerCase()} with ${newOpRole} role.`);
    setNewOpEmail('');
    loadOperators();
  };

  const handleRevokeOperator = async (email: string) => {
    if (!isAdmin) return;
    const resp = await authFetch(`/api/operators/${encodeURIComponent(email)}`, {
      method: 'DELETE',
    });
    const json = (await resp.json()) as { error?: string };
    if (!resp.ok) {
      setMessage(json.error || 'Could not revoke operator.');
      return;
    }
    setMessage(`Revoked SOC access for ${email}.`);
    loadOperators();
  };

  const handleAddSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !domain.trim() || !canMutate) return;
    setBusy(true);
    setMessage(null);
    try {
      const resp = await authFetch('/api/websites', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          domain: domain.trim(),
          environment,
          assigned_decoys: ['opencanary_low', 'vuln_web_api'],
        }),
      });
      const json = (await resp.json()) as {
        website?: { name: string };
        one_time_integration_key?: string;
        error?: string;
      };
      if (!resp.ok || !json.one_time_integration_key) {
        throw new Error(json.error || 'Could not add website.');
      }
      setRevealedKey({ siteName: json.website?.name || name, key: json.one_time_integration_key });
      setName('');
      setDomain('');
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Failed to register website.');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSite = async (siteId: string, siteName: string) => {
    if (!isAdmin) return;
    const resp = await authFetch(`/api/websites/${encodeURIComponent(siteId)}`, {
      method: 'DELETE',
    });
    if (!resp.ok) {
      setMessage(`Could not remove ${siteName}.`);
      return;
    }
    setMessage(`Removed ${siteName} from monitored websites.`);
    await onRefresh();
  };

  const handleRotateKey = async (siteId: string, siteName: string) => {
    if (!isAdmin) return;
    const resp = await authFetch(`/api/websites/${siteId}/rotate-key`, { method: 'POST' });
    if (!resp.ok) return;
    const json = (await resp.json()) as { one_time_integration_key: string };
    setRevealedKey({ siteName, key: json.one_time_integration_key });
    await onRefresh();
  };

  const handleTestEvent = async (siteId: string, kind: 'attack' | 'benign') => {
    if (!canMutate) return;
    await authFetch(`/api/websites/${siteId}/test-event`, {
      method: 'POST',
      body: JSON.stringify({ kind }),
    });
    setMessage(`Sent ${kind} telemetry probe to website ingestion pipeline.`);
    await onRefresh();
  };

  const handleRoleChange = async (uid: string, role: UserRole) => {
    if (!isAdmin) return;
    const resp = await authFetch(`/api/users/${uid}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
    if (resp.ok) {
      setAdminUsers((prev) => prev.map((u) => (u.uid === uid ? { ...u, role } : u)));
      loadOperators();
      setMessage('User RBAC role updated.');
    }
  };

  const copySnippet = () => {
    if (!revealedKey) return;
    const curl = `curl -X POST "${window.location.origin}/api/ingest/site" -H "Content-Type: application/json" -H "X-Aegis-Key: ${revealedKey.key}" -d '{"path":"/api/v1/users","payload":"id=1 UNION SELECT null--"}'`;
    navigator.clipboard.writeText(curl).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-display text-2xl font-bold tracking-tight text-[#F8FAFC]">Monitored Websites &amp; RBAC Access</h2>
        <p className="text-xs text-[#94A3B8] mt-1">
          Register your own sites, open the silent test targets, and control who can access HoneyMux
        </p>
      </div>

      {/* Featured Standalone Target: NovaCampus University */}
      <div className="hm-surface hm-glow-teal rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-[#14B8A6]/12 border border-[#14B8A6]/30 flex items-center justify-center text-[#5EEAD4] shrink-0">
            <Globe className="w-5 h-5" />
          </div>
          <div className="space-y-1 min-w-0">
            <div className="font-display text-base font-bold text-[#F8FAFC]">
              NovaCampus University — Standalone Target
            </div>
            <p className="text-xs text-[#94A3B8] max-w-2xl leading-relaxed">
              Full-featured research university website with 18-course searchable catalog, student &amp; faculty portal login, admissions form, built-in canaries, and dynamic Digital Bait Studio sync. Live preview forwards suspicious searches and failed logins straight into HoneyMux.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <a
            href="/novacampus/"
            target="_blank"
            rel="noreferrer"
            className="hm-btn-primary px-3.5 py-2 rounded-lg text-xs inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            <span>Open Live Preview</span>
          </a>
          <a
            href="/downloads/novacampus-portal.zip"
            download="novacampus-portal.zip"
            className="px-3.5 py-2 rounded-lg bg-slate-900/60 border border-slate-400/20 hover:border-[#2DD4BF]/50 text-xs font-medium text-[#E2E8F0] inline-flex items-center gap-1.5 whitespace-nowrap transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Standalone (.zip)</span>
          </a>
        </div>
      </div>

      {message && (
        <div className="bg-[#0F2526]/90 border border-[#14B8A6]/35 text-[#CCFBF1] rounded-xl px-4 py-3 text-xs">
          {message}
        </div>
      )}

      {revealedKey && (
        <div className="bg-[#1F160A] border border-[#92400E] rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-semibold text-[#FDE68A]">
              One-Time Secret Key for {revealedKey.siteName} — copy now (not saved in plaintext)
            </div>
            <button
              type="button"
              onClick={() => setRevealedKey(null)}
              className="text-xs text-[#FCD34D] hover:underline cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <p className="text-[11px] text-[#FCD34D]/90">
            Have your website server send suspicious requests to <span className="font-mono">/api/ingest/site</span> with the <span className="font-mono">X-Aegis-Key</span> header below.
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 px-3 py-2 rounded bg-[#0B111C] border border-[#78350F] font-mono text-xs text-[#FDE68A] truncate">
              {revealedKey.key}
            </code>
            <button
              type="button"
              onClick={copySnippet}
              className="px-3 py-2 rounded-md bg-[#D97706] hover:bg-[#B45309] text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied curl' : 'Copy curl'}</span>
            </button>
          </div>
        </div>
      )}

      {/* Add a Website Corner + Lab-Scale Limits */}
      {canMutate && (
        <div className="hm-surface rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-400/10 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">Add a Website</h3>
              <p className="text-[11px] text-[#94A3B8] mt-0.5">
                Generates a hashed one-time integration key so your website can report traffic to HoneyMux.
              </p>
            </div>
            <span className="font-mono text-xs text-[#2DD4BF] tabular-nums">
              {data.websites.length} / {MAX_WEBSITES} slots used
            </span>
          </div>
          <form
            onSubmit={(e) => void handleAddSite(e)}
            className="p-5 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-3">
              <label className="block text-xs text-[#94A3B8] mb-1">Website Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Student Research Portal"
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9] focus:outline-none focus:border-[#14B8A6]"
              />
            </div>
            <div className="md:col-span-4">
              <label className="block text-xs text-[#94A3B8] mb-1">Domain / URL</label>
              <input
                type="text"
                required
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="portal.example.edu"
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9] focus:outline-none focus:border-[#14B8A6]"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs text-[#94A3B8] mb-1">Environment</label>
              <select
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as 'staging' | 'local_lab' | 'production_demo')}
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9] focus:outline-none focus:border-[#14B8A6]"
              >
                <option value="staging">staging</option>
                <option value="local_lab">local_lab</option>
                <option value="production_demo">production_demo</option>
              </select>
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={busy || atLimit}
                className="w-full px-4 py-2 rounded-md hm-btn-primary text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{atLimit ? 'Limit Reached (10/10)' : 'Add Website'}</span>
              </button>
            </div>
          </form>
          <div className="px-5 py-3 bg-[#0B111C] border-t border-slate-400/10 text-[11px] text-[#94A3B8] flex flex-wrap gap-x-6 gap-y-1">
            <span>Limit: max 10 sites per lab instance</span>
            <span>Traffic cap: 90 events/min per source IP</span>
            <span>Integration required: external sites must send logs using their secret key (cannot spy on sites you do not own)</span>
          </div>
        </div>
      )}

      {/* Monitored Websites Table */}
      <div className="hm-surface rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#0B111C]/75 text-[#94A3B8] border-b border-slate-400/10">
              <tr>
                <th className="text-left px-5 py-3 font-medium">Website</th>
                <th className="text-left px-4 py-3 font-medium">Hashed Key Prefix</th>
                <th className="text-right px-4 py-3 font-medium">Events</th>
                <th className="text-right px-4 py-3 font-medium">Suspicious</th>
                <th className="text-right px-5 py-3 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-400/8">
              {data.websites.map((w) => (
                <tr key={w.id} className="hover:bg-slate-800/35 transition-colors">
                  <td className="px-5 py-3">
                    <div className="font-medium text-[#F1F5F9]">{w.name}</div>
                    <div className="font-mono text-[11px] text-[#64748B]">{w.domain}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[#94A3B8]">{w.key_prefix}</td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-[#E2E8F0]">
                    {w.total_events_collected}
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-[#F59E0B]">
                    {w.suspicious_events_collected}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <div className="inline-flex items-center gap-3">
                      {canMutate && (
                        <button
                          type="button"
                          onClick={() => void handleTestEvent(w.id, 'attack')}
                          className="text-[#2DD4BF] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                        >
                          <Play className="w-3 h-3" />
                          <span>Probe</span>
                        </button>
                      )}
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => void handleRotateKey(w.id, w.name)}
                          className="text-[#FBBF24] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                        >
                          <KeyRound className="w-3 h-3" />
                          <span>Rotate Key</span>
                        </button>
                      )}
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => void handleDeleteSite(w.id, w.name)}
                          className="text-[#F87171] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Remove</span>
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {isAdmin && (
        <div className="hm-surface rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-400/10">
            <div className="text-sm font-semibold text-[#F1F5F9]">
              Approved Operators (Default-Deny Allowlist)
            </div>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">
              Only verified emails listed below can open this SOC. Unlisted accounts receive HTTP 403.
            </p>
          </div>
          <form
            onSubmit={(e) => void handleApproveOperator(e)}
            className="px-5 py-4 border-b border-slate-400/10 bg-[#0B111C] grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-6">
              <label className="block text-xs text-[#94A3B8] mb-1">Operator Email</label>
              <input
                type="email"
                required
                value={newOpEmail}
                onChange={(e) => setNewOpEmail(e.target.value)}
                placeholder="examiner@university.edu"
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9] focus:outline-none focus:border-[#14B8A6]"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-xs text-[#94A3B8] mb-1">Role</label>
              <select
                value={newOpRole}
                onChange={(e) => setNewOpRole(e.target.value as UserRole)}
                className="w-full px-3 py-2 rounded-md bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9] focus:outline-none focus:border-[#14B8A6]"
              >
                <option value="viewer">viewer (read-only)</option>
                <option value="analyst">analyst</option>
                <option value="admin">admin</option>
              </select>
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                className="w-full px-4 py-2 rounded-md hm-btn-primary text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <UserPlus className="w-3.5 h-3.5" />
                <span>Approve Email</span>
              </button>
            </div>
          </form>
          <div className="divide-y divide-slate-400/8 text-xs">
            {operators.map((op) => (
              <div key={op.email} className="px-5 py-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="font-mono text-[#F1F5F9] truncate">{op.email}</div>
                  <div className="text-[11px] text-[#64748B]">
                    {op.is_owner ? 'Primary owner (locked)' : op.note || 'Approved operator'}
                  </div>
                </div>
                <div className="flex items-center gap-4 shrink-0">
                  <span className="font-mono text-[11px] text-[#2DD4BF] uppercase tracking-wider">
                    {op.role}
                  </span>
                  {op.is_owner ? (
                    <span className="text-[11px] text-[#64748B] whitespace-nowrap">Owner</span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void handleRevokeOperator(op.email)}
                      className="text-[#F87171] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                    >
                      <Trash2 className="w-3 h-3" />
                      <span>Revoke</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {isAdmin && adminUsers.length > 0 && (
        <div className="hm-surface rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-400/10 text-sm font-semibold text-[#F1F5F9]">
            RBAC Operator Access Control
          </div>
          <div className="divide-y divide-slate-400/8 text-xs">
            {adminUsers.map((u) => (
              <div key={u.uid} className="px-5 py-3 flex items-center justify-between gap-4">
                <div>
                  <div className="text-[#F1F5F9] font-medium">{u.displayName}</div>
                  <div className="text-[#64748B] font-mono text-[11px]">{u.email}</div>
                </div>
                <select
                  value={u.role}
                  onChange={(e) => void handleRoleChange(u.uid, e.target.value as UserRole)}
                  className="px-2.5 py-1.5 rounded bg-[#0B111C] border border-slate-400/15 text-xs text-[#F1F5F9]"
                >
                  <option value="admin">admin</option>
                  <option value="analyst">analyst</option>
                  <option value="viewer">viewer</option>
                </select>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
