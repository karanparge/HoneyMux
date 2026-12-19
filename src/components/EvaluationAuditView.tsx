import React, { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Download, ShieldCheck, AlertTriangle, Play } from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type { AuditChainVerification, EvaluationReport } from '../types/deception.ts';
import { authFetch } from '../lib/firebase.ts';

interface EvaluationAuditViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
}

export function EvaluationAuditView({ data, onRefresh }: EvaluationAuditViewProps) {
  const [evalReport, setEvalReport] = useState<EvaluationReport | null>(data.latestEvaluation);
  const [verifyResult, setVerifyResult] = useState<AuditChainVerification | null>(null);
  const [tamperResult, setTamperResult] = useState<(AuditChainVerification & { tampered_index: number | null }) | null>(null);
  const [pythonFiles, setPythonFiles] = useState<Array<{ path: string; content: string }>>([]);
  const [activePyFile, setActivePyFile] = useState<string>('');
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';

  const runEval = async () => {
    setBusy('eval');
    try {
      const resp = await authFetch('/api/evaluation/run', {
        method: 'POST',
        body: JSON.stringify({ split_mode: 'held_out' }),
      });
      if (!resp.ok) throw new Error('Evaluation failed.');
      setEvalReport((await resp.json()) as EvaluationReport);
      setMessage('Held-out baseline & ablation evaluation completed.');
      await onRefresh();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Evaluation error.');
    } finally {
      setBusy(null);
    }
  };

  const handleVerify = async () => {
    setBusy('verify');
    try {
      const resp = await authFetch('/api/audit/verify');
      setVerifyResult((await resp.json()) as AuditChainVerification);
    } finally {
      setBusy(null);
    }
  };

  const handleTamperTest = async () => {
    setBusy('tamper');
    try {
      const resp = await authFetch('/api/audit/tamper-test', { method: 'POST' });
      setTamperResult((await resp.json()) as AuditChainVerification & { tampered_index: number | null });
    } finally {
      setBusy(null);
    }
  };

  const handleLoadPython = async () => {
    setBusy('py');
    try {
      const resp = await authFetch('/api/artifacts/python');
      const payload = (await resp.json()) as { files: Array<{ path: string; content: string }> };
      setPythonFiles(payload.files);
      if (payload.files[0]) setActivePyFile(payload.files[0].path);
    } finally {
      setBusy(null);
    }
  };

  const downloadAuthenticated = async (url: string, filename: string) => {
    const resp = await authFetch(url);
    if (!resp.ok) return;
    const blob = await resp.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  const chartData = (evalReport?.summaries || []).map((s) => ({
    name: s.policy,
    accuracy: s.selection_accuracy_pct,
    useful: s.avg_useful_events,
  }));

  const selectedFileObj = pythonFiles.find((f) => f.path === activePyFile);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-[#F1F5F9]">
            Evaluation, Audit Ledger &amp; Python Lab Bundle
          </h2>
          <p className="text-xs text-[#94A3B8] mt-1">
            Compare B1–B4 baselines vs P, verify SHA-256 hash chaining, and export the complete offline Docker/Python lab
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!canMutate || busy !== null}
            onClick={() => void runEval()}
            className="px-3.5 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{busy === 'eval' ? 'Running...' : 'Run Held-Out Evaluation'}</span>
          </button>
          <button
            type="button"
            onClick={() => void downloadAuthenticated('/api/export/python-zip', 'honeymux-python-lab.zip')}
            className="px-3.5 py-2 rounded-lg border border-[#334155] hover:border-[#14B8A6] text-xs text-[#F1F5F9] font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Python Lab ZIP</span>
          </button>
        </div>
      </div>

      {message && (
        <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-lg px-4 py-3 text-xs">
          {message}
        </div>
      )}

      {/* Baseline Chart */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
        <div className="flex items-baseline justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#F1F5F9]">Baseline &amp; Ablation Comparison</h3>
            <p className="text-xs text-[#94A3B8]">
              Selection accuracy (%) across held-out disjoint scenario families
            </p>
          </div>
          {evalReport && (
            <button
              type="button"
              onClick={() => void downloadAuthenticated('/api/evaluation/csv', 'honeymux_evaluation.csv')}
              className="text-xs text-[#2DD4BF] hover:underline cursor-pointer"
            >
              Export CSV
            </button>
          )}
        </div>
        {chartData.length === 0 ? (
          <div className="py-10 text-center text-xs text-[#64748B]">
            Click Run Held-Out Evaluation to execute B1–B4 vs Proposed Context-Aware selector comparisons.
          </div>
        ) : (
          <div className="h-[240px]">
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#CBD5E1', fontSize: 11 }} axisLine={false} />
                <YAxis tick={{ fill: '#64748B', fontSize: 11 }} axisLine={false} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E293B', fontSize: '12px', color: '#F1F5F9' }} />
                <Bar dataKey="accuracy" fill="#14B8A6" radius={[4, 4, 0, 0]} name="Selection Accuracy %" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Audit Chain Verifier */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-[#F1F5F9]">SHA-256 Hash-Chained Audit Ledger</h3>
            <p className="text-xs text-[#94A3B8]">
              {data.summary.audit_records} transactional PostgreSQL records · ordered sequential verification
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void handleVerify()}
              className="px-3 py-1.5 rounded-md border border-[#334155] hover:border-[#14B8A6] text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-[#34D399]" />
              <span>Verify Chain</span>
            </button>
            <button
              type="button"
              disabled={!canMutate}
              onClick={() => void handleTamperTest()}
              className="px-3 py-1.5 rounded-md border border-[#334155] hover:border-[#F59E0B] text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-45"
            >
              <AlertTriangle className="w-3.5 h-3.5 text-[#F59E0B]" />
              <span>Run Tamper Self-Test</span>
            </button>
            <button
              type="button"
              onClick={() => void downloadAuthenticated('/api/audit/export', 'honeymux_audit_decisions.jsonl')}
              className="px-3 py-1.5 rounded-md border border-[#334155] text-xs text-[#E2E8F0] cursor-pointer"
            >
              Export JSONL
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          {verifyResult && (
            <div className={`p-3 rounded-md border ${verifyResult.valid ? 'border-[#115E59] bg-[#0F2526] text-[#99F6E4]' : 'border-[#7F1D1D] bg-[#2A1215] text-[#FCA5A5]'}`}>
              Live chain check: <strong>{verifyResult.valid ? 'VALID' : 'BROKEN'}</strong> ({verifyResult.total_records} records verified).
            </div>
          )}
          {tamperResult && (
            <div className="p-3 rounded-md border border-[#78350F] bg-[#1F160A] text-[#FDE68A]">
              Tamper simulation altered index <strong>{tamperResult.tampered_index}</strong> — verifier immediately returned <strong>valid={String(tamperResult.valid)}</strong>.
            </div>
          )}
        </div>

        <div className="overflow-x-auto border-t border-[#1E293B] pt-3">
          <table className="w-full text-[11px]">
            <thead className="text-[#64748B]">
              <tr>
                <th className="text-left py-2 pr-3 font-medium">Logged At</th>
                <th className="text-left py-2 pr-3 font-medium">Selected Decoy</th>
                <th className="text-left py-2 pr-3 font-medium">Stage</th>
                <th className="text-left py-2 pr-3 font-medium">SHA-256 Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B] font-mono">
              {data.decisions.slice(0, 8).map((d) => (
                <tr key={d.decision_id}>
                  <td className="py-2 pr-3 text-[#94A3B8]">{new Date(d.logged_at).toLocaleTimeString()}</td>
                  <td className="py-2 pr-3 text-[#2DD4BF]">{d.selected_decoy}</td>
                  <td className="py-2 pr-3 text-[#CBD5E1] font-sans">{d.behaviour_profile.stage}</td>
                  <td className="py-2 pr-3 text-[#64748B] truncate max-w-[260px]">{d.record_hash}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Report Compliance Matrix & Python Inspector */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E293B] flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Stage I/II Compliance Matrix</h3>
          <button
            type="button"
            onClick={() => void handleLoadPython()}
            className="text-xs text-[#2DD4BF] hover:underline cursor-pointer"
          >
            Inspect Offline Python Files
          </button>
        </div>
        <div className="divide-y divide-[#1E293B]">
          {data.compliance.map((c) => (
            <div key={c.section} className="px-5 py-3 text-xs flex flex-col sm:flex-row sm:items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold text-[#E2E8F0]">{c.section}</div>
                <div className="text-[#94A3B8] mt-0.5">{c.note}</div>
                <div className="font-mono text-[11px] text-[#64748B] mt-1">{c.module}</div>
              </div>
              <span className="text-[#34D399] font-medium shrink-0 capitalize">{c.status}</span>
            </div>
          ))}
        </div>
      </div>

      {pythonFiles.length > 0 && (
        <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-[#1E293B] flex flex-wrap gap-1.5 bg-[#0B111C]">
            {pythonFiles.map((f) => (
              <button
                key={f.path}
                type="button"
                onClick={() => setActivePyFile(f.path)}
                className={`px-2.5 py-1 rounded text-[11px] font-mono cursor-pointer ${
                  activePyFile === f.path
                    ? 'bg-[#14B8A6] text-[#042F2E] font-semibold'
                    : 'text-[#94A3B8] hover:text-white'
                }`}
              >
                {f.path}
              </button>
            ))}
          </div>
          <pre className="p-4 text-[11px] font-mono text-[#CBD5E1] overflow-x-auto max-h-[320px]">
            {selectedFileObj?.content}
          </pre>
        </div>
      )}
    </div>
  );
}
