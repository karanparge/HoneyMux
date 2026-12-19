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
import { Upload, RefreshCw } from 'lucide-react';
import type { OverviewPayload } from '../types/api.ts';
import type { CsvTrainingResult } from '../engine/csvTrainer.ts';
import { authFetch } from '../lib/firebase.ts';

interface MlLabViewProps {
  data: OverviewPayload;
  onRefresh: () => Promise<void>;
}

const SAMPLE_CSV = [
  'event_count,unique_services,connection_rate_per_min,window_events_per_min,auth_attempts,auth_failure_ratio,request_path_diversity,exploit_pattern_count,command_family_count,session_duration_sec,stage_transitions,session_depth_score,stage,family_id',
  ...Array.from({ length: 8 }, (_, i) => `${18 + i},3,${30 + i * 2},${34 + i * 2},0,0,5,0,0,30,1,0.28,reconnaissance,recon_fam_${i % 4}`),
  ...Array.from({ length: 8 }, (_, i) => `${14 + i},1,${22 + i},${24 + i},${10 + i},0.92,2,0,0,45,1,0.42,credential_probing,cred_fam_${i % 4}`),
  ...Array.from({ length: 8 }, (_, i) => `${10 + i},1,${15 + i},${18 + i},0,0,4,${2 + (i % 3)},0,52,2,0.68,exploitation,exp_fam_${i % 4}`),
  ...Array.from({ length: 8 }, (_, i) => `${15 + i},1,${9 + i},${11 + i},1,0.3,2,0,${2 + (i % 3)},95,2,0.88,post_compromise,post_fam_${i % 4}`),
  ...Array.from({ length: 8 }, (_, i) => `${3 + (i % 3)},1,${3 + (i % 2)},4,0,0,1,0,0,65,0,0.12,benign,benign_fam_${i % 4}`),
].join('\n');

export function MlLabView({ data, onRefresh }: MlLabViewProps) {
  const [training, setTraining] = useState(false);
  const [seed, setSeed] = useState(data.mlSummary.seed || 42);
  const [csvText, setCsvText] = useState('');
  const [csvLabel, setCsvLabel] = useState('custom_dataset.csv');
  const [csvResult, setCsvResult] = useState<CsvTrainingResult | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const canMutate = data.user.role === 'admin' || data.user.role === 'analyst';

  const handleRetrain = async () => {
    setTraining(true);
    setError(null);
    setMessage(null);
    try {
      const resp = await authFetch('/api/ml/train', {
        method: 'POST',
        body: JSON.stringify({ seed }),
      });
      if (!resp.ok) throw new Error('Retraining failed.');
      setMessage(`Models retrained (seed ${seed}) and stored in PostgreSQL.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Training error.');
    } finally {
      setTraining(false);
    }
  };

  const handleTrainCsv = async () => {
    if (!csvText.trim()) return;
    setTraining(true);
    setError(null);
    setMessage(null);
    try {
      const resp = await authFetch('/api/ml/train-csv', {
        method: 'POST',
        body: JSON.stringify({ csv: csvText, dataset_label: csvLabel }),
      });
      const payload = (await resp.json()) as { result?: CsvTrainingResult; error?: string };
      if (!resp.ok || !payload.result) throw new Error(payload.error || 'CSV training failed.');
      setCsvResult(payload.result);
      setMessage(
        `CSV model ${payload.result.model_id} trained cleanly (leakage_free=${payload.result.leakage_free}, macro-F1 ${payload.result.macro_f1_pct}%).`,
      );
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV upload error.');
    } finally {
      setTraining(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setCsvLabel(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') setCsvText(reader.result);
    };
    reader.readAsText(file);
  };

  const gbdt = data.mlSummary.gbdt_summary;
  const logreg = data.mlSummary.logreg_summary;
  const rule = data.mlSummary.rule_baseline_test_metrics;
  const featureData = gbdt.feature_importances.slice(0, 8).map((f) => ({
    feature: f.feature.replace(/_/g, ' '),
    importance: Number((f.importance * 100).toFixed(1)),
  }));
  const gbdtMatrix = Array.isArray(gbdt.test_metrics.confusion_matrix)
    ? gbdt.test_metrics.confusion_matrix
    : gbdt.test_metrics.confusion_matrix.matrix;
  const activeConfusion = csvResult ? csvResult.confusion_matrix : gbdtMatrix;
  const stages = csvResult ? csvResult.stages : ['reconnaissance', 'credential_probing', 'exploitation', 'post_compromise', 'benign'];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-[#F1F5F9]">ML Behaviour Profiling Lab</h2>
          <p className="text-xs text-[#94A3B8] mt-1">
            Compare GBDT, L2 Multinomial LogReg, and Rule baseline — plus real CSV dataset upload &amp; leakage checks
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            type="number"
            value={seed}
            onChange={(e) => setSeed(Number(e.target.value))}
            className="w-20 px-2.5 py-2 rounded-md bg-[#0B111C] border border-[#1E293B] text-xs font-mono tabular-nums text-[#F1F5F9]"
            title="Random seed"
          />
          <button
            type="button"
            disabled={!canMutate || training}
            onClick={() => void handleRetrain()}
            className="px-3.5 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${training ? 'animate-spin' : ''}`} />
            <span>Retrain Benchmark</span>
          </button>
        </div>
      </div>

      {message && (
        <div className="bg-[#0F2526] border border-[#115E59] text-[#CCFBF1] rounded-lg px-4 py-3 text-xs">
          {message}
        </div>
      )}
      {error && (
        <div className="bg-[#2A1215] border border-[#7F1D1D] text-[#FCA5A5] rounded-lg px-4 py-3 text-xs">
          {error}
        </div>
      )}

      {/* Model Comparison Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          { name: 'GBDT (LightGBM-style)', f1: gbdt.test_metrics.macro_f1_pct, acc: gbdt.test_metrics.accuracy_pct, note: 'Primary ensemble · Non-linear splits' },
          { name: 'L2 Multinomial LogReg', f1: logreg.test_metrics.macro_f1_pct, acc: logreg.test_metrics.accuracy_pct, note: 'Linear baseline · Regularized softmax' },
          { name: 'Rule Engine v1', f1: rule.macro_f1_pct, acc: rule.accuracy_pct, note: 'Deterministic threshold baseline' },
        ].map((m) => (
          <div key={m.name} className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
            <div className="text-xs text-[#94A3B8]">{m.name}</div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#F1F5F9]">
              {m.f1.toFixed(1)}% <span className="text-xs font-normal text-[#64748B]">macro-F1</span>
            </div>
            <div className="mt-1 text-xs text-[#64748B] font-mono tabular-nums">
              Accuracy {m.acc.toFixed(1)}% · {m.note}
            </div>
          </div>
        ))}
      </div>

      {/* Feature Importance + Confusion Matrix */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-6 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5">
          <div className="mb-3">
            <h3 className="text-sm font-semibold text-[#F1F5F9]">Top Feature Importances (GBDT)</h3>
            <p className="text-xs text-[#94A3B8]">
              Disjoint family_id split · {data.mlSummary.dataset_summary.family_overlap_count === 0 ? 'Zero leakage verified' : 'Check split'}
            </p>
          </div>
          <div className="h-[240px]">
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={featureData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" horizontal={false} />
                <XAxis type="number" tick={{ fill: '#64748B', fontSize: 11 }} axisLine={false} />
                <YAxis type="category" dataKey="feature" width={135} tick={{ fill: '#CBD5E1', fontSize: 10.5 }} axisLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0B111C', borderColor: '#1E293B', fontSize: '12px', color: '#F1F5F9' }}
                />
                <Bar dataKey="importance" fill="#14B8A6" radius={[0, 4, 4, 0]} name="Weight %" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-6 bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 overflow-x-auto">
          <div className="mb-3 flex items-baseline justify-between">
            <h3 className="text-sm font-semibold text-[#F1F5F9]">
              Confusion Matrix ({csvResult ? `CSV: ${csvResult.dataset_source}` : 'GBDT Test Split'})
            </h3>
            {csvResult && (
              <button
                type="button"
                onClick={() => setCsvResult(null)}
                className="text-xs text-[#2DD4BF] hover:underline cursor-pointer"
              >
                Show GBDT
              </button>
            )}
          </div>
          <table className="w-full text-[11px] font-mono tabular-nums">
            <thead>
              <tr>
                <th className="p-2 text-left text-[#64748B]">Actual \ Pred</th>
                {stages.map((s) => (
                  <th key={s} className="p-2 text-center text-[#94A3B8]">
                    {s.slice(0, 6)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(activeConfusion as number[][]).map((row: number[], ri: number) => {
                const rowMax = Math.max(...row, 1);
                return (
                  <tr key={stages[ri]}>
                    <td className="p-2 text-[#CBD5E1] font-sans font-medium">{stages[ri].replace(/_/g, ' ')}</td>
                    {row.map((val: number, ci: number) => {
                      const intensity = val / rowMax;
                      const isDiag = ri === ci;
                      const bg =
                        val === 0
                          ? '#0B111C'
                          : isDiag
                            ? `rgba(20, 184, 166, ${0.2 + intensity * 0.55})`
                            : `rgba(239, 68, 68, ${0.15 + intensity * 0.45})`;
                      return (
                        <td
                          key={ci}
                          style={{ backgroundColor: bg }}
                          className="p-2.5 text-center border border-[#1E293B] text-[#F1F5F9]"
                        >
                          {val}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Real CSV Dataset Upload & Trainer */}
      <div className="bg-[#0E1420] border border-[#1E293B] rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-[#F1F5F9]">Upload Real CSV Dataset (CIC-IDS2018 / UNSW-NB15 Schema)</h3>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              Enforces strict disjoint <span className="font-mono">family_id</span> train/test splitting and stores metrics in PostgreSQL
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setCsvLabel('sample_cic_aligned.csv');
                setCsvText(SAMPLE_CSV);
              }}
              className="px-3 py-1.5 rounded-md border border-[#334155] hover:border-[#14B8A6] text-xs text-[#E2E8F0] cursor-pointer whitespace-nowrap"
            >
              Load Sample CSV
            </button>
            <label className="px-3 py-1.5 rounded-md border border-[#334155] hover:border-[#14B8A6] text-xs text-[#E2E8F0] inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap">
              <Upload className="w-3.5 h-3.5" />
              <span>Choose File</span>
              <input type="file" accept=".csv,text/csv" onChange={handleFileChange} className="hidden" />
            </label>
          </div>
        </div>
        <textarea
          value={csvText}
          onChange={(e) => setCsvText(e.target.value)}
          rows={5}
          placeholder="Paste CSV rows with columns: event_count,unique_services,...,stage,family_id"
          className="w-full p-3 rounded-md bg-[#0B111C] border border-[#1E293B] font-mono text-[11px] text-[#CBD5E1] focus:outline-none focus:border-[#14B8A6]"
        />
        <div className="flex items-center justify-between gap-3">
          <span className="text-xs text-[#64748B] font-mono">{csvLabel}</span>
          <button
            type="button"
            disabled={!canMutate || training || !csvText.trim()}
            onClick={() => void handleTrainCsv()}
            className="px-4 py-2 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] text-xs font-semibold cursor-pointer whitespace-nowrap disabled:opacity-45"
          >
            {training ? 'Training...' : 'Train on CSV'}
          </button>
        </div>
      </div>
    </div>
  );
}
