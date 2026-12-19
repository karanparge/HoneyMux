import crypto from 'node:crypto';
import type { ActiveStage, PerClassMetrics } from '../types/deception.ts';
import { ACTIVE_STAGES, ML_FEATURE_NAMES } from './mlModel.ts';

export interface CsvTrainingResult {
  model_id: string;
  algorithm: 'logreg_csv_custom';
  dataset_source: string;
  trained_at: string;
  total_rows: number;
  train_rows: number;
  test_rows: number;
  train_families: number;
  test_families: number;
  leakage_free: boolean;
  accuracy_pct: number;
  macro_f1_pct: number;
  confusion_matrix: number[][];
  per_class: PerClassMetrics[];
  feature_weights_norm: Array<{ feature: string; importance: number }>;
  stages: ActiveStage[];
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function softmax(logits: number[]): number[] {
  const maxL = Math.max(...logits);
  const exps = logits.map((v) => Math.exp(Math.max(-30, Math.min(30, v - maxL))));
  const sum = exps.reduce((a, b) => a + b, 0) || 1;
  return exps.map((e) => e / sum);
}

export function trainFromCsvDataset(
  csvText: string,
  datasetLabel: string = 'uploaded_csv',
): CsvTrainingResult {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length < 25) {
    throw new Error('CSV must contain a header row and at least 24 labeled sample rows.');
  }
  if (lines.length > 20001) {
    throw new Error('CSV exceeds maximum in-app limit of 20,000 rows. Use python_lab/src/train_model.py for multi-GB datasets.');
  }

  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const required = [...ML_FEATURE_NAMES, 'stage', 'family_id'];
  const missing = required.filter((col) => !headers.includes(col));
  if (missing.length > 0) {
    throw new Error(`CSV is missing required columns: ${missing.join(', ')}`);
  }

  const colIdx = new Map<string, number>();
  headers.forEach((h, i) => colIdx.set(h, i));

  const samples: Array<{ x: number[]; y: number; familyId: string }> = [];
  for (let i = 1; i < lines.length; i += 1) {
    const cells = parseCsvLine(lines[i]);
    if (cells.length < headers.length) continue;
    const rawStage = cells[colIdx.get('stage')!]?.toLowerCase();
    const y = ACTIVE_STAGES.indexOf(rawStage as ActiveStage);
    if (y === -1) continue;
    const familyId = cells[colIdx.get('family_id')!] || `fam_${i}`;
    const x = ML_FEATURE_NAMES.map((feat) => {
      const val = Number(cells[colIdx.get(feat)!]);
      return Number.isFinite(val) ? val : 0;
    });
    samples.push({ x, y, familyId });
  }

  if (samples.length < 20) {
    throw new Error('Too few valid rows after parsing stages. Valid stages: reconnaissance, credential_probing, exploitation, post_compromise, benign.');
  }

  // Group strictly by family_id so ZERO leakage occurs between train and test splits.
  const uniqueFamilies = Array.from(new Set(samples.map((s) => s.familyId))).sort();
  if (uniqueFamilies.length < 2) {
    throw new Error('Dataset must contain at least 2 distinct family_id groups for leakage-free splitting.');
  }
  const testFamCount = Math.max(1, Math.round(uniqueFamilies.length * 0.25));
  const testFamiliesSet = new Set(uniqueFamilies.slice(uniqueFamilies.length - testFamCount));

  const trainSet = samples.filter((s) => !testFamiliesSet.has(s.familyId));
  const testSet = samples.filter((s) => testFamiliesSet.has(s.familyId));

  // Double-check zero overlap
  const trainFamSet = new Set(trainSet.map((s) => s.familyId));
  const overlap = [...testFamiliesSet].filter((f) => trainFamSet.has(f));
  const leakageFree = overlap.length === 0;

  const d = ML_FEATURE_NAMES.length;
  const k = ACTIVE_STAGES.length;

  // Standardize features using TRAIN stats ONLY
  const means = new Array<number>(d).fill(0);
  const stds = new Array<number>(d).fill(0);
  for (const s of trainSet) {
    for (let j = 0; j < d; j += 1) means[j] += s.x[j];
  }
  for (let j = 0; j < d; j += 1) means[j] /= Math.max(1, trainSet.length);
  for (const s of trainSet) {
    for (let j = 0; j < d; j += 1) stds[j] += (s.x[j] - means[j]) ** 2;
  }
  for (let j = 0; j < d; j += 1) {
    stds[j] = Math.sqrt(stds[j] / Math.max(1, trainSet.length)) || 1;
  }

  const normX = (x: number[]) => x.map((v, j) => (v - means[j]) / stds[j]);
  const trainNorm = trainSet.map((s) => ({ x: normX(s.x), y: s.y }));
  const testNorm = testSet.map((s) => ({ x: normX(s.x), y: s.y }));

  // Train L2-regularized Multinomial Logistic Regression (batch gradient descent)
  const weights: number[][] = Array.from({ length: k }, () => new Array<number>(d).fill(0));
  const biases = new Array<number>(k).fill(0);
  const lr = 0.25;
  const lambda = 0.05;
  const epochs = 180;

  for (let ep = 0; ep < epochs; ep += 1) {
    const gradW: number[][] = Array.from({ length: k }, () => new Array<number>(d).fill(0));
    const gradB = new Array<number>(k).fill(0);
    for (const s of trainNorm) {
      const logits = weights.map((row, c) =>
        row.reduce((sum, w, j) => sum + w * s.x[j], biases[c]),
      );
      const probs = softmax(logits);
      for (let c = 0; c < k; c += 1) {
        const diff = probs[c] - (c === s.y ? 1 : 0);
        gradB[c] += diff;
        for (let j = 0; j < d; j += 1) gradW[c][j] += diff * s.x[j];
      }
    }
    const n = Math.max(1, trainNorm.length);
    for (let c = 0; c < k; c += 1) {
      biases[c] -= lr * (gradB[c] / n);
      for (let j = 0; j < d; j += 1) {
        weights[c][j] -= lr * (gradW[c][j] / n + lambda * weights[c][j]);
      }
    }
  }

  // Evaluate on held-out test set
  const confusion: number[][] = Array.from({ length: k }, () => new Array<number>(k).fill(0));
  let correct = 0;
  for (const s of testNorm) {
    const logits = weights.map((row, c) =>
      row.reduce((sum, w, j) => sum + w * s.x[j], biases[c]),
    );
    const probs = softmax(logits);
    let pred = 0;
    for (let c = 1; c < k; c += 1) {
      if (probs[c] > probs[pred]) pred = c;
    }
    confusion[s.y][pred] += 1;
    if (pred === s.y) correct += 1;
  }

  const perClass: PerClassMetrics[] = ACTIVE_STAGES.map((stage, c) => {
    const tp = confusion[c][c];
    const rowSum = confusion[c].reduce((a, b) => a + b, 0);
    const colSum = confusion.reduce((a, row) => a + row[c], 0);
    const precision = colSum > 0 ? tp / colSum : 0;
    const recall = rowSum > 0 ? tp / rowSum : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    return {
      stage,
      precision: Number((precision * 100).toFixed(1)),
      recall: Number((recall * 100).toFixed(1)),
      f1: Number((f1 * 100).toFixed(1)),
      support: rowSum,
    };
  });

  const activeClasses = perClass.filter((p) => p.support > 0);
  const macroF1 =
    activeClasses.length > 0
      ? activeClasses.reduce((a, b) => a + b.f1, 0) / activeClasses.length
      : 0;

  const rawImp = ML_FEATURE_NAMES.map((feat, j) => ({
    feature: feat,
    raw: weights.reduce((acc, row) => acc + Math.abs(row[j]), 0),
  }));
  const maxImp = Math.max(...rawImp.map((r) => r.raw), 0.0001);
  const featureWeightsNorm = rawImp
    .map((r) => ({ feature: r.feature, importance: Number((r.raw / maxImp).toFixed(3)) }))
    .sort((a, b) => b.importance - a.importance);

  return {
    model_id: `csv_${crypto.randomUUID().slice(0, 8)}`,
    algorithm: 'logreg_csv_custom',
    dataset_source: datasetLabel.slice(0, 80),
    trained_at: new Date().toISOString(),
    total_rows: samples.length,
    train_rows: trainSet.length,
    test_rows: testSet.length,
    train_families: uniqueFamilies.length - testFamiliesSet.size,
    test_families: testFamiliesSet.size,
    leakage_free: leakageFree,
    accuracy_pct: Number(((correct / Math.max(1, testSet.length)) * 100).toFixed(1)),
    macro_f1_pct: Number(macroF1.toFixed(1)),
    confusion_matrix: confusion,
    per_class: perClass,
    feature_weights_norm: featureWeightsNorm,
    stages: ACTIVE_STAGES,
  };
}
