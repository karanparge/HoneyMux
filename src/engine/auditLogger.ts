import crypto from 'node:crypto';
import type {
  AuditChainVerification,
  DecisionRecord,
  SelectionDecision,
} from '../types/deception.ts';

export const GENESIS_HASH = '0'.repeat(64);

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  const record = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(record).sort()) {
    const val = record[key];
    if (val !== undefined) {
      sorted[key] = canonicalizeValue(val);
    }
  }
  return sorted;
}

export function computeRecordHash(
  payload: Omit<DecisionRecord, 'record_hash'>,
): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(canonicalizeValue(payload)))
    .digest('hex');
}

export function createChainedDecisionRecord(
  sessionId: string,
  decision: SelectionDecision,
  previousHash: string = GENESIS_HASH,
): DecisionRecord {
  const base: Omit<DecisionRecord, 'record_hash'> = {
    decision_id: crypto.randomUUID(),
    logged_at: new Date().toISOString(),
    session_id: sessionId,
    prev_hash: previousHash,
    ...decision,
  };
  return {
    ...base,
    record_hash: computeRecordHash(base),
  };
}

export function verifyAuditChain(records: DecisionRecord[]): AuditChainVerification {
  const checkedAt = new Date().toISOString();
  if (!records.length) {
    return {
      valid: true,
      total_records: 0,
      broken_at_index: null,
      broken_decision_id: null,
      checked_at: checkedAt,
    };
  }
  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : records[i - 1].record_hash;
    if (rec.prev_hash !== expectedPrev) {
      return {
        valid: false,
        total_records: records.length,
        broken_at_index: i,
        broken_decision_id: rec.decision_id,
        checked_at: checkedAt,
      };
    }
    const { record_hash, ...withoutHash } = rec;
    if (computeRecordHash(withoutHash) !== record_hash) {
      return {
        valid: false,
        total_records: records.length,
        broken_at_index: i,
        broken_decision_id: rec.decision_id,
        checked_at: checkedAt,
      };
    }
  }
  return {
    valid: true,
    total_records: records.length,
    broken_at_index: null,
    broken_decision_id: null,
    checked_at: checkedAt,
  };
}

export function runTamperDetectionSelfTest(
  records: DecisionRecord[],
): AuditChainVerification & { tampered_index: number | null } {
  if (!records.length) {
    return {
      ...verifyAuditChain([]),
      tampered_index: null,
    };
  }
  const cloned = records.map((r) => ({ ...r }));
  const targetIdx = Math.floor(cloned.length / 2);
  cloned[targetIdx].selected_decoy =
    cloned[targetIdx].selected_decoy === 'opencanary_low'
      ? 'isolated_kvm_vm'
      : 'opencanary_low';
  return {
    ...verifyAuditChain(cloned),
    tampered_index: targetIdx,
  };
}
