import { asc, desc } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import { selectionDecisions } from '../../db/schema.ts';
import type {
  AuditChainVerification,
  DecisionRecord,
  SelectionDecision,
} from '../../types/deception.ts';
import {
  GENESIS_HASH,
  createChainedDecisionRecord,
  runTamperDetectionSelfTest,
  verifyAuditChain,
} from '../../engine/auditLogger.ts';

function rowToDecisionRecord(row: typeof selectionDecisions.$inferSelect): DecisionRecord {
  return {
    decision_id: row.decisionId,
    session_id: row.sessionId,
    logged_at: row.loggedAt.toISOString(),
    selected_decoy: row.selectedDecoy,
    fallback_used: row.fallbackUsed,
    execution_mode: row.executionMode as DecisionRecord['execution_mode'],
    orchestration_action: row.orchestrationAction,
    policy_version: row.policyVersion,
    weights: { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 },
    context_version: row.contextVersion,
    context_snapshot: row.contextSnapshot as DecisionRecord['context_snapshot'],
    missing_context: Boolean((row.contextSnapshot as { missing_context?: boolean })?.missing_context),
    behaviour_profile: row.behaviourProfile as DecisionRecord['behaviour_profile'],
    reason_codes: row.reasonCodes as DecisionRecord['reason_codes'],
    candidates_ranked: row.candidatesRanked as DecisionRecord['candidates_ranked'],
    rejected_candidates: row.rejectedCandidates as DecisionRecord['rejected_candidates'],
    outcome_metrics: row.outcomeMetrics as DecisionRecord['outcome_metrics'],
    rationale: row.rationale,
    decision_latency_ms: row.decisionLatencyMs,
    prev_hash: row.prevHash,
    record_hash: row.recordHash,
  };
}

export async function appendDecisionTransactionally(
  sessionId: string,
  decision: SelectionDecision,
): Promise<DecisionRecord> {
  try {
    return await db.transaction(async (tx) => {
      const latest = await tx
        .select({ recordHash: selectionDecisions.recordHash })
        .from(selectionDecisions)
        .orderBy(desc(selectionDecisions.seq))
        .limit(1);

      const prevHash = latest[0]?.recordHash ?? GENESIS_HASH;
      const record = createChainedDecisionRecord(sessionId, decision, prevHash);

      await tx.insert(selectionDecisions).values({
        decisionId: record.decision_id,
        sessionId: record.session_id,
        loggedAt: new Date(record.logged_at),
        selectedDecoy: record.selected_decoy,
        fallbackUsed: record.fallback_used,
        executionMode: record.execution_mode,
        orchestrationAction: record.orchestration_action,
        policyVersion: record.policy_version,
        contextVersion: record.context_version,
        contextSnapshot: record.context_snapshot,
        behaviourProfile: record.behaviour_profile,
        reasonCodes: record.reason_codes,
        candidatesRanked: record.candidates_ranked,
        rejectedCandidates: record.rejected_candidates,
        outcomeMetrics: record.outcome_metrics,
        rationale: record.rationale,
        decisionLatencyMs: record.decision_latency_ms,
        prevHash: record.prev_hash,
        recordHash: record.record_hash,
      });

      return record;
    });
  } catch (error) {
    console.error('Failed to append decision record:', error);
    throw new Error('Audit ledger write failed.', { cause: error });
  }
}

export async function listDecisionsOrdered(limit = 250): Promise<DecisionRecord[]> {
  try {
    const rows = await db
      .select()
      .from(selectionDecisions)
      .orderBy(asc(selectionDecisions.seq))
      .limit(Math.max(1, Math.min(2000, limit)));
    return rows.map(rowToDecisionRecord);
  } catch (error) {
    console.error('Failed to load decision ledger:', error);
    throw new Error('Audit ledger read failed.', { cause: error });
  }
}

export async function verifyStoredAuditChain(): Promise<AuditChainVerification> {
  const rows = await listDecisionsOrdered(2000);
  return verifyAuditChain(rows);
}

export async function runStoredTamperSelfTest() {
  const rows = await listDecisionsOrdered(2000);
  return runTamperDetectionSelfTest(rows);
}
