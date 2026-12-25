import type {
  ContextHistoryEntry,
  ContextSnapshot,
  DecisionRecord,
  DecoyInteraction,
  EvaluationReport,
  MLStatusSummary,
  MonitoredWebsite,
  NormalizedEvent,
  PolicyConfig,
  ReportComplianceItem,
  SecurityAlert,
  SelfAuditReport,
  SessionRecord,
  TrafficTimelinePoint,
} from './deception.ts';
import type { DecoyConsistencyReport } from '../engine/consistencyEngine.ts';
import type { V2OverviewSnapshot } from './v2.ts';

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface AppUser {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
}

export interface PublicWebsite extends Omit<MonitoredWebsite, 'integration_key'> {
  key_prefix: string;
}

export interface OverviewSummary {
  total_events: number;
  suspicious_events: number;
  total_sessions: number;
  total_decisions: number;
  avg_decision_latency_ms: number;
  audit_valid: boolean;
  audit_records: number;
  ml_macro_f1_pct: number;
  ml_accuracy_pct: number;
  consistency_score: number;
  consistency_status: 'pass' | 'warning' | 'fail';
  open_alerts: number;
  decoy_interactions: number;
  monitored_websites: number;
}

export interface OverviewPayload {
  user: AppUser;
  salt_persistent: boolean;
  summary: OverviewSummary;
  context: ContextSnapshot;
  contextHistory: ContextHistoryEntry[];
  policyConfig: PolicyConfig;
  mlSummary: MLStatusSummary;
  sessions: SessionRecord[];
  decisions: DecisionRecord[];
  websites: PublicWebsite[];
  recentEvents: NormalizedEvent[];
  alerts: SecurityAlert[];
  decoyInteractions: DecoyInteraction[];
  consistencyReport: DecoyConsistencyReport | null;
  selfAuditReports: SelfAuditReport[];
  latestEvaluation: EvaluationReport | null;
  trafficTimeline: TrafficTimelinePoint[];
  compliance: ReportComplianceItem[];
  v2?: V2OverviewSnapshot;
}
