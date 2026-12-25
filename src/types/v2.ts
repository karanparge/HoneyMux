export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus = 'new' | 'investigating' | 'resolved' | 'dismissed';
export type ExplanationSource = 'gemini_ai' | 'rules_fallback';

export type BaitAssetType =
  | 'fake_config'
  | 'fake_database'
  | 'fake_admin_portal'
  | 'fake_credentials'
  | 'fake_cloud_resource'
  | 'fake_document';

export type BaitAssetStatus = 'active' | 'inactive' | 'retired';
export type RecordingLevel = 'event_only' | 'metadata_enhanced' | 'snapshot_enabled';

export interface IncidentRuleSummary {
  observed_facts: string[];
  inferred_interpretations: string[];
  unknown_missing: string[];
  assessment: string;
  recommendations: string[];
  narrative: string;
  evidence_event_ids: string[];
  attack_paths: string[];
  distinct_services: string[];
  bait_names: string[];
}

export interface IncidentExplanation {
  id: string;
  incident_id: string;
  source: ExplanationSource;
  model_version: string;
  narrative: string;
  observed_facts: string[];
  inferred_interpretations: string[];
  unknown_missing: string[];
  assessment: string;
  recommendations: string[];
  evidence_event_ids: string[];
  generated_at: string;
}

export interface InvestigationNote {
  id: string;
  incident_id: string;
  author_email: string;
  author_role: string;
  body: string;
  note_type: 'comment' | 'status_change' | 'manual_link';
  created_at: string;
}

export interface IncidentRecord {
  id: string;
  website_id: string | null;
  website_name: string;
  title: string;
  short_description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  primary_stage: string;
  attack_types: string[];
  source_pseudonym: string;
  session_ids: string[];
  linked_incident_ids: string[];
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  bait_interaction_count: number;
  recommended_decoy: string | null;
  rule_summary: IncidentRuleSummary;
  created_at: string;
  updated_at: string;
}

export interface IncidentEventDetail {
  event_id: string;
  event_time: string;
  website_id: string | null;
  website_name: string | null;
  source_label: string;
  source_pseudonym: string;
  decoy_id: string;
  target_service: string;
  event_type: string;
  linked_reason: string;
  session_id: string | null;
  path: string;
  method: string;
  is_bait_hit: boolean;
  bait_name: string | null;
  redacted_features: Record<string, unknown>;
}

export interface IncidentDetailPayload {
  incident: IncidentRecord;
  events: IncidentEventDetail[];
  bait_interactions: BaitInteractionRecord[];
  notes: InvestigationNote[];
  explanation: IncidentExplanation | null;
  explanation_history: IncidentExplanation[];
  linked_incidents: Pick<
    IncidentRecord,
    'id' | 'title' | 'severity' | 'status' | 'website_name' | 'source_pseudonym'
  >[];
}

export interface BaitTemplateDefinition {
  template_id: string;
  asset_type: BaitAssetType;
  label: string;
  summary: string;
  default_name: string;
  default_path: string;
  default_description: string;
  response_format: 'text' | 'json' | 'html_mock';
  sample_fields: Record<string, string>;
  safety_note: string;
}

export interface BaitContentTemplate {
  response_format: 'text' | 'json' | 'html_mock';
  heading?: string;
  fields: Record<string, string>;
  synthetic_notice: string;
}

export interface BaitAssetRecord {
  id: string;
  slug: string;
  name: string;
  asset_type: BaitAssetType;
  description: string;
  website_id: string | null;
  website_name: string;
  resource_path: string;
  hosted_trap_url: string;
  tracking_token: string;
  status: BaitAssetStatus;
  is_builtin: boolean;
  content_template: BaitContentTemplate;
  trigger_count: number;
  last_triggered_at: string | null;
  created_by_email: string;
  created_at: string;
  updated_at: string;
}

export interface BaitInteractionRecord {
  id: string;
  bait_asset_id: string | null;
  bait_name: string;
  asset_type: BaitAssetType | string;
  tracking_token: string;
  website_id: string | null;
  website_name: string;
  incident_id: string | null;
  session_id: string | null;
  event_id: string | null;
  source_pseudonym: string;
  request_path: string;
  request_method: string;
  request_category: string;
  redacted_summary: string;
  triggered_at: string;
}

export interface BaitDetailPayload {
  asset: BaitAssetRecord;
  interactions: BaitInteractionRecord[];
  unique_visitors: number;
  first_triggered_at: string | null;
  linked_incidents: {
    id: string;
    title: string;
    severity: IncidentSeverity;
    status: IncidentStatus;
  }[];
}

export interface SessionReplaySummary {
  session_id: string;
  website_id: string | null;
  website_name: string;
  source_pseudonym: string;
  started_at: string;
  last_event_at: string;
  event_count: number;
  suspicious_count: number;
  bait_hit_count: number;
  stage: string;
  confidence: number;
  selected_decoy: string | null;
  recording_level: RecordingLevel;
  incident_id: string | null;
  incident_title: string | null;
  snapshot_count: number;
}

export interface ReplayEventFrame {
  id: string;
  session_id: string;
  incident_id: string | null;
  event_id: string | null;
  website_id: string | null;
  website_name: string;
  source_pseudonym: string;
  seq_order: number;
  timestamp: string;
  method: string;
  path: string;
  response_status: number;
  classification: string;
  attack_type: string | null;
  is_bait_hit: boolean;
  bait_asset_id: string | null;
  bait_name: string | null;
  page_title: string | null;
  redacted_payload: Record<string, unknown>;
  metadata: Record<string, unknown>;
}

export interface SanitizedSnapshotElement {
  kind: 'heading' | 'text' | 'field' | 'banner' | 'code_preview' | 'status_row' | 'bait_marker';
  label: string;
  value: string;
  tone?: 'neutral' | 'warning' | 'danger' | 'teal';
}

export interface ReplaySnapshotRecord {
  id: string;
  replay_event_id: string;
  session_id: string;
  snapshot_title: string;
  route_path: string;
  sanitized_elements: SanitizedSnapshotElement[];
  captured_at: string;
}

export interface ReplayDetailPayload {
  session: SessionReplaySummary;
  events: ReplayEventFrame[];
  snapshots: ReplaySnapshotRecord[];
  missing_information: string[];
}

export interface V2OverviewSnapshot {
  open_incidents: number;
  new_incidents: number;
  high_priority_incidents: number;
  total_baits: number;
  active_baits: number;
  triggered_baits: number;
  total_bait_hits: number;
  recorded_replays: number;
  recent_incidents: IncidentRecord[];
  recent_bait_hits: BaitInteractionRecord[];
}
