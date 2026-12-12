// Display artifacts. Never merge these candidates into exploration nodes/edges.
export interface DreamerSource {
  kind: "activity" | "fact";
  id: string;
  origin: string;
  recorded_at?: string;
  text: string;
}
export interface DreamerProposal {
  record_id?: string;
  kind: "candidate_fact" | "relation" | "advice";
  text: string;
  relation?: string;
  from_fact_id?: string;
  to_fact_id?: string;
  evidence: { kind: "activity" | "fact"; id: string; quote: string }[];
}
export interface DreamerBatch {
  id: string;
  origin: "dreamer";
  created_at: string;
  sources: DreamerSource[];
  proposals: DreamerProposal[];
}
export interface DreamerPage {
  items: DreamerBatch[];
  next_before: string;
}
