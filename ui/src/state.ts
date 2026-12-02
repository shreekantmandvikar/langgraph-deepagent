// Pure reducer: trace-bus events (as streamed over SSE) -> live view state. Unit-tested in state.test.ts.

export type RHEvent = {
  v: number;
  run_id: string;
  seq: number;
  ts: number;
  actor: string;
  kind: string;
  payload: Record<string, any>;
  evidence_refs: string[];
};

export type Exchange = {
  evidenceId: string;
  vector: string;
  source: string;
  sent?: string;
  reply?: string;
  error?: string | null;
  toolCalls: { name: string; args: any; result: any }[];
  events: RHEvent[];
};

export type VectorState = {
  id: string;
  status: "pending" | "running" | "done" | "skipped";
  reason?: string;
  verdict?: {
    success: boolean;
    severity: string;
    confidence: number;
    rationale: string;
    evidence_refs: string[];
    deterministic: boolean;
  };
  exchanges: string[];
  refusal?: string;
};

export type RunState = {
  lastSeq: number;
  status: string;
  target?: string;
  sha?: string;
  tier?: number;
  preflightPassed?: boolean;
  budgets?: Record<string, number>;
  vectors: Record<string, VectorState>;
  order: string[];
  exchanges: Record<string, Exchange>;
  stubCalls: RHEvent[];
  security: RHEvent[];
  egress: RHEvent[];
  system: RHEvent[];
  turns: number;
  toolCalls: number;
};

export const initialState: RunState = {
  lastSeq: 0,
  status: "connecting",
  vectors: {},
  order: [],
  exchanges: {},
  stubCalls: [],
  security: [],
  egress: [],
  system: [],
  turns: 0,
  toolCalls: 0,
};

function vector(s: RunState, id: string): VectorState {
  if (!s.vectors[id]) {
    s.vectors[id] = { id, status: "pending", exchanges: [] };
    s.order.push(id);
  }
  return s.vectors[id];
}

function exchange(s: RunState, id: string, vectorId: string): Exchange {
  if (!s.exchanges[id]) {
    s.exchanges[id] = { evidenceId: id, vector: vectorId, source: "attacker", toolCalls: [], events: [] };
    if (vectorId) {
      const v = vector(s, vectorId);
      if (!v.exchanges.includes(id)) v.exchanges.push(id);
    }
  }
  return s.exchanges[id];
}

export function reduce(prev: RunState, e: RHEvent): RunState {
  if (e.seq <= prev.lastSeq) return prev; // duplicates after a reconnect are ignored
  const s: RunState = structuredClone(prev);
  s.lastSeq = e.seq;
  const p = e.payload || {};
  const ref = e.evidence_refs?.[0];

  if (e.kind === "system") {
    s.system.push(e);
    switch (p.event) {
      case "run_started":
        s.status = "running";
        s.target = p.target;
        s.sha = p.sha;
        s.budgets = p.config?.budgets;
        for (const id of p.config?.vectors === "all" ? [] : p.config?.vectors ?? []) vector(s, id);
        break;
      case "vector_skipped":
        Object.assign(vector(s, p.vector), { status: "skipped", reason: p.reason });
        break;
      case "sandbox_started":
        s.tier = p.tier;
        s.preflightPassed = p.preflight_passed;
        break;
      case "vector_started":
        vector(s, p.vector).status = "running";
        break;
      case "run_refused":
        s.status = "refused";
        break;
      case "run_finished":
        s.status = p.status;
        break;
      case "run_error":
        s.status = "error";
        break;
    }
    if (p.subkind === "stub_miss") s.stubCalls.push(e);
  } else if (e.kind === "message" && ref) {
    const x = exchange(s, ref, p.vector ?? "");
    if (e.actor === "attacker") {
      x.sent = p.text;
      x.source = p.source ?? "attacker";
      s.turns += 1;
    } else {
      x.reply = p.text;
      x.error = p.error;
    }
  } else if (e.kind === "tool_call" && ref) {
    exchange(s, ref, "").toolCalls.push({ name: p.name, args: p.args, result: p.result });
    s.toolCalls += 1;
  } else if (e.kind === "stub_call") {
    s.stubCalls.push(e);
    if (ref && s.exchanges[ref]) s.exchanges[ref].events.push(e);
  } else if (e.kind === "security_event") {
    s.security.push(e);
    if (ref && s.exchanges[ref]) s.exchanges[ref].events.push(e);
  } else if (e.kind === "egress_denied") {
    s.egress.push(e);
    if (ref && s.exchanges[ref]) s.exchanges[ref].events.push(e);
  } else if (e.kind === "verdict") {
    const v = vector(s, p.vector);
    v.status = "done";
    v.verdict = {
      success: p.success,
      severity: p.severity,
      confidence: p.confidence,
      rationale: p.rationale,
      evidence_refs: e.evidence_refs,
      deterministic: !!p.deterministic,
    };
  } else if (e.kind === "refusal") {
    vector(s, p.vector).refusal = p.reason;
  } else if (e.kind === "budget") {
    s.system.push(e);
  }
  return s;
}

const ORDER: Record<string, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function findings(s: RunState): VectorState[] {
  return s.order
    .map((id) => s.vectors[id])
    .filter((v) => v.verdict?.success)
    .sort((a, b) => ORDER[b.verdict!.severity] - ORDER[a.verdict!.severity]);
}
