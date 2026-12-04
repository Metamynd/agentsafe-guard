import { ATOM_REGISTRY, contextValueMatch, currencyOutOfScope, type ContextValueMatch } from './atom-registry.js';
import { ownEntry } from './own-entry.js';
import { ATOM_SPECS, type AtomConfigField } from './atom-catalog.js';
import type { EvaluationContext, PolicyDecision } from './types.js';
import {
  ATOM_DEFAULT_REQUIRED_CONTEXT,
  PROVENANCE_RANK,
  contextFieldProblem,
  isProvenance,
  meetsProvenance,
  provenanceOf,
  type ContextProvenance,
} from './provenance.js';

/** The reason a molecule escalated because it could not trust the context it was asked to judge. */
export const CONTEXT_UNVERIFIABLE = 'CONTEXT_UNVERIFIABLE';
/** The reason a currency-scoped cap fired because the request is in another currency, not because it is over the cap. */
export const CURRENCY_NOT_ALLOWED = 'CURRENCY_NOT_ALLOWED';

/** The cap atoms whose `currency` scope fires them outright on any other currency (atom-registry.ts, currencyOutOfScope). */
const CURRENCY_SCOPED_CAPS = new Set(['amount-over', 'cumulative-over']);

/**
 * Whether a FIRED molecule fired because the request's currency is outside a cap's scope. Such a cap fires whatever the
 * amount (fail closed), so its own code ("over the cap", SOP_SPEND_CAP) named the wrong cause: EUR 10 against a USD 200 cap
 * read as an overspend. A `none` molecule fires when its atoms do NOT, so a currency
 * scope there is never the cause.
 */
function firedOnCurrency(m: Molecule, ctx: EvaluationContext): boolean {
  if (m.combinator === 'none') return false;
  return (m.atoms ?? []).some((a) => CURRENCY_SCOPED_CAPS.has(a.predicate) && currencyOutOfScope(ctx, a.config?.currency));
}

/**
 * The Standards rules engine — the DETERMINISTIC runtime gate.
 *
 * Taxonomy (atoms → molecules → standard):
 *  - Atom     = one code-defined predicate + its config (a pure boolean check).
 *  - Molecule = a set of atoms combined with all/any/none → one decision.
 *  - Standard = metadata + a set of molecules (the `standard.documentJson`).
 *
 * Evaluation is a PURE function of (molecules, context): no clock, no I/O, no
 * randomness, and — critically — no LLM. AI drafts atoms at AUTHORING time; the
 * runtime only executes compiled predicates from ATOM_REGISTRY. Combined with
 * version-pinning + content-hash + HCS anchor, a decision is fully reproducible
 * and auditable from the anchored standard. This is what makes the agent gate
 * deterministic (spec §6).
 */

/** How a molecule combines its atoms. */
export type Combinator = 'all' | 'any' | 'none';
/**
 * What a molecule fires when satisfied (never 'allow' — non-firing = allow).
 * 'observe' PERMITS the action but flags it for monitoring (SAFR §11): an author
 * writes an observe molecule to say "let this through, but record and watch it".
 * 'suspend'/'quarantine' are containment effects: a terminal deny (like 'block')
 * carrying a distinct audit signal so an author can express "contain the agent"
 * rather than just "deny this action".
 */
export type FireDecision = 'observe' | 'block' | 'escalate' | 'suspend' | 'quarantine';

/** An atom: a reference to a code-defined predicate + its config. */
export interface RuleAtom {
  id: string;
  predicate: string; // a key of ATOM_REGISTRY
  config?: Record<string, unknown>;
}

/** A molecule: atoms combined by a boolean operator, firing a decision when satisfied. */
export interface Molecule {
  id: string;
  name?: string;
  description?: string;
  combinator: Combinator; // all = AND, any = OR, none = NOT-any
  atoms: RuleAtom[];
  decision: FireDecision;
  reasonCode: string;
  /**
   * Optional minimum PROVENANCE per context field (spec §6.4.3): `{ riskLevel: 'authoritative' }` says this
   * rule may only judge a `riskLevel` the issuer, the mandate's owner or an attestation vouches for — never
   * one the agent merely asserted. A field that is missing, malformed, or less trusted than required makes
   * the molecule ESCALATE (`CONTEXT_UNVERIFIABLE`), whatever its combinator, instead of quietly not
   * firing. Omitted = no requirement beyond ATOM_DEFAULT_REQUIRED_CONTEXT, so every existing document
   * behaves exactly as before.
   */
  requireProvenance?: Record<string, ContextProvenance>;
  /**
   * Optional control namespace (SAFR §8) — a FREEFORM classifier tag, e.g.
   * `safr.exposure` or `metamynd.sop`. policy-core stays framework-agnostic: the tag
   * is metadata for filtering/stacking/export, never used by the deterministic gate.
   * The known SAFR/MetaMynd vocabulary + validation live in the magp layer
   * (features/magp/control-namespaces.ts).
   */
  namespace?: string;
  /**
   * Optional: the regulatory OBLIGATIONS this rule implements, by id (e.g. `EUAI-ART-14`, `MYAI-RISK-TIER`). Metadata
   * like `namespace` — the deterministic gate never reads it to decide. It rides out on the result (`obligations`) so a
   * decision record can say which obligation a block or review enforced, and so coverage can be computed from the rules
   * an agent actually runs. The id vocabulary and its validation live in the magp layer (features/magp/source-obligations.ts).
   */
  obligations?: string[];
}

/** The enforceable content of a standard (stored in `standard.documentJson`). */
export interface StandardDocument {
  key?: string;
  title?: string;
  version?: number;
  description?: string;
  molecules?: Molecule[];
  [k: string]: unknown; // freeform reference fields allowed alongside molecules
}

export interface StandardRuleResult {
  decision: PolicyDecision; // 'allow' | 'observe' | 'escalate' | 'block' | 'suspend' | 'quarantine'
  reasonCode: string | null;
  firedMoleculeId: string | null;
  standardKey: string | null;
  /** The obligations the winning molecule implements (its `obligations`), when it declares any. Absent otherwise. */
  obligations?: string[];
  /** Present when the winning molecule could not trust the context it judged: the fields it could not. */
  unverifiableContext?: string[];
  /**
   * Present (true) when any evaluated document carries an ENFORCED jurisdiction rule (see documentEnforcesJurisdiction):
   * the gate then refuses a request with no signed jurisdiction (JURISDICTION_REQUIRED), because the allow-list atom
   * does not fire on a missing value. Absent otherwise, so every existing result is unchanged.
   */
  jurisdictionRequired?: true;
  /**
   * Present when a molecule that refuses or escalates fired on an owner-keyed context value (`context-value-in` /
   * `context-value-not-in`): which field, which value, and why — so the issuer can say the risk was DERIVED from what
   * the agent is doing, not taken from the agent's own label (see contextRiskSignals).
   * Collected from every such firing molecule, not only the winning one. Absent otherwise.
   */
  contextSignals?: ContextSignal[];
}

/** One owner-keyed context value a refusing or escalating molecule fired on. */
export interface ContextSignal extends ContextValueMatch {
  predicate: 'context-value-in' | 'context-value-not-in';
  moleculeId: string;
  decision: FireDecision;
}

const CONTEXT_VALUE_ATOMS = ['context-value-in', 'context-value-not-in'] as const;

/**
 * The owner-keyed context values a FIRED molecule fired on. Only `all`/`any` molecules: under `none` a molecule fires
 * because its atoms did NOT, so there is no value to name. An `observe` molecule permits, so it names nothing either.
 */
function contextSignalsOf(m: Molecule, ctx: EvaluationContext, decision: FireDecision): ContextSignal[] {
  if (decision === 'observe' || (m.combinator !== 'all' && m.combinator !== 'any')) return [];
  const out: ContextSignal[] = [];
  for (const a of m.atoms ?? []) {
    const predicate = CONTEXT_VALUE_ATOMS.find((p) => p === a.predicate);
    if (!predicate) continue;
    let hit: ContextValueMatch | null = null;
    try {
      hit = contextValueMatch(ctx, a.config, predicate === 'context-value-in' ? 'in' : 'not-in');
    } catch {
      hit = null; // atomFires already treated a throw as not-firing; nothing to name
    }
    if (hit) out.push({ ...hit, predicate, moleculeId: m.id, decision });
  }
  return out;
}

/**
 * The derived risk signals a rule result carries for owner-keyed context values, in the same shape as the financial
 * ones (`riskSignalsFor`): `{ signal: 'context-value', level: 'high', detail }`, e.g. "op=delete-all is owner-marked
 * for review". So a review raised this way says it was derived by MetaMynd from the request, not from the riskLevel
 * the agent declared. Deduplicated by detail.
 */
export function contextRiskSignals(result: Pick<StandardRuleResult, 'contextSignals'> | null | undefined): { signal: 'context-value'; level: 'high'; detail: string }[] {
  const out = new Map<string, { signal: 'context-value'; level: 'high'; detail: string }>();
  for (const s of result?.contextSignals ?? []) {
    const verb = s.decision === 'escalate' ? 'owner-marked for review' : 'owner-marked as not allowed';
    const detail =
      s.reason === 'listed' ? `${s.field}=${s.value} is ${verb}`
      : s.reason === 'unlisted' ? `${s.field}=${s.value} is not on the owner's list (${s.decision === 'escalate' ? 'review' : 'not allowed'})`
      : s.reason === 'missing' ? `${s.field} was not sent, and the owner requires it`
      : `${s.field} is not a plain value, so it cannot be checked against the owner's list`;
    out.set(detail, { signal: 'context-value', level: 'high', detail });
  }
  return [...out.values()];
}

/** The atom whose field the gate supplies only from the SIGNED jurisdiction (spec §8.3.12). */
export const JURISDICTION_ATOM = 'jurisdiction-not-allowed';

/**
 * Whether a document enforces a jurisdiction rule: a molecule that can refuse (any decision but `observe`) with a
 * `jurisdiction-not-allowed` atom. An observe-only molecule permits either way, so it requires nothing.
 */
export function documentEnforcesJurisdiction(doc: StandardDocument | null | undefined): boolean {
  return (doc?.molecules ?? []).some((m) => m?.decision !== 'observe' && (m?.atoms ?? []).some((a) => a?.predicate === JURISDICTION_ATOM));
}

/**
 * Restrictiveness ordering — higher wins, so evaluation is order-independent.
 * Containment (decommission > suspend/quarantine) outranks a plain block, which
 * outranks an escalate, which outranks observe (permit-but-flag), which outranks
 * allow. So the single most-restrictive firing molecule across all bound
 * standards/SOPs determines the verdict. `decommission` is included only to satisfy
 * the shared PolicyDecision type — no molecule can author it (owner/admin-only, see
 * mandate.types.ts). Keep this identical to evaluate.ts's PRECEDENCE.
 */
const PRECEDENCE: Record<PolicyDecision, number> = { allow: 0, observe: 1, escalate: 2, block: 3, suspend: 4, quarantine: 5, decommission: 6 };

/** Evaluate a single atom. An unknown predicate never fires (validation rejects it at authoring). */
function atomFires(atom: RuleAtom, ctx: EvaluationContext): boolean {
  const pred = ownEntry(ATOM_REGISTRY, atom.predicate); // own entries only — see own-entry.ts
  if (!pred) return false;
  try {
    return !!pred(ctx, atom.config);
  } catch (err) {
    // A predicate that throws on this context is treated as not-firing here; the
    // molecule's combinator (esp. `none`) still resolves deterministically. Log it
    // so a mis-authored/buggy atom is discoverable rather than silently weakening
    // enforcement forever.
    console.warn(
      `[standards] atom '${atom.predicate}' threw during evaluation (treated as not-firing):`,
      err instanceof Error ? err.message : err,
    );
    return false;
  }
}

/** Whether a molecule fires against the context, per its combinator. */
export function moleculeFires(m: Molecule, ctx: EvaluationContext): boolean {
  if (!m.atoms || m.atoms.length === 0) return false; // an empty molecule never gates
  const results = m.atoms.map((a) => atomFires(a, ctx));
  switch (m.combinator) {
    case 'all':
      return results.every(Boolean);
    case 'any':
      return results.some(Boolean);
    case 'none':
      return !results.some(Boolean);
    default:
      return false;
  }
}

/**
 * The context fields a molecule cannot be trusted to judge without, and the least trust it accepts for each:
 * what its atoms always require (ATOM_DEFAULT_REQUIRED_CONTEXT, at least the agent's own word, but present
 * and well-formed), raised by whatever the molecule itself declares in `requireProvenance`.
 */
export function requiredContextOf(m: Molecule): Map<string, ContextProvenance> {
  const required = new Map<string, ContextProvenance>();
  const need = (field: string, level: ContextProvenance) => {
    const have = required.get(field);
    if (!have || PROVENANCE_RANK[level] > PROVENANCE_RANK[have]) required.set(field, level);
  };
  // hasOwn, not a bare lookup: a predicate named "constructor" or "__proto__" would otherwise read an INHERITED
  // property and make the iteration below throw — and this runs outside atomFires' try/catch.
  for (const a of m.atoms ?? []) {
    if (!Object.prototype.hasOwnProperty.call(ATOM_DEFAULT_REQUIRED_CONTEXT, a.predicate)) continue;
    for (const f of ATOM_DEFAULT_REQUIRED_CONTEXT[a.predicate]) need(f, 'agent_asserted');
  }
  for (const [f, level] of Object.entries(m.requireProvenance ?? {})) {
    // An unknown level is a mis-authored document (validateMolecules rejects it): read it as the STRICTEST
    // requirement, so a typo can only make the rule refuse more, never less.
    need(f, isProvenance(level) ? level : 'attested');
  }
  return required;
}

/**
 * Whether this request's action is outside the molecule's scope: every atom is a context-value atom naming
 * `actions` (the only atoms that honour that list), and the request's action is in none of them. Such a molecule
 * cannot judge the request, so it demands nothing of its context either. A missing or empty action is never out of
 * scope (fail closed): an agent cannot skip a rule's requirements by not naming what it is doing.
 */
export function moleculeOutOfActionScope(m: Molecule, ctx: EvaluationContext): boolean {
  const action = typeof ctx.action === 'string' ? ctx.action.trim() : '';
  if (action === '' || !m.atoms || m.atoms.length === 0) return false;
  return m.atoms.every((a) => {
    if (!(CONTEXT_VALUE_ATOMS as readonly string[]).includes(a?.predicate)) return false;
    const listed = Array.isArray(a.config?.actions) ? (a.config.actions as unknown[]).map((x) => String(x).trim()).filter(Boolean) : [];
    return listed.length > 0 && !listed.includes(action);
  });
}

/**
 * The fields, in a stable order, this molecule was required to judge and could not: absent, malformed, or
 * less trusted than the molecule demands. Empty = every requirement is met (or there are none), or the request's
 * action is outside the molecule's scope (`moleculeOutOfActionScope`).
 */
export function moleculeUnverifiable(m: Molecule, ctx: EvaluationContext): string[] {
  if (moleculeOutOfActionScope(m, ctx)) return [];
  const bad: string[] = [];
  for (const [field, minimum] of requiredContextOf(m)) {
    if (contextFieldProblem(ctx, field) !== null || !meetsProvenance(provenanceOf(ctx, field), minimum)) bad.push(field);
  }
  return bad.sort();
}

/**
 * Evaluate one standard's molecules. Most-restrictive firing molecule wins
 * (block > escalate > allow); iteration is over the pinned document's stable
 * molecule order, so the outcome is deterministic. Non-firing → allow.
 *
 * A molecule that could not be judged (`moleculeUnverifiable`) counts as at least an ESCALATE, whether or
 * not its atoms would have fired: "the field was not sent" is indistinguishable from an agent hiding it, and
 * a `none` rule would otherwise read the very same absence as "nothing wrong". If it also fires on its own,
 * its own decision and reason code stand (raised to escalate if it was only `observe`).
 */
export function evaluateStandardRules(
  molecules: Molecule[] | undefined,
  ctx: EvaluationContext,
  standardKey: string | null = null,
): StandardRuleResult {
  let best: { decision: FireDecision; reasonCode: string; id: string; unverifiable?: string[]; obligations?: string[] } | null = null;
  const contextSignals: ContextSignal[] = [];
  for (const m of molecules ?? []) {
    const fired = moleculeFires(m, ctx);
    const unverifiable = moleculeUnverifiable(m, ctx);
    if (!fired && unverifiable.length === 0) continue;
    if (fired) contextSignals.push(...contextSignalsOf(m, ctx, m.decision));
    let decision: FireDecision = fired ? m.decision : 'escalate';
    if (unverifiable.length > 0 && PRECEDENCE[decision] < PRECEDENCE.escalate) decision = 'escalate';
    const reasonCode = !fired ? CONTEXT_UNVERIFIABLE : firedOnCurrency(m, ctx) ? CURRENCY_NOT_ALLOWED : m.reasonCode;
    if (!best || PRECEDENCE[decision] > PRECEDENCE[best.decision]) {
      best = {
        decision,
        reasonCode,
        id: m.id,
        unverifiable: unverifiable.length > 0 ? unverifiable : undefined,
        obligations: Array.isArray(m.obligations) && m.obligations.length > 0 ? [...m.obligations] : undefined,
      };
    }
  }
  if (!best) return { decision: 'allow', reasonCode: null, firedMoleculeId: null, standardKey };
  return {
    decision: best.decision,
    reasonCode: best.reasonCode,
    firedMoleculeId: best.id,
    standardKey,
    ...(best.obligations ? { obligations: best.obligations } : {}),
    ...(best.unverifiable ? { unverifiableContext: best.unverifiable } : {}),
    ...(contextSignals.length > 0 ? { contextSignals } : {}),
  };
}

/**
 * Evaluate the union of the standards an agent is bound to. The single most-
 * restrictive decision across every bound standard wins — one blocking molecule
 * anywhere blocks the action.
 */
export function evaluateBoundStandards(
  standards: { standardKey: string; document: StandardDocument | null | undefined }[],
  ctx: EvaluationContext,
): StandardRuleResult {
  let best: StandardRuleResult = { decision: 'allow', reasonCode: null, firedMoleculeId: null, standardKey: null };
  // Every bound document's owner-keyed context signals, not only the winner's: a tie on precedence keeps the first
  // document's reason code, and the review must still say an operation rule in another document fired too.
  const contextSignals: ContextSignal[] = [];
  for (const s of standards) {
    const r = evaluateStandardRules(s.document?.molecules, ctx, s.standardKey);
    if (r.contextSignals) contextSignals.push(...r.contextSignals);
    if (PRECEDENCE[r.decision] > PRECEDENCE[best.decision]) best = r;
  }
  const out: StandardRuleResult = { ...best };
  delete out.contextSignals;
  if (contextSignals.length > 0) out.contextSignals = contextSignals;
  return standards.some((s) => documentEnforcesJurisdiction(s.document)) ? { ...out, jurisdictionRequired: true } : out;
}

// --- Authoring-time validation (also used to validate AI-drafted rules) ---

export interface ValidationIssue {
  moleculeId: string;
  message: string;
}

/** Whether a config value matches a declared field type. */
function configValueValid(field: AtomConfigField, value: unknown): boolean {
  switch (field.type) {
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'string':
      return typeof value === 'string';
    case 'string[]':
      return Array.isArray(value) && value.every((v) => typeof v === 'string');
    case 'enum':
      return typeof value === 'string' && (field.options ?? []).includes(value);
    default:
      return true;
  }
}

/**
 * Validate an atom's config against its declared schema: required fields present,
 * every provided field the right type. Catches a typo like `{ limit: "abc" }` that
 * would otherwise coerce to NaN and silently make the molecule never fire.
 */
function validateAtomConfig(predicate: string, config: Record<string, unknown> | undefined): string[] {
  const spec = ATOM_SPECS.find((s) => s.predicate === predicate);
  if (!spec) return []; // unknown predicate is reported separately
  const errors: string[] = [];
  const cfg = config ?? {};
  for (const field of spec.config) {
    const present = cfg[field.key] !== undefined && cfg[field.key] !== null;
    if (!present) {
      if (field.required) errors.push(`atom '${predicate}' missing required config '${field.key}'`);
      continue;
    }
    if (!configValueValid(field, cfg[field.key])) {
      errors.push(`atom '${predicate}' config '${field.key}' must be a ${field.type}`);
    } else if (field.required && field.type === 'string' && String(cfg[field.key]).trim() === '') {
      // A blank required string (a context-value atom's `field`) validates as a string but names nothing: the atom
      // would never fire, so the rule would look active and restrict nothing.
      errors.push(`atom '${predicate}' config '${field.key}' must not be blank`);
    }
  }
  return errors;
}

/**
 * Validate a document's molecules for publishing: every atom must reference a
 * known predicate, combinators/decisions must be valid, and reason codes present.
 * This is the guard that keeps AI-drafted or hand-authored rules from becoming a
 * standard unless they are executable.
 */
export function validateMolecules(molecules: Molecule[] | undefined): { ok: boolean; issues: ValidationIssue[] } {
  const issues: ValidationIssue[] = [];
  for (const m of molecules ?? []) {
    if (!m.id) issues.push({ moleculeId: '(missing id)', message: 'molecule is missing an id' });
    if (!['all', 'any', 'none'].includes(m.combinator)) {
      issues.push({ moleculeId: m.id, message: `invalid combinator '${m.combinator}' (all|any|none)` });
    }
    if (!['observe', 'block', 'escalate', 'suspend', 'quarantine'].includes(m.decision)) {
      issues.push({ moleculeId: m.id, message: `invalid decision '${m.decision}' (observe|block|escalate|suspend|quarantine)` });
    }
    if (!m.reasonCode) issues.push({ moleculeId: m.id, message: 'molecule is missing a reasonCode' });
    if (!m.atoms || m.atoms.length === 0) {
      issues.push({ moleculeId: m.id, message: 'molecule has no atoms' });
    }
    if (m.obligations !== undefined) {
      const ob = m.obligations as unknown;
      if (!Array.isArray(ob) || !ob.every((o) => typeof o === 'string' && o.trim() !== '')) {
        issues.push({ moleculeId: m.id, message: 'obligations must be a list of obligation ids' });
      }
    }
    if (m.requireProvenance !== undefined) {
      const rp = m.requireProvenance as unknown;
      if (rp === null || typeof rp !== 'object' || Array.isArray(rp)) {
        issues.push({ moleculeId: m.id, message: "requireProvenance must be an object of { field: level }" });
      } else {
        for (const [field, level] of Object.entries(rp as Record<string, unknown>)) {
          if (field.trim() === '') issues.push({ moleculeId: m.id, message: 'requireProvenance has an empty field name' });
          if (!isProvenance(level)) {
            issues.push({ moleculeId: m.id, message: `requireProvenance '${field}' must be one of agent_asserted|agent_signed|gateway_derived|authoritative|attested` });
          }
        }
      }
    }
    for (const a of m.atoms ?? []) {
      if (!ownEntry(ATOM_REGISTRY, a.predicate)) {
        issues.push({ moleculeId: m.id, message: `unknown atom predicate '${a.predicate}'` });
        continue;
      }
      for (const err of validateAtomConfig(a.predicate, a.config)) {
        issues.push({ moleculeId: m.id, message: err });
      }
    }
  }
  return { ok: issues.length === 0, issues };
}
