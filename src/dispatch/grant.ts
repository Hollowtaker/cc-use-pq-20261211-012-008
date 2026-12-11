import { hash, index, slots, directoryView, type Entry, type Slot } from "../capsule/layout.js";
import { decode } from "../capsule/payload.js";
import type { Capsule, Locator } from "../capsule/intake.js";
import { evaluate } from "../quality/inspection.js";
import { replay, type Batch } from "../quality/replay.js";
import { witnessSignatureValid, type Witness } from "./witness.js";

/**
 * 授权交接件（authorization grant bundle）。
 *
 * 与 `packTicket` 整卷交付不同，授权交接件只披露授权单点名的胶囊条目
 * （获准工段 step 记录与检验 check 记录等）：
 *
 * - 每个披露条目自带 32 字节目录行摘要与载荷指纹，接收方无需整卷、
 *   也无需信任同卷未选部分即可核对；
 * - 披露坐标必须与签发见证 `Witness.facts.evidence` 中的签名定位符
 *   逐项一致，因此结论（引文/检验出处）可在包内独立复算；
 * - 未选条目的载荷永不进入交接件，同卷坏条目（entry-content/footer
 *   损坏、重叠等）只影响自身，不阻断授权条目的复查；
 * - 整包 JSON 体积受 `limit` 约束，场景默认预算为 48 KiB。
 */

export const GRANT_FORMAT = "coating-grant/1" as const;
export const GRANT_BUNDLE_FORMAT = "coating-grant-bundle/1" as const;
/** 题目约定的授权部分复查预算：48 KiB。 */
export const GRANT_BUDGET = 48 * 1024;
export const GRANT_LIMIT_MIN = 512;
export const GRANT_LIMIT_MAX = 16 * 1024 * 1024;
const entryLimit = 16_384;
const maxSelectors = 128;
const maxSources = 32;
const maxScope = 128;

const sitePattern = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const labelPattern = /^[A-Za-z][A-Za-z0-9_.-]{0,47}$/;
const entryFingerprintPattern = /^[0-9a-f]{32}$/;
const serialPattern = /^[1-9][0-9]{0,19}$/;
const base64Pattern = /^[A-Za-z0-9+/]*={0,2}$/;

export interface GrantSelector {
  /** 胶囊标签（授权条目所在的同一卷）。 */
  label: string;
  /** 胶囊目录中的条目偏移（最强坐标）。 */
  offset?: number;
  /** 条目内容指纹（目录行内 16 字节摘要的十六进制）。 */
  digest?: string;
  slot?: Slot;
  edition?: number;
  batch?: number;
  /** step 记录的工艺阶段 / 顺序。 */
  phase?: number;
  sequence?: number;
  /** check 记录覆盖的阶段区间。 */
  first?: number;
  last?: number;
}

export interface GrantSpec {
  /** 接收授权的联合检验站点/部门。 */
  site: string;
  issuedAt: number;
  batch?: number;
  selectors: GrantSelector[];
}

export interface Grant extends GrantSpec {
  version: typeof GRANT_FORMAT;
  digest: string;
}

export interface GrantEntry {
  slot: Slot;
  edition: number;
  batch: number;
  offset: number;
  size: number;
  serial: string;
  digest: string;
  /** 条目的原始载荷（base64）。 */
  content: string;
}

/** 授权坐标 = 签名定位符 + 目录条目所属批号。 */
export interface GrantLocator extends Locator {
  batch: number;
}

export interface GrantSourceFile {
  label: string;
  serial: string;
  /** 打包时物理卷的整卷 sha256（即使同卷已有损坏也如实记录）。 */
  material: string;
  bytes: number;
  /** 物理卷尾封存是否完整；损坏只属于未选部分时为 false。 */
  closed: boolean;
  rowCount: number;
  /** 完整目录区（count * 32 字节）的 base64：只含坐标与摘要，不含记录内容。 */
  directory: string;
  entries: GrantEntry[];
}

export interface GrantBundle {
  format: typeof GRANT_BUNDLE_FORMAT;
  grant: Grant;
  witness: Witness;
  /** 本次授权实际解析出的条目坐标，全部落在见证签名证据内。 */
  scope: GrantLocator[];
  sources: GrantSourceFile[];
  indexDigest: string;
}

export interface GrantRecord {
  locator: GrantLocator;
  value: import("../capsule/payload.js").Payload;
  original: string;
}

export interface GrantReplay {
  batch: number;
  state: "accepted" | "held";
  family: number;
  stages: number;
  amount: number;
  highest: number | null;
  matchesWitness: boolean;
}

export interface GrantReceipt {
  ok: boolean;
  reason?: string;
  site: string;
  grantDigest?: string;
  witnessSignature?: string;
  batch?: number;
  records: GrantRecord[];
  /** 获准工段（step 记录）。 */
  sections: GrantRecord[];
  /** 检验出处（check 记录）。 */
  inspections: GrantRecord[];
  sources: { label: string; serial: string; closed: boolean; disclosed: number }[];
  /** 包内证据链是否足以独立重放整批结论。 */
  replayed: boolean;
  replay?: GrantReplay;
  unavailable: string[];
  damaged: string[];
  outsideScope: string[];
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid grant document");
  }
  return value as Record<string, unknown>;
}

function stable(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, item]) => [key, stable(item)]),
    );
  }
  return value;
}

export function canonicalDigest(value: unknown): string {
  return hash(Buffer.from(JSON.stringify(stable(value)))).toString("hex");
}

function optionalInt(raw: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const key of keys) {
    if (!(key in raw) || raw[key] === undefined || raw[key] === null) continue;
    const value = raw[key];
    if (typeof value === "number" && Number.isSafeInteger(value)) return value;
    if (typeof value === "string" && /^-?\d+$/.test(value)) {
      const parsed = Number(value);
      if (Number.isSafeInteger(parsed)) return parsed;
    }
    throw new Error("invalid grant number: " + key);
  }
  return undefined;
}

function selectorFrom(raw: unknown): GrantSelector {
  const row = record(raw);
  const label = row.label ?? row.capsule ?? row.source;
  if (typeof label !== "string" || !labelPattern.test(label)) throw new Error("invalid grant selector label");
  const selector: GrantSelector = { label };
  const offset = optionalInt(row, "offset", "position");
  if (offset !== undefined) {
    if (offset < 0 || offset > 0xffffffff) throw new Error("invalid grant selector offset");
    selector.offset = offset;
  }
  const digest = row.digest ?? row.fingerprint ?? row.entryDigest;
  if (digest !== undefined) {
    if (typeof digest !== "string" || !entryFingerprintPattern.test(digest)) {
      throw new Error("invalid grant selector digest");
    }
    selector.digest = digest.toLowerCase();
  }
  const slot = row.slot ?? row.kind;
  if (slot !== undefined) {
    if (typeof slot !== "string" || !(slots as readonly string[]).includes(slot)) {
      throw new Error("invalid grant selector slot");
    }
    selector.slot = slot as Slot;
  }
  const edition = optionalInt(row, "edition");
  if (edition !== undefined) {
    if (edition !== 1 && edition !== 2) throw new Error("invalid grant selector edition");
    selector.edition = edition;
  }
  const batch = optionalInt(row, "batch");
  if (batch !== undefined) {
    if (batch < 1 || batch > 0xffffffff) throw new Error("invalid grant selector batch");
    selector.batch = batch;
  }
  for (const key of ["phase", "sequence", "first", "last"] as const) {
    const value = optionalInt(row, key);
    if (value !== undefined) {
      if (value < 1 || value > 0xffffffff) throw new Error("invalid grant selector " + key);
      selector[key] = value;
    }
  }
  if (selector.first !== undefined && selector.last !== undefined && selector.first > selector.last) {
    throw new Error("grant check range is reversed");
  }
  return selector;
}

function grantBody(grant: Omit<Grant, "digest"> | GrantSpec): Record<string, unknown> {
  return {
    version: GRANT_FORMAT,
    site: grant.site,
    issuedAt: grant.issuedAt,
    ...(grant.batch !== undefined ? { batch: grant.batch } : {}),
    selectors: grant.selectors,
  };
}

export function createGrant(spec: GrantSpec): Grant {
  const normalized = normalizeSpec(spec);
  return { ...normalized, version: GRANT_FORMAT, digest: canonicalDigest(grantBody(normalized)) };
}

function normalizeSpec(raw: unknown): GrantSpec {
  const root = record(raw);
  const site = root.site ?? root.destination ?? root.station ?? root.receiver;
  if (typeof site !== "string" || !sitePattern.test(site)) throw new Error("invalid grant site");
  const issuedAt = optionalInt(root, "issuedAt", "issued", "at");
  if (issuedAt === undefined || issuedAt < 0) throw new Error("invalid grant issuedAt");
  const batch = optionalInt(root, "batch");
  if (batch !== undefined && (batch < 1 || batch > 0xffffffff)) throw new Error("invalid grant batch");
  const rawSelectors = root.selectors ?? root.entries ?? root.sections ?? root.scope ?? root.grants;
  if (!Array.isArray(rawSelectors) || rawSelectors.length === 0 || rawSelectors.length > maxSelectors) {
    throw new Error("invalid grant selectors");
  }
  const selectors = rawSelectors.map(selectorFrom);
  const spec: GrantSpec = { site, issuedAt, selectors };
  if (batch !== undefined) spec.batch = batch;
  return spec;
}

/** 解析授权单；若携带摘要则校验其完整性，纯授权内容则现场计算摘要。 */
export function parseGrant(raw: unknown): Grant {
  const spec = normalizeSpec(raw);
  const digest = canonicalDigest(grantBody(spec));
  const root = record(raw);
  const claimed = root.digest;
  if (claimed !== undefined) {
    if (typeof claimed !== "string" || claimed !== digest) throw new Error("grant digest differs");
  }
  return { ...spec, version: GRANT_FORMAT, digest };
}

function keyOfLocator(loc: Pick<Locator, "label" | "offset">): string {
  return loc.label + "#" + loc.offset;
}

function locatorMatches(a: Locator, b: Locator): boolean {
  return a.label === b.label && a.serial === b.serial && a.slot === b.slot && a.edition === b.edition &&
    a.offset === b.offset && a.size === b.size && a.digest === b.digest;
}

function selectorMatches(entry: Entry, bytes: Buffer, selector: GrantSelector): boolean {
  if (selector.offset !== undefined && selector.offset !== entry.offset) return false;
  if (selector.digest !== undefined && selector.digest !== entry.fingerprint) return false;
  if (selector.slot !== undefined && selector.slot !== entry.slot) return false;
  if (selector.edition !== undefined && selector.edition !== entry.edition) return false;
  if (selector.batch !== undefined && selector.batch !== entry.batch) return false;
  if (selector.phase === undefined && selector.sequence === undefined &&
      selector.first === undefined && selector.last === undefined) {
    return true;
  }
  let value: import("../capsule/payload.js").Payload;
  try {
    value = decode(entry, bytes.subarray(entry.offset, entry.offset + entry.size));
  } catch {
    return false;
  }
  if (selector.phase !== undefined || selector.sequence !== undefined) {
    if (value.slot !== "step") return false;
    if (selector.phase !== undefined && value.phase !== selector.phase) return false;
    if (selector.sequence !== undefined && value.sequence !== selector.sequence) return false;
  }
  if (selector.first !== undefined || selector.last !== undefined) {
    if (value.slot !== "check") return false;
    if (selector.first !== undefined && value.first !== selector.first) return false;
    if (selector.last !== undefined && value.last !== selector.last) return false;
  }
  return true;
}

export function grantIndexDigest(
  grantDigest: string,
  witnessSignature: string,
  scope: GrantLocator[],
  sources: GrantSourceFile[],
): string {
  return hash(Buffer.from(JSON.stringify(stable([
    grantDigest,
    witnessSignature,
    scope.map(loc => [loc.label, loc.serial, loc.slot, loc.edition, loc.batch, loc.offset, loc.size, loc.digest]),
    sources.map(source => [
      source.label, source.serial, source.material, source.bytes, source.closed, source.rowCount,
      hash(Buffer.from(source.directory, "base64")).toString("hex"),
      source.entries.map(entry => [entry.slot, entry.edition, entry.batch, entry.offset, entry.size, entry.digest]),
    ]),
  ])))).toString("hex");
}

function validateLimit(limit: number): void {
  if (!Number.isSafeInteger(limit) || limit < GRANT_LIMIT_MIN || limit > GRANT_LIMIT_MAX) {
    throw new Error("invalid grant bundle cap");
  }
}

interface ResolvedEntry {
  label: string;
  serial: string;
  entry: Entry;
  payload: Buffer;
  locator: GrantLocator;
}

/**
 * 打包授权交接件。
 *
 * @param witness 签发见证（结论与引文坐标的签名根，条目必须落在其证据坐标内）
 * @param input   打包方持有的完整物理胶囊（允许未选部分损坏）
 * @param grant   授权单（Grant 或原始 GrantSpec）
 * @param limit   整包 JSON 字节上限，默认 48 KiB
 */
export function packGrant(
  witness: Witness,
  input: Capsule[],
  grantInput: Grant | GrantSpec | unknown,
  limit: number = GRANT_BUDGET,
): GrantBundle {
  validateLimit(limit);
  const grant = parseGrant(grantInput);
  if (!Array.isArray(input) || input.length === 0 || input.length > maxSources) throw new Error("invalid capsule set");
  const available = new Map<string, Capsule>();
  for (const capsule of input) {
    if (!capsule || typeof capsule.label !== "string" || !labelPattern.test(capsule.label)) {
      throw new Error("invalid capsule label");
    }
    if (available.has(capsule.label)) throw new Error("duplicate available attachment");
    if (!Buffer.isBuffer(capsule.bytes) || capsule.bytes.length < 24 || capsule.bytes.length > 4 * 1024 * 1024) {
      throw new Error("invalid capsule bytes: " + capsule.label);
    }
    available.set(capsule.label, capsule);
  }
  if (!witnessSignatureValid(witness)) {
    throw new Error("witness digest differs");
  }
  if (!witness.facts || !Array.isArray(witness.facts.evidence) || witness.facts.evidence.length > maxScope) {
    throw new Error("invalid witness evidence");
  }
  const evidence = new Map<string, Locator>();
  for (const loc of witness.facts.evidence) evidence.set(keyOfLocator(loc), loc);

  const indexes = new Map<string, ReturnType<typeof index>>();
  const resolved = new Map<string, ResolvedEntry>();
  for (const selector of grant.selectors) {
    const capsule = available.get(selector.label);
    if (!capsule) throw new Error("authorized capsule missing: " + selector.label);
    let indexed = indexes.get(selector.label);
    if (!indexed) {
      indexed = index(capsule.bytes);
      indexes.set(selector.label, indexed);
    }
    const matches = indexed.entries.filter(entry => selectorMatches(entry, capsule.bytes, selector));
    if (matches.length === 0) {
      throw new Error("authorization selector matches no intact entry: " + selector.label);
    }
    const serial = indexed.serial.toString();
    for (const entry of matches) {
      const key = selector.label + "#" + entry.offset;
      if (resolved.has(key)) continue;
      const payload = capsule.bytes.subarray(entry.offset, entry.offset + entry.size);
      if (payload.length !== entry.size || hash(payload).subarray(0, 16).toString("hex") !== entry.fingerprint) {
        throw new Error("authorized entry digest mismatch: " + key);
      }
      const locator: GrantLocator = {
        label: selector.label, serial, slot: entry.slot, edition: entry.edition,
        batch: entry.batch, offset: entry.offset, size: entry.size, digest: entry.fingerprint,
      };
      const cited = evidence.get(key);
      if (!cited || !locatorMatches(cited, locator)) {
        throw new Error("authorized entry is not bound to the signed witness: " + key);
      }
      resolved.set(key, { label: selector.label, serial, entry, payload, locator });
    }
  }

  const byLabel = new Map<string, ResolvedEntry[]>();
  for (const item of resolved.values()) {
    const group = byLabel.get(item.label) ?? [];
    group.push(item);
    byLabel.set(item.label, group);
  }
  const sources: GrantSourceFile[] = [];
  const scope: GrantLocator[] = [];
  for (const [label, items] of [...byLabel.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const capsule = available.get(label)!;
    const view = directoryView(capsule.bytes);
    const indexed = indexes.get(label)!;
    items.sort((a, b) => a.entry.offset - b.entry.offset);
    const entries: GrantEntry[] = items.map(item => ({
      slot: item.entry.slot,
      edition: item.entry.edition,
      batch: item.entry.batch,
      offset: item.entry.offset,
      size: item.entry.size,
      serial: item.serial,
      digest: item.entry.fingerprint,
      content: item.payload.toString("base64"),
    }));
    sources.push({
      label,
      serial: view.serial.toString(),
      material: hash(capsule.bytes).toString("hex"),
      bytes: capsule.bytes.length,
      closed: indexed.closed,
      rowCount: view.count,
      directory: view.region.toString("base64"),
      entries,
    });
    for (const item of items) scope.push(item.locator);
  }
  scope.sort((a, b) => a.label.localeCompare(b.label) || a.offset - b.offset);

  const bundle: GrantBundle = {
    format: GRANT_BUNDLE_FORMAT,
    grant,
    witness,
    scope,
    sources,
    indexDigest: "",
  };
  bundle.indexDigest = grantIndexDigest(grant.digest, witness.signature, scope, sources);
  const serialized = JSON.stringify(bundle);
  if (Buffer.byteLength(serialized) > limit) {
    throw new Error("grant bundle exceeds cap " + limit + " bytes");
  }
  return bundle;
}

/** CLI/编程入口：见证文件或交接单均可作为出处根。 */
export function packGrantDocument(
  document: unknown,
  input: Capsule[],
  grantInput: unknown,
  limit: number = GRANT_BUDGET,
): GrantBundle {
  const grant = parseGrant(grantInput);
  if (document && typeof document === "object" && !Array.isArray(document)) {
    const doc = document as Record<string, unknown>;
    if (doc.protocol === "coating-witness/1") {
      return packGrant(doc as unknown as Witness, input, grant, limit);
    }
    if (doc.version === "coating-dispatch/1" && Array.isArray(doc.batches)) {
      const batches = doc.batches as Witness[];
      const batch = grant.batch ?? (batches.length === 1 ? batches[0]?.facts.batch : undefined);
      if (!Number.isInteger(batch)) throw new Error("grant must name a batch for a dispatch ticket");
      const witness = batches.find(row => row?.facts?.batch === batch);
      if (!witness) throw new Error("ticket has no witness for authorized batch " + batch);
      return packGrant(witness, input, grant, limit);
    }
  }
  throw new Error("expected a coating-witness/1 witness or coating-dispatch/1 ticket");
}

interface DirectoryRow {
  slot: Slot;
  edition: number;
  batch: number;
  offset: number;
  size: number;
  fingerprint: string;
}

function parseScopeLocator(raw: unknown): GrantLocator {
  const loc = record(raw);
  const integer = (key: string, min: number, max: number): number => {
    const value = loc[key];
    if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
      throw new Error("invalid scope locator " + key);
    }
    return value;
  };
  if (typeof loc.label !== "string" || !labelPattern.test(loc.label) ||
      typeof loc.serial !== "string" || !serialPattern.test(loc.serial) ||
      typeof loc.slot !== "string" || !(slots as readonly string[]).includes(loc.slot) ||
      (loc.edition !== 1 && loc.edition !== 2) ||
      typeof loc.digest !== "string" || !entryFingerprintPattern.test(loc.digest)) {
    throw new Error("invalid scope locator");
  }
  return {
    label: loc.label,
    serial: loc.serial,
    slot: loc.slot as Slot,
    edition: loc.edition,
    batch: integer("batch", 1, 0xffffffff),
    offset: integer("offset", 24, 0xffffffff),
    size: integer("size", 1, entryLimit),
    digest: loc.digest.toLowerCase(),
  };
}

function readDirectory(source: GrantSourceFile): Map<number, DirectoryRow> {
  if (typeof source.directory !== "string" || !base64Pattern.test(source.directory)) throw new Error("invalid directory encoding");
  const region = Buffer.from(source.directory, "base64");
  if (!Number.isSafeInteger(source.rowCount) || source.rowCount < 1 || source.rowCount > 1024 ||
      region.length !== source.rowCount * 32) {
    throw new Error("directory length differs from row count");
  }
  const rows = new Map<number, DirectoryRow>();
  for (let row = 0; row < source.rowCount; row++) {
    const p = row * 32;
    const slot = slots[region[p]! - 1];
    const edition = region[p + 1]!;
    const batch = region.readUInt32BE(p + 4);
    const offset = region.readUInt32BE(p + 8);
    const size = region.readUInt32BE(p + 12);
    const fingerprint = region.subarray(p + 16, p + 32).toString("hex");
    if (!slot || (edition !== 1 && edition !== 2) || region.readUInt16BE(p + 2) !== 0 ||
        batch === 0 || size === 0 || size > entryLimit || offset < 24 + source.rowCount * 32) {
      throw new Error("invalid directory row");
    }
    rows.set(offset, { slot, edition, batch, offset, size, fingerprint });
  }
  return rows;
}

function readEntryContent(entry: GrantEntry): Buffer | undefined {
  if (!Number.isSafeInteger(entry.size) || entry.size < 1 || entry.size > entryLimit ||
      typeof entry.content !== "string" ||
      entry.content.length !== 4 * Math.ceil(entry.size / 3) || !base64Pattern.test(entry.content)) {
    return undefined;
  }
  const raw = Buffer.from(entry.content, "base64");
  if (raw.length !== entry.size || raw.toString("base64") !== entry.content) {
    return undefined;
  }
  return raw;
}

function fail(receipt: GrantReceipt, reason: string): GrantReceipt {
  receipt.ok = false;
  receipt.reason = reason;
  return receipt;
}

/** 仅凭交接件离线复查；不依赖原始胶囊或清单目录。 */
export function openGrant(bundle: GrantBundle | unknown, site: string): GrantReceipt {
  const receipt: GrantReceipt = {
    ok: false, site, records: [], sections: [], inspections: [], sources: [],
    replayed: false, unavailable: [], damaged: [], outsideScope: [],
  };
  try {
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) return fail(receipt, "grant bundle format differs");
    const data = bundle as Record<string, unknown>;
    if (data.format !== GRANT_BUNDLE_FORMAT) return fail(receipt, "grant bundle format differs");
    if (typeof site !== "string" || !sitePattern.test(site)) return fail(receipt, "invalid receiving site");

    const grant = parseGrant(data.grant);
    if (grant.site !== site) return fail(receipt, "grant scope or destination differs");
    if ((data.grant as Grant).digest !== grant.digest) return fail(receipt, "grant digest differs");
    receipt.grantDigest = grant.digest;

    const witness = data.witness as Witness | undefined;
    if (!witnessSignatureValid(witness)) return fail(receipt, "witness digest differs");
    receipt.witnessSignature = witness.signature;
    receipt.batch = witness.facts.batch;

    if (!Array.isArray(data.scope) || data.scope.length === 0 || data.scope.length > maxScope) {
      return fail(receipt, "grant scope differs");
    }
    const scope: GrantLocator[] = data.scope.map(parseScopeLocator);
    const scopeByKey = new Map(scope.map(loc => [keyOfLocator(loc), loc]));
    if (scopeByKey.size !== scope.length) return fail(receipt, "grant scope repeats an entry");
    const evidenceByKey = new Map(witness.facts.evidence.map(loc => [keyOfLocator(loc), loc]));

    if (!Array.isArray(data.sources) || data.sources.length === 0 || data.sources.length > maxSources) {
      return fail(receipt, "grant sources differ");
    }
    const sources = data.sources as GrantSourceFile[];
    if (grantIndexDigest(grant.digest, witness.signature, scope, sources) !== data.indexDigest) {
      return fail(receipt, "bundle index digest differs");
    }

    const records: GrantRecord[] = [];
    const found = new Set<string>();
    for (const source of sources) {
      if (!source || typeof source.label !== "string" || !labelPattern.test(source.label) ||
          typeof source.serial !== "string" || !serialPattern.test(source.serial) ||
          typeof source.material !== "string" || !/^[0-9a-f]{64}$/.test(source.material) ||
          !Number.isSafeInteger(source.bytes) || source.bytes < 24 || source.bytes > 4 * 1024 * 1024 ||
          typeof source.closed !== "boolean" || !Array.isArray(source.entries) || source.entries.length > maxScope) {
        return fail(receipt, "grant source directory differs: " + String(source?.label ?? "?"));
      }
      const rows = readDirectory(source);
      receipt.sources.push({ label: source.label, serial: source.serial, closed: source.closed, disclosed: source.entries.length });
      for (const entry of source.entries) {
        const key = source.label + "#" + entry.offset;
        const body = readEntryContent(entry);
        if (!body) {
          receipt.damaged.push(key);
          continue;
        }
        if (hash(body).subarray(0, 16).toString("hex") !== entry.digest) {
          receipt.damaged.push(key);
          continue;
        }
        const row = rows.get(entry.offset);
        if (!row || row.slot !== entry.slot || row.edition !== entry.edition || row.batch !== entry.batch ||
            row.size !== entry.size || row.fingerprint !== entry.digest) {
          receipt.damaged.push(key + ":directory");
          continue;
        }
        const locator: GrantLocator = {
          label: source.label, serial: source.serial, slot: entry.slot, edition: entry.edition,
          batch: entry.batch, offset: entry.offset, size: entry.size, digest: entry.digest,
        };
        const scoped = scopeByKey.get(key);
        if (!scoped || !locatorMatches(scoped, locator) || scoped.batch !== locator.batch) {
          receipt.outsideScope.push(key);
          continue;
        }
        const cited = evidenceByKey.get(key);
        if (!cited || !locatorMatches(cited, locator)) {
          return fail(receipt, "disclosed entry is not bound to the signed witness: " + key);
        }
        let value: import("../capsule/payload.js").Payload;
        try {
          value = decode(row, body);
        } catch {
          receipt.damaged.push(key);
          continue;
        }
        found.add(key);
        records.push({ locator: scoped, value, original: entry.content });
      }
    }

    receipt.unavailable = scope.filter(loc => !found.has(keyOfLocator(loc))).map(keyOfLocator);
    records.sort((a, b) => a.locator.label.localeCompare(b.locator.label) || a.locator.offset - b.locator.offset);
    receipt.records = records;
    receipt.sections = records.filter(row => row.value.slot === "step");
    receipt.inspections = records.filter(row => row.value.slot === "check");

    const evidenceKeys = new Set(witness.facts.evidence.map(keyOfLocator));
    if ([...evidenceKeys].every(key => found.has(key))) {
      const items = records.map(row => {
        const { batch, ...from } = row.locator;
        return { batch, value: row.value, from: from as Locator, closedCapsule: true };
      });
      const trace: Batch = replay(witness.facts.batch, items);
      const decision = evaluate(trace);
      const matchesWitness = decision.state === "accepted" &&
        trace.recipe?.value.family === witness.facts.family &&
        trace.steps.length === witness.facts.stages &&
        trace.amount === witness.facts.amount &&
        decision.measuredMaximum === witness.facts.highest &&
        canonicalDigest(decision.evidence) === canonicalDigest(witness.facts.evidence);
      receipt.replayed = true;
      receipt.replay = {
        batch: witness.facts.batch,
        state: decision.state,
        family: trace.recipe?.value.family ?? 0,
        stages: trace.steps.length,
        amount: trace.amount,
        highest: decision.measuredMaximum,
        matchesWitness,
      };
      if (!matchesWitness) return fail(receipt, "disclosed records replay differs from the signed witness");
    }

    receipt.ok = receipt.damaged.length === 0 && receipt.unavailable.length === 0 && receipt.outsideScope.length === 0;
    if (!receipt.ok) receipt.reason = "grant attachment incomplete";
    return receipt;
  } catch (error) {
    return fail(receipt, (error as Error).message);
  }
}

/** 语义别名：授权单打包/复查。 */
export const packAuthorization = packGrant;
export const openAuthorization = openGrant;
