import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import { index, wrap } from "../src/capsule/layout.js";
import { encode, type Payload } from "../src/capsule/payload.js";
import { issue, type Witness } from "../src/dispatch/witness.js";
import type { Capsule } from "../src/capsule/intake.js";
import {
  GRANT_BUDGET,
  openGrant,
  packGrant,
  parseGrant,
  createGrant,
  grantIndexDigest,
  type GrantSpec,
} from "../src/dispatch/grant.js";
import { openAuthorization, packAuthorization } from "../src/dispatch/authorization.js";
import { openGrant as openGrantFromCompact, packGrant as packGrantFromCompact } from "../src/dispatch/compact.js";
import { batch, recipe } from "./case.js";

const exec = promisify(execFile);
const SITE = "JointAudit";
const SECRET_MARKER = "UNAUTHORIZED-SECRET-SECTION-70";
const BUDGET = 48 * 1024;

interface Scenario {
  clean: Buffer;
  damaged: Buffer;
  shared: Capsule;
  witness: Witness;
  grant: GrantSpec;
  corruptedOffset: number;
  healthyUnauthorized: { offset: number; payload: Buffer };
}

/**
 * 同一胶囊内并列：批号 23 的完整授权工艺链（5 条记录），
 * 以及批号 70 的一大组未授权工段（6 × 9 KiB 填充条目，整卷 > 48 KiB）；
 * 未选组里恰好有一个坏条目（载荷被翻位，条目摘要与卷尾同时失效）。
 */
function buildScenario(): Scenario {
  const authorizedPieces = recipe().map((row, i) => encode(batch, i % 2 ? 1 : 2, row));
  const secret = Buffer.alloc(9000, 0x5a);
  secret.write(SECRET_MARKER, 0, "ascii");
  const unauthorizedPieces = Array.from({ length: 6 }, (_, i) => ({
    slot: "step" as const,
    edition: 1 as const,
    batch: 70,
    payload: i === 0 ? secret : Buffer.alloc(9000, 0x5a + i),
  }));
  const clean = wrap(20261211n, [...authorizedPieces, ...unauthorizedPieces]);
  const witness = issue([{ label: "Shared", bytes: clean }], batch);

  const damaged = Buffer.from(clean);
  const before = index(clean);
  const corrupted = before.entries.find(entry => entry.batch === 70 && entry.size === 9000)!;
  damaged[corrupted.offset + 4] ^= 0x80;
  const after = index(damaged);
  const healthy = after.entries.find(entry => entry.batch === 70 && entry.offset !== corrupted.offset)!;

  const grant: GrantSpec = {
    site: SITE,
    issuedAt: 4800,
    batch,
    selectors: [{ label: "Shared", batch }],
  };
  return {
    clean,
    damaged,
    shared: { label: "Shared", bytes: damaged },
    witness,
    grant,
    corruptedOffset: corrupted.offset,
    healthyUnauthorized: {
      offset: healthy.offset,
      payload: damaged.subarray(healthy.offset, healthy.offset + healthy.size),
    },
  };
}

test("grant bundle discloses only authorized batch entries and rechecks within 48 KiB despite co-located damage", () => {
  const scenario = buildScenario();
  assert.ok(scenario.clean.length > BUDGET, "whole volume must exceed the 48 KiB recheck budget");
  const state = index(scenario.damaged);
  assert.deepEqual(state.issues.map(issue => issue.code), ["entry-content", "footer"]);
  assert.equal(state.closed, false);
  assert.equal(state.entries.filter(entry => entry.batch === batch).length, 5);
  assert.equal(state.entries.find(entry => entry.offset === scenario.corruptedOffset), undefined);

  const bundle = packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET);
  const serialized = JSON.stringify(bundle);
  assert.ok(Buffer.byteLength(serialized) <= BUDGET, "grant package must fit 48 KiB");
  assert.ok(!serialized.includes(SECRET_MARKER), "unauthorized payload bytes must not enter the package");
  for (const source of bundle.sources) {
    for (const entry of source.entries) assert.equal(entry.batch, batch, "only authorized batch entries are packed");
  }
  assert.deepEqual(bundle.scope.map(locator => locator.slot), ["recipe", "step", "step", "check", "close"]);
  assert.equal(bundle.format, "coating-grant-bundle/1");
  assert.equal(bundle.grant.version, "coating-grant/1");

  const receipt = openGrant(structuredClone(bundle), SITE);
  assert.equal(receipt.ok, true, receipt.reason);
  assert.equal(receipt.reason, undefined);
  assert.equal(receipt.batch, batch);
  assert.equal(receipt.witnessSignature, scenario.witness.signature);
  assert.equal(receipt.records.length, 5);
  assert.equal(receipt.sections.length, 2);
  assert.equal(receipt.inspections.length, 1);
  const inspection = receipt.inspections[0]!.value;
  assert.equal(inspection.slot, "check");
  if (inspection.slot === "check") assert.equal(inspection.measured, 81);
  assert.deepEqual(receipt.sources, [
    { label: "Shared", serial: "20261211", closed: false, disclosed: 5 },
  ]);
  assert.equal(receipt.replayed, true);
  assert.deepEqual(receipt.replay, {
    batch, state: "accepted", family: 2, stages: 2, amount: 60, highest: 81, matchesWitness: true,
  });
  // Every disclosed record carries signed coordinates back to the witness evidence.
  for (const record of receipt.records) {
    const cited = scenario.witness.facts.evidence.find(locator =>
      locator.label === record.locator.label && locator.offset === record.locator.offset)!;
    assert.ok(cited);
    assert.equal(cited.digest, record.locator.digest);
  }

  // Alias entry points expose the same implementation.
  assert.equal(packAuthorization, packGrant);
  assert.equal(openAuthorization, openGrant);
  assert.equal(packGrantFromCompact, packGrant);
  assert.equal(openGrantFromCompact, openGrant);
  assert.equal(openAuthorization(JSON.parse(JSON.stringify(bundle)), SITE).ok, true);
  assert.equal(packAuthorization(scenario.witness, [scenario.shared], scenario.grant, BUDGET).indexDigest,
    bundle.indexDigest);
});

test("grant is scoped to the receiving department site", () => {
  const scenario = buildScenario();
  const bundle = packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET);
  const wrong = openGrant(bundle, "OtherDepartment");
  assert.equal(wrong.ok, false);
  assert.match(wrong.reason ?? "", /scope|destination/);
  assert.equal(openGrant(bundle, SITE).ok, true);
});

test("tampered grant or index seals are rejected", () => {
  const scenario = buildScenario();
  const bundle = packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET);

  const changedGrant = structuredClone(bundle);
  changedGrant.grant.site = "SomeoneElse";
  assert.match(openGrant(changedGrant, SITE).reason ?? "", /grant digest/);

  const changedIndex = structuredClone(bundle);
  changedIndex.indexDigest = "0".repeat(64);
  assert.match(openGrant(changedIndex, SITE).reason ?? "", /index digest/);

  const changedWitness = structuredClone(bundle);
  changedWitness.witness.signature = "a".repeat(64);
  assert.match(openGrant(changedWitness, SITE).reason ?? "", /witness digest/);
});

test("damage to a disclosed payload is reported by coordinate; unrelated damage is tolerated", () => {
  const scenario = buildScenario();
  const bundle = packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET);
  const target = bundle.sources[0]!.entries[2]!;
  const tampered = structuredClone(bundle);
  tampered.sources[0]!.entries[2]!.content = "A".repeat(target.content.length);
  const receipt = openGrant(tampered, SITE);
  assert.equal(receipt.ok, false);
  assert.deepEqual(receipt.damaged, ["Shared#" + target.offset]);
  assert.match(receipt.reason ?? "", /incomplete/);

  // The original package opens even though the physical capsule still carries the bad entry.
  assert.equal(openGrant(bundle, SITE).ok, true);
});

test("an extra entry not covered by the authorization scope is rejected even with a recomputed index seal", () => {
  const scenario = buildScenario();
  const bundle = packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET);
  const smuggled = structuredClone(bundle);
  const unauthorized = scenario.healthyUnauthorized;
  smuggled.sources[0]!.entries.push({
    slot: "step",
    edition: 1,
    batch: 70,
    offset: unauthorized.offset,
    size: unauthorized.payload.length,
    serial: "20261211",
    digest: index(scenario.damaged).entries.find(e => e.offset === unauthorized.offset)!.fingerprint,
    content: unauthorized.payload.toString("base64"),
  });
  smuggled.indexDigest = grantIndexDigest(
    smuggled.grant.digest, smuggled.witness.signature, smuggled.scope, smuggled.sources,
  );
  const receipt = openGrant(smuggled, SITE);
  assert.equal(receipt.ok, false);
  assert.deepEqual(receipt.outsideScope, ["Shared#" + unauthorized.offset]);
});

test("selectors support slot, phase/sequence, inspection range, offsets and explicit grants", () => {
  const scenario = buildScenario();
  const stepGrant: GrantSpec = {
    site: SITE, issuedAt: 1, batch,
    selectors: [{ label: "Shared", batch, slot: "step" }],
  };
  const stepsBundle = packGrant(scenario.witness, [scenario.shared], stepGrant, BUDGET);
  const stepsReceipt = openGrant(stepsBundle, SITE);
  assert.equal(stepsReceipt.ok, true, stepsReceipt.reason);
  assert.equal(stepsReceipt.sections.length, 2);
  assert.equal(stepsReceipt.inspections.length, 0);
  assert.equal(stepsReceipt.replayed, false);

  const phaseGrant: GrantSpec = {
    site: SITE, issuedAt: 2,
    selectors: [{ label: "Shared", slot: "step", phase: 4, sequence: 1 }],
  };
  const phaseReceipt = openGrant(packGrant(scenario.witness, [scenario.shared], phaseGrant, BUDGET), SITE);
  assert.equal(phaseReceipt.ok, true, phaseReceipt.reason);
  assert.equal(phaseReceipt.records.length, 1);
  const step = phaseReceipt.sections[0]!.value;
  assert.equal(step.slot, "step");
  if (step.slot === "step") assert.equal(step.amount, 25);

  const checkGrant: GrantSpec = {
    site: SITE, issuedAt: 3,
    selectors: [{ label: "Shared", slot: "check", first: 1, last: 2 }],
  };
  const checkReceipt = openGrant(packGrant(scenario.witness, [scenario.shared], checkGrant, BUDGET), SITE);
  assert.equal(checkReceipt.ok, true, checkReceipt.reason);
  assert.equal(checkReceipt.inspections.length, 1);

  const offsets = bundle_scopeOffsets(scenario);
  const offsetGrant: GrantSpec = {
    site: SITE, issuedAt: 4,
    selectors: offsets.map(offset => ({ label: "Shared", offset })),
  };
  assert.equal(packGrant(scenario.witness, [scenario.shared], offsetGrant, BUDGET).scope.length, 5);

  const signed = createGrant(scenario.grant);
  assert.equal(signed.version, "coating-grant/1");
  assert.equal(parseGrant(JSON.parse(JSON.stringify(signed))).digest, signed.digest);
  assert.doesNotThrow(() => packGrant(scenario.witness, [scenario.shared], signed, BUDGET));

  assert.throws(
    () => packGrant(scenario.witness, [scenario.shared], {
      site: SITE, issuedAt: 5, selectors: [{ label: "Shared", slot: "step", phase: 99 }],
    }, BUDGET),
    /no intact entry/,
  );
  assert.throws(
    () => packGrant(scenario.witness, [scenario.shared], {
      site: SITE, issuedAt: 6, selectors: [{ label: "Missing", batch }],
    }, BUDGET),
    /missing/,
  );
});

function bundle_scopeOffsets(scenario: Scenario): number[] {
  return packGrant(scenario.witness, [scenario.shared], scenario.grant, BUDGET).scope.map(locator => locator.offset);
}

test("grant cap and witness binding are enforced", () => {
  const scenario = buildScenario();
  assert.throws(() => packGrant(scenario.witness, [scenario.shared], scenario.grant, 512), /cap/);
  assert.throws(() => packGrant(scenario.witness, [scenario.shared], scenario.grant, 64), /cap/);
  const bogus = structuredClone(scenario.witness);
  bogus.signature = "f".repeat(64);
  assert.throws(() => packGrant(bogus, [scenario.shared], scenario.grant, BUDGET), /witness digest/);

  // A grant that names an entry the witness does not cite cannot be sealed.
  const foreign = capsuleLike("Foreign", 909n, recipe());
  const foreignWitness = issue([foreign], batch);
  assert.throws(
    () => packGrant(foreignWitness, [scenario.shared, foreign], scenario.grant, BUDGET),
    /not bound to the signed witness/,
  );
});

function capsuleLike(label: string, serial: bigint, rows: Payload[]): Capsule {
  return { label, bytes: wrap(serial, rows.map((row, i) => encode(batch, i % 2 ? 1 : 2, row))) };
}

test("CLI packs and opens the authorization bundle as one finite file", async t => {
  const folder = await mkdtemp(join(tmpdir(), "coating-grant-cli-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const path = (file: string) => join(folder, file);
  const scenario = buildScenario();
  await writeFile(path("shared.bin"), scenario.damaged);
  await writeFile(path("capsules.json"), JSON.stringify({ capsules: [{ label: "Shared", file: "shared.bin" }] }));
  await writeFile(path("witness.json"), JSON.stringify(scenario.witness));
  await writeFile(path("grant.json"), JSON.stringify(scenario.grant));

  const pack = await exec(process.execPath, [
    "dist/src/cli.js", "pack-grant", path("capsules.json"), path("witness.json"),
    path("grant.json"), String(GRANT_BUDGET), path("bundle.json"),
  ], { cwd: "/workspace" });
  const packReceipt = JSON.parse(pack.stdout) as { records: number; bytes: number; cap: number };
  assert.equal(packReceipt.records, 5);
  assert.equal(packReceipt.cap, BUDGET);
  const fileStat = await stat(path("bundle.json"));
  assert.ok(fileStat.size <= BUDGET, "written handover file must be within 48 KiB");

  const open = await exec(process.execPath, [
    "dist/src/cli.js", "open-grant", path("bundle.json"), SITE,
  ], { cwd: "/workspace" });
  const receipt = JSON.parse(open.stdout);
  assert.equal(receipt.ok, true);
  assert.equal(receipt.sections.length, 2);
  assert.equal(receipt.inspections.length, 1);
  assert.equal(receipt.replay.matchesWitness, true);

  await assert.rejects(
    exec(process.execPath, ["dist/src/cli.js", "open-grant", path("bundle.json"), "Wrong"], { cwd: "/workspace" }),
    (error: unknown) => (error as { code?: number }).code === 1,
  );

  const aliasPack = await exec(process.execPath, [
    "dist/src/cli.js", "pack-authorization", path("capsules.json"), path("witness.json"),
    path("grant.json"), String(GRANT_BUDGET), path("bundle-alias.json"),
  ], { cwd: "/workspace" });
  assert.equal(JSON.parse(aliasPack.stdout).records, 5);
  const aliasOpen = await exec(process.execPath, [
    "dist/src/cli.js", "open-authorization", path("bundle-alias.json"), SITE,
  ], { cwd: "/workspace" });
  assert.equal(JSON.parse(aliasOpen.stdout).ok, true);
});
