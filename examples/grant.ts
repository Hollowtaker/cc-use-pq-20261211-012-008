import assert from "node:assert/strict";
import { index, wrap } from "../src/capsule/layout.js";
import { encode } from "../src/capsule/payload.js";
import { issue } from "../src/dispatch/witness.js";
import { openGrant, packGrant, GRANT_BUDGET } from "../src/dispatch/grant.js";
import { batch, recipe } from "../tests/case.js";

/**
 * 离线样例：联合检验部门只获授权核查同一胶囊中的批号 23 工段与检验；
 * 同卷另有未授权的批号 70 工段（体积撑过 48 KiB），且未选组里有坏条目。
 * 打包方生成授权交接件，接收方仅凭包文件在 48 KiB 预算内独立复查。
 */
const SITE = "JointAudit";

const authorizedPieces = recipe().map((row, i) => encode(batch, i % 2 ? 1 : 2, row));
const unauthorizedPieces = Array.from({ length: 6 }, (_, i) => ({
  slot: "step" as const,
  edition: 1 as const,
  batch: 70,
  payload: Buffer.alloc(9000, 0x5a + i),
}));
const intact = wrap(20261211n, [...authorizedPieces, ...unauthorizedPieces]);
const witness = issue([{ label: "Shared", bytes: intact }], batch);

// 封口后，未选组的一个条目损坏（载荷翻位）。
const damaged = Buffer.from(intact);
const bad = index(intact).entries.find(entry => entry.batch === 70)!;
damaged[bad.offset + 4] ^= 0x80;
const state = index(damaged);
assert.deepEqual(state.issues.map(issue => issue.code), ["entry-content", "footer"]);

const grant = {
  site: SITE,
  issuedAt: 4800,
  batch,
  selectors: [{ label: "Shared", batch }],
};
const bundle = packGrant(witness, [{ label: "Shared", bytes: damaged }], grant, GRANT_BUDGET);
const bytes = Buffer.byteLength(JSON.stringify(bundle));
assert.ok(bytes <= GRANT_BUDGET, `package ${bytes} bytes exceeds 48 KiB`);

const receipt = openGrant(bundle, SITE);
assert.equal(receipt.ok, true, receipt.reason);
assert.equal(receipt.sections.length, 2);
assert.equal(receipt.inspections.length, 1);
assert.equal(receipt.replay?.matchesWitness, true);
assert.equal(openGrant(bundle, "Other").ok, false);

console.log(JSON.stringify({
  wholeCapsuleBytes: damaged.length,
  damageIsolation: state.issues.map(issue => issue.code),
  bundleBytes: bytes,
  budgetBytes: GRANT_BUDGET,
  scope: bundle.scope.map(locator => `${locator.label}:${locator.slot}#${locator.offset}`),
  receipt: {
    ok: receipt.ok,
    sections: receipt.sections.map(row => row.locator.slot),
    inspections: receipt.inspections.map(row => row.value),
    replay: receipt.replay,
    witnessSignature: receipt.witnessSignature,
  },
}));
