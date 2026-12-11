// Product events on the DID trust path (ADR-0020 addendum): the CertNet trust registry is asked about
// the stage-specific type productStageVct(cong_doan), never about VCT.productEvent; a DID recognised
// for another stage is not trusted; an unknown stage never reaches a registry URL; CertNet down is
// "not verified", never "verified"; DID-signed chains keep every chain rule; one chain, one trust path.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  base64UrlDecode, base64UrlEncode, ErrorCodes, PRODUCT_STAGE_VCT_PREFIX, productStageVct, STATUS_VALUE, utf8Decode, utf8Encode, VCT, verifyProductChain, verifyStoredCredential,
  type ProductChainResult,
} from '@identra/sdk-core';
import { ok } from './helpers/lists.js';
import { CODE, GTIN, SERIAL, TIMES } from './helpers/product.js';
import { didUrl, tirUrl } from './helpers/dpki.js';
import { DID_ORGS, didProductWorld as world, DIDS, didSigners as signers, didStatusUri as statusUri, NAMES, STAGES } from './helpers/product-dpki.js';
import { rawJws } from './helpers/sdjwt.js';

const failing = (r: ProductChainResult) => r.events.map((e) => e.checks.filter((c) => !c.ok).map((c) => `${c.id}:${c.code}`));
const view = { gtin: GTIN, serial: SERIAL };

describe('productStageVct', () => {
  test('one type per known stage under the product event type; null for anything else', () => {
    assert.equal(PRODUCT_STAGE_VCT_PREFIX, `${VCT.productEvent}/cong-doan/`);
    assert.deepEqual(STAGES.map((s) => productStageVct(s)), [
      'https://identra.awncorp.vn/vct/su-kien-vong-doi/v1/cong-doan/san_xuat',
      'https://identra.awncorp.vn/vct/su-kien-vong-doi/v1/cong-doan/kiem_dinh',
      'https://identra.awncorp.vn/vct/su-kien-vong-doi/v1/cong-doan/phan_phoi',
    ]);
    for (const bad of ['', 'SAN_XUAT', 'san_xuat ', 'van_chuyen', '../kiem_dinh', 'san_xuat?x=1', '__proto__', 'toString', 42, null, undefined, ['san_xuat'], {}]) {
      assert.equal(productStageVct(bad), null, String(bad));
    }
  });
});

describe('a DID-signed product chain', () => {
  test('three stages verify; each event asks the registry about its own stage type only; the view carries the DID and the registry name', async () => {
    const w = await world();
    const r = await verifyProductChain({ ...view, events: await w.didChain(3) }, w.options());
    assert.deepEqual(failing(r), [[], [], []]);
    assert.deepEqual({ state: r.state, ok: r.ok, complete: r.complete, code: r.code }, { state: 'verified', ok: true, complete: true, code: null });
    assert.deepEqual(r.events.map((e) => [e.didEvent?.congDoan, e.didEvent?.issuerDid, e.didEvent?.issuerDisplayName, e.event]), STAGES.map((s, i) => [s, DIDS[i], NAMES[i], undefined]));
    assert.equal(r.events[0]!.didEvent!.maSanPham, CODE);
    assert.deepEqual(r.events[0]!.checks.map((c) => c.id), ['structure', 'algorithm', 'did_resolution', 'signature', 'validity_time', 'credential_type', 'issuer_trust', 'status', 'product_chain']);
    const tir = w.gatewayCalls().filter((u) => u.includes('/trust-registry/'));
    assert.deepEqual(tir, DIDS.map((did, i) => tirUrl(did, productStageVct(STAGES[i])!)));
    assert.ok(!w.urls().some((u) => u.endsWith(`vcType=${encodeURIComponent(VCT.productEvent)}`)), 'never asked about VCT.productEvent');
  });
  test('one or two stages are in_progress', async () => {
    const w = await world();
    for (const n of [1, 2]) {
      const r = await verifyProductChain({ ...view, events: await w.didChain(n) }, w.options());
      assert.equal(r.state, 'in_progress');
      assert.ok(r.events.every((e) => e.ok && e.didEvent !== undefined));
    }
  });
  test('an organisation signing another stage than the one it is recognised for is ISSUER_NOT_TRUSTED (and not shown)', async () => {
    const w = await world();
    const [e0] = await w.didChain(1);
    for (const by of [0, 2]) {
      const r = await verifyProductChain({ ...view, events: [e0, await w.issueDid(1, e0, by)] }, w.options());
      assert.deepEqual({ state: r.state, code: r.code }, { state: 'failed', code: ErrorCodes.ISSUER_NOT_TRUSTED }, `by ${DID_ORGS[by]}`);
      assert.deepEqual(failing(r)[1], ['issuer_trust:ISSUER_NOT_TRUSTED', 'status:SKIPPED'], `by ${DID_ORGS[by]}`);
      assert.equal(r.events[1]!.didEvent, undefined);
    }
  });
  test('a DID recognised only for the product event type itself, or for every stage but this one, is not trusted', async () => {
    for (const vcTypes of [() => [VCT.productEvent], (i: number) => STAGES.filter((_, j) => j !== i).map((s) => productStageVct(s)!)]) {
      const w = await world({ vcTypes });
      const r = await verifyProductChain({ ...view, events: await w.didChain(1) }, w.options());
      assert.deepEqual({ state: r.state, code: r.code }, { state: 'failed', code: ErrorCodes.ISSUER_NOT_TRUSTED });
    }
  });
  test('the registry unavailable (5xx, unreachable, malformed answer) is TRUST_LIST_UNAVAILABLE, never verified; the gateway down for the DID is DID_RESOLUTION_UNAVAILABLE', async () => {
    for (const answer of [{ status: 503, body: '' }, new Error('down'), ok('{"recognition":"maybe"}')]) {
      const w = await world();
      const events = await w.didChain(3);
      w.routes[tirUrl(DIDS[1]!, productStageVct('kiem_dinh')!)] = answer;
      const r = await verifyProductChain({ ...view, events }, w.options());
      assert.deepEqual({ state: r.state, ok: r.ok, code: r.code }, { state: 'failed', ok: false, code: ErrorCodes.TRUST_LIST_UNAVAILABLE }, JSON.stringify(answer));
      assert.deepEqual(failing(r)[1], ['issuer_trust:TRUST_LIST_UNAVAILABLE', 'status:SKIPPED']);
    }
    const w = await world();
    const events = await w.didChain(3);
    w.routes[didUrl(DIDS[0]!)] = { status: 502, body: '' };
    const r = await verifyProductChain({ ...view, events }, w.options());
    assert.deepEqual({ state: r.state, code: r.code }, { state: 'failed', code: ErrorCodes.DID_RESOLUTION_UNAVAILABLE });
  });
  test('without the DID path configured a DID chain is DID_RESOLUTION_FAILED and nothing asks the gateway', async () => {
    const w = await world();
    const r = await verifyProductChain({ ...view, events: await w.didChain(3) }, w.options(false));
    assert.deepEqual({ state: r.state, code: r.code }, { state: 'failed', code: ErrorCodes.DID_RESOLUTION_FAILED });
    assert.deepEqual(w.gatewayCalls(), []);
  });
  test('a tampered event fails its signature; a revoked one is REVOKED and still shown (in red)', async () => {
    const w = await world();
    const events = await w.didChain(3);
    // The stored record edited after signing: one claim changed, the signature kept.
    const [h, p, sig] = events[1]!.slice(0, -1).split('.') as [string, string, string];
    const claims = JSON.parse(utf8Decode(base64UrlDecode(p))) as Record<string, unknown>;
    const tampered = `${h}.${base64UrlEncode(utf8Encode(JSON.stringify({ ...claims, mo_ta: `${claims['mo_ta'] as string}.` })))}.${sig}~`;
    const r = await verifyProductChain({ ...view, events: [events[0], tampered, events[2]] }, w.options());
    assert.equal(r.state, 'failed');
    assert.equal(failing(r)[1]![0], 'signature:SIGNATURE_INVALID');
    assert.equal(r.events[1]!.didEvent, undefined);
    assert.equal(r.events[2]!.checks.find((c) => c.id === 'product_chain')!.code, ErrorCodes.CHAIN_BROKEN, 'the next prev no longer matches');

    w.lists[1]!.setStatus(21, STATUS_VALUE.revoked);
    await w.publishDid();
    const revoked = await verifyProductChain({ ...view, events }, w.options());
    assert.deepEqual({ state: revoked.state, code: revoked.code }, { state: 'failed', code: ErrorCodes.REVOKED });
    assert.equal(revoked.events[1]!.didEvent?.issuerDid, DIDS[1]);
  });
  test('every chain rule still holds on the DID path: order, prev, product, time', async () => {
    const w = await world();
    const [e0, e1] = await w.didChain(2);
    const link = async (events: string[]) => (await verifyProductChain({ ...view, events }, w.options())).events.map((e) => e.checks.find((c) => c.id === 'product_chain')!.code);
    assert.deepEqual(await link([e1!, e0!]), [ErrorCodes.CHAIN_BROKEN, ErrorCodes.CHAIN_BROKEN]);
    assert.deepEqual(await link([e0!, await w.issueDid(1, undefined)]), [null, ErrorCodes.CHAIN_BROKEN]);
    assert.deepEqual(await link([e0!, await w.issueDid(1, e0, 1, { ma_san_pham: `(01)${GTIN}(21)SN-0002` })]), [null, ErrorCodes.CHAIN_BROKEN]);
    assert.deepEqual(await link([e0!, await w.issueDid(1, e0, 1, { thoi_diem: '2025-12-31T00:00:00Z' })]), [null, ErrorCodes.CHAIN_BROKEN]);
  });
});

describe('one chain, one trust path', () => {
  test('an X.509 chain is unchanged with the DID path configured: verified, no gateway request', async () => {
    const w = await world();
    const r = await verifyProductChain({ ...view, events: await w.chain(3) }, w.options());
    assert.equal(r.state, 'verified');
    assert.ok(r.events.every((e) => e.event?.issuer && e.didEvent === undefined));
    assert.deepEqual(w.gatewayCalls(), []);
  });
  test('a DID event after an X.509 one, or an X.509 event after a DID one, is CHAIN_BROKEN though each verifies alone', async () => {
    const w = await world();
    const [x0] = await w.chain(1);
    const [d0] = await w.didChain(1);
    for (const events of [[x0!, await w.issueDid(1, x0)], [d0!, await w.issue(1, d0)]]) {
      const r = await verifyProductChain({ ...view, events }, w.options());
      assert.deepEqual({ state: r.state, code: r.code }, { state: 'failed', code: ErrorCodes.CHAIN_BROKEN });
      assert.deepEqual(failing(r), [[], ['product_chain:CHAIN_BROKEN']]);
      assert.equal(r.events[1]!.checks.find((c) => c.id === 'product_chain')!.detail, 'the chain mixes the X.509 and DID trust paths');
      assert.equal(r.events[1]!.event ?? r.events[1]!.didEvent, undefined);
    }
  });
});

describe('the stage of a DID-signed event', () => {
  test('an unknown or malformed cong_doan is ISSUER_NOT_TRUSTED without any registry request', async () => {
    const w = await world();
    for (const congDoan of ['van_chuyen', 'SAN_XUAT', '../kiem_dinh', 'san_xuat&vcType=x', '', 42, null]) {
      const payload = {
        iss: DIDS[0], vct: VCT.productEvent, iat: Math.floor(w.now.getTime() / 1000) - 600, status: { status_list: { idx: 20, uri: statusUri(0) } },
        ma_san_pham: CODE, cong_doan: congDoan, thoi_diem: TIMES[0], dia_diem: 'd', mo_ta: 'm',
      };
      const compact = `${await rawJws({ alg: 'ES256', typ: 'dc+sd-jwt', kid: signers[0]!.kid }, payload, signers[0]!)}~`;
      const before = w.gatewayCalls().filter((u) => u.includes('/trust-registry/')).length;
      const r = await verifyStoredCredential(compact, { ...w.options(), supportedVcts: [VCT.productEvent] });
      assert.equal(r.checks.find((c) => c.id === 'issuer_trust')!.code, ErrorCodes.ISSUER_NOT_TRUSTED, String(congDoan));
      assert.equal(r.checks.find((c) => c.id === 'signature')!.ok, true, String(congDoan));
      assert.equal(w.gatewayCalls().filter((u) => u.includes('/trust-registry/')).length, before, String(congDoan));
    }
  });
});
