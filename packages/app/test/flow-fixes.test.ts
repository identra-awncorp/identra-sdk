// Fixes of the flow audit of 04/12/2026 (LG-nn), over REAL HTTP (127.0.0.1:47647) with the SDK
// issuer and verifier: a credential answer lost on the way back (LG-02), a share that never left the
// phone (LG-07), "check again" reading a fresh status list (LG-10), a decline the verifier hears of
// (LG-14), a lost answer after the verifier accepted (LG-16), a second wallet on the same QR (LG-17),
// a QR scanned again after it was answered (LG-30).
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { createMappedFetch, type HttpFetch } from '@identra/sdk-core';
import { NotSentError } from '@identra/sdk-app';
import { createWorld, newSession, nodeHttpFetch, ORIGIN, startListener, type Listener, type World } from './helpers/world.js';

let listener: Listener;
before(async () => (listener = await startListener(47647)));
after(() => listener.close());

type TestWallet = ReturnType<World['newWallet']>;
const count = (path: string) => listener.requests.filter((r) => r.includes(path)).length;

/** The wallet's fetch over the listener, with `around` deciding what happens to each request. */
const fetchWith = (around: (url: string, init: Parameters<HttpFetch>[1], send: () => ReturnType<HttpFetch>) => ReturnType<HttpFetch>): HttpFetch =>
  createMappedFetch((url, init) => around(url, init, () => nodeHttpFetch(url, init)), { [ORIGIN]: listener.localOrigin });

async function resolveOk(w: TestWallet, qr: string) {
  const r = await w.wallet.presentations.resolve(qr);
  assert.ok(r.ok, JSON.stringify(r));
  return r.request;
}

describe('LG-02: a credential answer lost on the way back', () => {
  test('the retry sends the same request (same key and proof) and gets the SAME credential; one issuance, one row, one key', async () => {
    const world = await createWorld(listener);
    let lose = true;
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      const r = await send();
      if (lose && init?.method === 'POST' && url.endsWith('/credential')) {
        lose = false;
        throw new TypeError('socket hang up'); // the issuer issued; the answer never arrived
      }
      return r;
    }));
    const created = await world.offer();
    const resolved = await w.wallet.offers.resolve(created.offerUri);
    assert.ok(resolved.ok);
    const first = await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode });
    assert.deepEqual(first, { ok: false, code: 'NETWORK_ERROR', retryable: true, codeRedeemed: true });
    assert.equal(world.issued.length, 1, 'the issuer did issue');
    assert.equal(w.secrets.size, 1, 'the key is kept for the resend');
    const second = await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode });
    assert.equal(second.ok, true, JSON.stringify(second));
    assert.equal(world.issued.length, 1, 'never a second credential');
    assert.deepEqual([w.rows.size, w.secrets.size], [1, 1]);
    assert.equal(count('/nonce'), 1, 'no new c_nonce: the same proof');
  });

  test('discard after the lost answer deletes the kept key', async () => {
    const world = await createWorld(listener);
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method === 'POST' && url.endsWith('/credential')) {
        await send();
        throw new TypeError('socket hang up');
      }
      return send();
    }));
    const created = await world.offer();
    const resolved = await w.wallet.offers.resolve(created.offerUri);
    assert.ok(resolved.ok);
    assert.equal((await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode })).ok, false);
    assert.equal(w.secrets.size, 1);
    await w.wallet.offers.discard(resolved.offer);
    assert.equal(w.secrets.size, 0);
  });
});

describe('LG-07: a share that certainly never left the phone', () => {
  for (const [name, failure] of [
    ['the app says offline (NotSentError)', () => new NotSentError()],
    ['the app\'s fetch (no redirects) saw the connection refused and says so', () => new NotSentError('connection refused')],
  ] as const) {
    test(`${name}: NETWORK_ERROR notSent, nothing pinned or counted, the same object then sends any offered choice`, async () => {
      const world = await createWorld(listener);
      const verifier = await world.newVerifier();
      let offline = true;
      const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
        if (offline && init?.method === 'POST' && url.includes('/oid4vp/response/')) throw failure();
        return send();
      }));
      const credentialId = await world.issueTo(w);
      const session = await newSession(verifier);
      const request = await resolveOk(w, session.qr);
      for (let i = 0; i < 4; i++) {
        assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR', notSent: true }, `try ${i + 1}: no send is used up`);
      }
      assert.equal(count('/oid4vp/response/'), 0);
      assert.equal((await resolveOk(w, session.qr)).pinned, null, 'not pinned');
      offline = false;
      assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 0 }), { ok: true }, 'another claim set: nothing was delivered');
      assert.equal((await verifier.session(session.id))?.status, 'verified');
    });
  }

  test('a browser-style "Failed to fetch" is not certain: it pins (M1)', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method === 'POST' && url.includes('/oid4vp/response/')) throw new TypeError('Failed to fetch');
      return send();
    }));
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    assert.deepEqual(await w.wallet.presentations.submit(await resolveOk(w, session.qr), { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR' });
    assert.deepEqual((await resolveOk(w, session.qr)).pinned, { credentialId, claimSetIndex: 1, sends: 1 });
  });

  test('offline on a later try of a pinned request: that try is not counted, the pin stays', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    let mode: 'drop' | 'offline' | 'ok' = 'drop';
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method !== 'POST' || !url.includes('/oid4vp/response/')) return send();
      if (mode === 'offline') throw new NotSentError();
      if (mode === 'drop') {
        await send();
        throw new TypeError('socket hang up');
      }
      return send();
    }));
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    const request = await resolveOk(w, session.qr);
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR' });
    mode = 'offline';
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR', notSent: true });
    assert.deepEqual(await w.wallet.presentations.resolve(session.qr), { ok: false, code: 'REQUEST_EXPIRED' }, 'the verifier accepted the first send: the request is gone');
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 0 }), { ok: false, code: 'REQUEST_INVALID' }, 'still pinned to what was sent');
  });
});

describe('LG-16, LG-17, LG-30: after the verifier made the session final', () => {
  test('LG-16: the answer to an accepted response is lost; the same object resends the same response and learns it arrived', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    let lose = true;
    const bodies: string[] = [];
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method !== 'POST' || !url.includes('/oid4vp/response/')) return send();
      bodies.push(String(init.body));
      const r = await send();
      if (lose) {
        lose = false;
        throw new TypeError('socket hang up');
      }
      return r;
    }));
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    const request = await resolveOk(w, session.qr);
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR' });
    const result = (await verifier.session(session.id))!;
    assert.equal(result.status, 'verified');
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: true });
    assert.equal(bodies.length, 2);
    assert.equal(bodies[1], bodies[0], 'the very same JWE');
    assert.deepEqual(await verifier.session(session.id), { ...result, serverTime: (await verifier.session(session.id))!.serverTime }, 'nothing changed at the verifier');
  });

  test('LG-17 + LG-30: a second wallet answering an answered request is told REQUEST_ANSWERED; scanning it again is REQUEST_EXPIRED', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    const a = world.newWallet();
    const b = world.newWallet();
    const [ca, cb] = [await world.issueTo(a), await world.issueTo(b)];
    const session = await newSession(verifier);
    const ra = await resolveOk(a, session.qr);
    const rb = await resolveOk(b, session.qr);
    assert.deepEqual(await a.wallet.presentations.submit(ra, { credentialId: ca, claimSetIndex: 1 }), { ok: true });
    assert.deepEqual(await b.wallet.presentations.submit(rb, { credentialId: cb, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_ANSWERED' });
    assert.deepEqual(await b.wallet.presentations.resolve(session.qr), { ok: false, code: 'REQUEST_EXPIRED' }, 'LG-30: answered or expired, not "invalid"');
    assert.deepEqual(await a.wallet.presentations.resolve(session.qr), { ok: false, code: 'REQUEST_EXPIRED' });
  });
});

describe('LG-14: declining tells the verifier', () => {
  test('a trusted verifier gets access_denied: the session is declined, nothing else is sent, the request cannot be answered afterwards', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    const w = world.newWallet();
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    const request = await resolveOk(w, session.qr);
    assert.deepEqual(await w.wallet.presentations.decline(request), { ok: true, notified: true });
    const done = (await verifier.session(session.id))!;
    assert.deepEqual([done.status, done.result], ['declined', undefined]);
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_INVALID' });
    assert.deepEqual(await w.wallet.presentations.decline(request), { ok: false, code: 'REQUEST_INVALID' });
    assert.equal(count('/oid4vp/response/'), 1);
  });

  test('an untrusted verifier or an expired request is not told; nothing is posted', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    const w = world.newWallet();
    await world.issueTo(w);
    const before = count('/oid4vp/response/');
    const late = await resolveOk(w, (await newSession(verifier)).qr);
    world.clock.advance(301);
    assert.deepEqual(await w.wallet.presentations.decline(late), { ok: true, notified: false });
    const other = await createWorld(listener, { untrustedVerifier: true });
    const ow = other.newWallet();
    await other.issueTo(ow);
    // The server trusts itself; only the wallet's trust list lacks it (as presentation-negative's setup).
    const self = { lookup: async (fp: string, at?: Date) => (fp === other.verifierEntry.chung_thu[0]!.sha256 ? { maToChuc: other.verifierEntry.ma_to_chuc, ten: other.verifierEntry.ten, mucDich: 'request' as const } : other.serverRegistry.lookup(fp, at)) };
    const untrusted = await resolveOk(ow, (await newSession(await other.newVerifier({ trustRegistry: self }))).qr);
    assert.equal(untrusted.verifier.trusted, false);
    assert.deepEqual(await ow.wallet.presentations.decline(untrusted), { ok: true, notified: false });
    assert.equal(count('/oid4vp/response/'), before);
  });
});

describe('LG-10: "check again" reads a fresh status list', () => {
  test('revoked after the wallet read the list: a plain refresh still says valid (15-minute cache), a fresh one says revoked at once', async () => {
    const world = await createWorld(listener);
    const w = world.newWallet();
    const credentialId = await world.issueTo(w);
    assert.equal((await w.wallet.credentials.refreshStatus(credentialId)).ok, true);
    await world.statusService.setStatus('truong-mau', 1, world.issued[0]!.statusIdx, 'revoked');
    world.clock.advance(5);
    const cached = await w.wallet.credentials.refreshStatus(credentialId);
    assert.deepEqual([cached.ok, cached.ok && cached.status], [true, 'valid'], 'the held list, as before');
    const fresh = await w.wallet.credentials.refreshStatus(credentialId, { fresh: true });
    assert.deepEqual([fresh.ok, fresh.ok && fresh.status], [true, 'revoked']);
    const after = await w.wallet.credentials.refreshStatus(credentialId);
    assert.deepEqual([after.ok, after.ok && after.status], [true, 'revoked'], 'the fresh list replaced the held one');
  });
});

describe('security re-review fixes (04/12/2026)', () => {
  test('F6: only the app\'s own NotSentError is "not sent"; no error code is (a followed redirect fails "refused" after the body was read)', async () => {
    const { notSentFailure } = await import('../dist/wallet/fetch.js');
    const code = (c: string) => Object.assign(new Error(c), { code: c });
    const nodeFailure = (cause: unknown) => Object.assign(new TypeError('fetch failed'), { cause });
    assert.equal(notSentFailure(new NotSentError()), true);
    for (const e of [nodeFailure(code('ECONNREFUSED')), nodeFailure(code('ENOTFOUND')), nodeFailure(new AggregateError([code('ECONNREFUSED')])), code('ECONNREFUSED'), { code: 'ECONNREFUSED' }, new TypeError('Failed to fetch'), 'offline']) {
      assert.equal(notSentFailure(e), false, JSON.stringify(String(e)));
    }
  });

  test('F6 end to end: a verifier that reads the body and redirects to a refused port, with a fetch that follows redirects: pinned, never "not sent"', async () => {
    const world = await createWorld(listener);
    const verifier = await world.newVerifier();
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method === 'POST' && url.includes('/oid4vp/response/')) {
        await send(); // the verifier has the body; the redirect's target refuses
        throw Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) });
      }
      return send();
    }));
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    assert.deepEqual(await w.wallet.presentations.submit(await resolveOk(w, session.qr), { credentialId, claimSetIndex: 1 }), { ok: false, code: 'NETWORK_ERROR' });
    const again = await w.wallet.presentations.resolve(session.qr);
    assert.ok(!again.ok || again.request.pinned !== null, 'never offered as a fresh request');
  });

  test('F2: a resend of a lost credential request answered 503 is kept and sent again; one credential in all', async () => {
    const world = await createWorld(listener);
    let step = 0;
    const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
      if (init?.method !== 'POST' || !url.endsWith('/credential')) return send();
      step++;
      if (step === 1) {
        await send();
        throw new TypeError('socket hang up');
      }
      if (step === 2) return { status: 503, headers: new Headers({ 'content-type': 'application/json' }), text: async () => '{"error":"temporarily_unavailable"}' };
      return send();
    }));
    const created = await world.offer();
    const resolved = await w.wallet.offers.resolve(created.offerUri);
    assert.ok(resolved.ok);
    assert.equal((await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode })).ok, false);
    const second = await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode });
    assert.deepEqual([second.ok, !second.ok && second.retryable], [false, true]);
    assert.equal(w.secrets.size, 1, 'the key is still kept');
    assert.equal((await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode })).ok, true);
    assert.deepEqual([world.issued.length, w.rows.size, w.secrets.size], [1, 1, 1]);
  });
});

test('F5: a key kept for an unanswered credential request is deleted once its token has ended, at the next resolve, without accept or discard', async () => {
  const world = await createWorld(listener);
  const w = world.newWallet('noble', fetchWith(async (url, init, send) => {
    if (init?.method === 'POST' && url.endsWith('/credential')) {
      await send();
      throw new TypeError('socket hang up');
    }
    return send();
  }));
  const created = await world.offer();
  const resolved = await w.wallet.offers.resolve(created.offerUri);
  assert.ok(resolved.ok);
  assert.equal((await w.wallet.offers.accept(resolved.offer, { txCode: created.txCode })).ok, false);
  assert.equal(w.secrets.size, 1);
  await w.wallet.offers.resolve((await world.offer()).offerUri);
  assert.equal(w.secrets.size, 1, 'still kept while the token lives');
  world.clock.advance(301);
  await w.wallet.offers.resolve((await world.offer()).offerUri);
  assert.equal(w.secrets.size, 0);
});
