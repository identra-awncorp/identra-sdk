// The DID trust path (ADR-0020) in the wallet over REAL HTTP (127.0.0.1:47646): a DID issuer of the
// SDK (truong-did, DID signer, DID-signed status lists) received through the wallet's real
// OpenID4VCI flow, the receipt rule of `identra_issuer_did`, "not checked yet" versus refused, the
// stored record and its views, re-checks, and a presentation to the SDK verifier. The CertNet gateway
// is a FAKE (helpers/world.ts fakeGateway); keys are generated at run time.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  base64Decode, base64UrlDecode, base64UrlEncode, createCertNetDidResolver, createMappedFetch, createCertNetTrustRegistry, decodeCredentialUnverified, issueDiploma, signJws, utf8Decode, utf8Encode, VCT,
  type EcPublicJwk, type HttpFetch, type Signer,
} from '@identra/sdk-core';
import { webCryptoHasher, webCryptoRandom } from '@identra/sdk-core/webcrypto';
import {
  buildCatalogue, createInMemorySecretStorage, createSoftwareKeyStore, MAX_DID_LENGTH, MAX_PRESENTATION_PINS, MAX_PRESENTATION_SENDS, type ResolvedPresentation, type WalletKeyStore,
} from '@identra/sdk-app';
import { matchesDeclaredIssuer, onlyListsUnavailable } from '../dist/wallet/issuance.js';
import { askingOnce, didIssuerNameOf } from '../dist/wallet/credentials.js';
import { createWorld, DID, DID_ISS, DIPLOMA, fakeGateway, ISS, leafSigner, newDidSigner, newSession, nodeHttpFetch, ORIGIN, startListener, type Handler, type Listener, type World } from './helpers/world.js';

let listener: Listener;
before(async () => (listener = await startListener(47646)));
after(() => listener.close());

type TestWallet = ReturnType<World['newWallet']>;
const OTHER_DID = 'did:certnet:local:khacdid0002';
/** The name the fake gateway's trust registry gives the DID issuer (helpers/world.ts). */
const NAME = 'Trường DID Mẫu (TEST)';

async function resolved(world: World, w: TestWallet) {
  const created = await world.offer();
  const r = await w.wallet.offers.resolve(created.offerUri);
  assert.equal(r.ok, true, JSON.stringify(r));
  return { ...created, offer: (r as Extract<typeof r, { ok: true }>).offer };
}

/** Rewrites the credential issuer metadata the world serves for issuer `name`. */
function patchMetadata(name: string, patch: (m: Record<string, unknown>) => void) {
  const key = `GET /.well-known/openid-credential-issuer/issuers/${name}`;
  const inner = listener.routes.get(key)!;
  const patched: Handler = async (req) => {
    const r = await inner(req);
    const m = JSON.parse(r.body) as Record<string, unknown>;
    patch(m);
    return { ...r, body: JSON.stringify(m) };
  };
  listener.routes.set(key, patched);
}

/** A wallet whose trust registry recognises every DID: for tests of the rules that come after the recognition asked at resolve (LG-02). */
const recognisingAll = (world: World) => world.newDidWallet({ dpki: { ...world.gateway.dpki(world.clock), trustRegistry: { lookupIssuer: async () => ({ trusted: true as const, displayName: null }) } } });

/**
 * A DID wallet whose trust registry answers "recognised" to the two questions asked before the code
 * is spent (resolve and right before the PIN, LG-02), and asks the world's gateway afterwards: for
 * tests of what happens at receipt.
 */
function recognisedUntilPin(world: World) {
  const real = world.gateway.dpki(world.clock);
  let asked = 0;
  return world.newDidWallet({ dpki: { ...real, trustRegistry: { lookupIssuer: (d, v, a) => (++asked <= 2 ? Promise.resolve({ trusted: true as const, displayName: null }) : real.trustRegistry.lookupIssuer(d, v, a)) } } });
}

const codeAt = (checks: { id: string; code: string | null }[] | undefined, id: string) => checks?.find((c) => c.id === id)?.code;

/** The verifier's "could not reach CertNet" answer (sdk-server ISSUER_REGISTRY_UNAVAILABLE). */
const REGISTRY_DOWN = { status: 503, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ error: 'issuer_registry_unavailable', error_description: 'x' }) };
const UNAVAILABLE = { ok: false, code: 'DID_RESOLUTION_UNAVAILABLE', delivered: true };
/** A response endpoint that answers every POST with REGISTRY_DOWN (set it after newVerifier mounted the routes); the bodies it received. */
function answerRegistryDown(): string[] {
  const posts: string[] = [];
  listener.routes.set('POST /oid4vp/response/*', async (req) => (posts.push(req.body), REGISTRY_DOWN));
  return posts;
}
async function resolvedRequest(w: TestWallet, verifier: Awaited<ReturnType<World['newVerifier']>>) {
  const r = await w.wallet.presentations.resolve((await newSession(verifier)).qr);
  assert.ok(r.ok, JSON.stringify(r));
  return r.request;
}

describe('receiving from a DID issuer', () => {
  test('end to end: received, stored with its trust path and DID, shown with its trust registry name beside the DID, re-checked, catalogued by URL, presented, removed', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const { offer, txCode } = await resolved(world, w);
    assert.equal(offer.issuerUri, DID_ISS);
    const accepted = await w.wallet.offers.accept(offer, { txCode });
    assert.deepEqual({ ...accepted, credentialId: 'x' }, { ok: true, credentialId: 'x', vct: VCT.diploma, issuerName: null, issuerDid: DID, issuerDisplayName: NAME, status: 'valid' });
    if (!accepted.ok) return;
    const row = [...w.rows.values()][0]!;
    assert.equal(JSON.stringify(row).includes(NAME), false, 'the name is never stored');
    assert.deepEqual([row.issuer, row.issuer_did, row.status_cache], [DID_ISS, DID, 'valid']);
    assert.equal(decodeCredentialUnverified(await w.vault.open(row.id)).payload['iss'], DID);
    // The gateway was reached only through the resolver and the trust registry.
    assert.ok(world.gateway.state.calls.length > 0);
    assert.ok(world.gateway.state.calls.every((u) => u.startsWith(`${world.gateway.base}/v1/dids/`) || u.startsWith(`${world.gateway.base}/v1/trust-registry/issuers/`)));
    assert.equal(listener.requests.some((r) => r.includes('/v1/')), false);

    const [summary] = await w.wallet.credentials.list();
    assert.deepEqual({ ...summary, statusCheckedAt: null, createdAt: null }, {
      id: accepted.credentialId, vct: VCT.diploma, issuerUri: DID_ISS, trustPath: 'did', issuerDid: DID, status: 'valid', statusCheckedAt: null, createdAt: null,
    });
    const details = await w.wallet.credentials.get(accepted.credentialId);
    assert.ok(details.ok);
    assert.deepEqual([details.credential.trustPath, details.credential.issuerDid, details.credential.issuerName, details.credential.issuerDisplayName], ['did', DID, null, NAME]);
    const refreshed = await w.wallet.credentials.refreshStatus(accepted.credentialId);
    assert.deepEqual([refreshed.ok, refreshed.ok && refreshed.status, refreshed.ok && refreshed.issuerDisplayName], [true, 'valid', NAME]);
    assert.ok(refreshed.ok && refreshed.checks.some((c) => c.id === 'did_resolution' && c.ok));
    // The backup catalogue names the credential issuer URL, where the credential can be asked for again.
    assert.deepEqual(buildCatalogue(await w.vault.list()), { version: 1, items: [{ vct: VCT.diploma, issuer: DID_ISS }] });

    // Presented to the SDK verifier (X.509-identified, DID path on).
    const verifier = await world.newVerifier({ dpki: true });
    const session = await newSession(verifier);
    const request = await w.wallet.presentations.resolve(session.qr);
    assert.ok(request.ok, JSON.stringify(request));
    assert.deepEqual(request.request.matches.map((m) => [m.credentialId, m.trustPath, m.issuerDid, m.issuerName, m.issuerDisplayName]), [[accepted.credentialId, 'did', DID, null, NAME]]);
    assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId: accepted.credentialId, claimSetIndex: 1 }), { ok: true });
    const done = (await verifier.session(session.id))!;
    assert.equal(done.status, 'verified', JSON.stringify(done.result));
    assert.deepEqual([done.result?.trustPath, done.result?.issuerDid, done.result?.issuerDisplayName, 'issuer' in done.result!], ['did', DID, NAME, false]);

    assert.deepEqual(await w.wallet.credentials.remove(accepted.credentialId), { ok: true });
    assert.deepEqual([w.rows.size, w.secrets.size], [0, 0]);
  });

  test('ISSUER_MISMATCH for every combination the metadata does not declare; nothing is stored and the key is deleted', async () => {
    // A declared DID that CertNet does not recognise (OTHER_DID here) is refused at resolve since LG-02: see below.
    const cases: [string, () => Promise<World>][] = [
      ['metadata names a DID but the credential is X.509', async () => {
        const world = await createWorld(listener);
        patchMetadata('truong-mau', (m) => (m['identra_issuer_did'] = DID));
        return world;
      }],
      ['no DID in the metadata but a DID credential', async () => {
        const world = await createWorld(listener, { did: {} });
        patchMetadata('truong-did', (m) => delete m['identra_issuer_did']);
        return world;
      }],
      ['the DID credential has its status list on another host', () => createWorld(listener, { did: { statusOrigin: 'https://status.truong-did.example.vn' } })],
    ];
    for (const [name, make] of cases) {
      const world = await make();
      const w = recognisingAll(world);
      const { offer, txCode } = await resolved(world, w);
      assert.deepEqual(await w.wallet.offers.accept(offer, { txCode }), { ok: false, code: 'ISSUER_MISMATCH', retryable: false, codeRedeemed: true }, name);
      assert.deepEqual([w.rows.size, w.secrets.size], [0, 0], name);
    }
  });

  test('LG-02: a declared DID that CertNet does not recognise for the type, or a registry without an answer, is refused at resolve: no PIN, no key', async () => {
    const other = await createWorld(listener, { did: {} });
    patchMetadata('truong-did', (m) => (m['identra_issuer_did'] = OTHER_DID));
    const w = other.newDidWallet();
    assert.deepEqual(await w.wallet.offers.resolve((await other.offer()).offerUri), { ok: false, code: 'ISSUER_NOT_TRUSTED' }, 'unknown to the registry');
    for (const recognition of ['rejected', 'unrecognized']) {
      const world = await createWorld(listener, { did: {} });
      world.gateway.state.recognition = recognition;
      assert.deepEqual(await world.newDidWallet().wallet.offers.resolve((await world.offer()).offerUri), { ok: false, code: 'ISSUER_NOT_TRUSTED' }, recognition);
    }
    const down = await createWorld(listener, { did: {} });
    down.gateway.state.tirDown = true;
    const dw = down.newDidWallet();
    assert.deepEqual(await dw.wallet.offers.resolve((await down.offer()).offerUri), { ok: false, code: 'TRUST_LIST_UNAVAILABLE' }, 'registry down');
    down.gateway.state.tirDown = false;
    assert.equal((await dw.wallet.offers.resolve((await down.offer()).offerUri)).ok, true, 'back: the same kind of offer resolves');
    assert.equal(listener.requests.some((r) => r.includes('/token')), false, 'no PIN spent');
    assert.equal(w.secrets.size + dw.secrets.size, 0, 'no key');
  });

  test('the receipt rule is applied to the decoded credential before verification: nothing is fetched for a credential refused anyway', async () => {
    const cases: [string, () => Promise<World>][] = [
      ['status list on another host', () => createWorld(listener, { did: { statusOrigin: 'https://tracker.example.net' } })],
      ['no DID declared, a DID credential', async () => {
        const world = await createWorld(listener, { did: {} });
        patchMetadata('truong-did', (m) => delete m['identra_issuer_did']);
        return world;
      }],
    ];
    for (const [name, make] of cases) {
      const world = await make();
      const w = world.newDidWallet();
      const { offer, txCode } = await resolved(world, w);
      assert.deepEqual(await w.wallet.offers.accept(offer, { txCode }), { ok: false, code: 'ISSUER_MISMATCH', retryable: false, codeRedeemed: true }, name);
      // Only the recognition asked at resolve (LG-02): no DID resolution, no status list.
      assert.deepEqual(world.gateway.state.calls.filter((u) => !u.includes('/v1/trust-registry/issuers/')), [], `${name}: no gateway request but the trust registry at resolve`);
      assert.equal(listener.requests.some((r) => r.includes('/status/')), false, `${name}: no status list request`);
      assert.deepEqual([w.rows.size, w.secrets.size], [0, 0], name);
    }
  });

  test('the receipt rule itself, including the parts that the checks before it mask end to end', () => {
    const statusUri = `${DID_ISS}/status/1`;
    const didDeclared = { issuerUri: DID_ISS, issuerDid: DID };
    assert.equal(matchesDeclaredIssuer({ trustPath: 'did', iss: DID, statusUri }, didDeclared), true);
    assert.equal(matchesDeclaredIssuer({ iss: DID, statusUri }, didDeclared), true, 'before verification');
    assert.equal(matchesDeclaredIssuer({ trustPath: 'x509', iss: DID, statusUri }, didDeclared), false, 'the X.509 path with the declared DID as iss');
    for (const iss of [OTHER_DID, DID_ISS, `${DID}#key-1`, undefined]) assert.equal(matchesDeclaredIssuer({ trustPath: 'did', iss, statusUri }, didDeclared), false, String(iss));
    for (const uri of ['https://status.truong-did.example.vn/issuers/truong-did/status/1', `${DID_ISS}/status/0`, `${DID_ISS}x/status/1`, `${DID_ISS}/status/1?x`, undefined]) {
      assert.equal(matchesDeclaredIssuer({ trustPath: 'did', iss: DID, statusUri: uri }, didDeclared), false, String(uri));
      assert.equal(matchesDeclaredIssuer({ iss: DID, statusUri: uri }, didDeclared), false, `before verification: ${String(uri)}`);
    }
    const x509Declared = { issuerUri: ISS, issuerDid: null };
    assert.equal(matchesDeclaredIssuer({ trustPath: 'x509', iss: ISS, statusUri: `${ISS}/status/1` }, x509Declared), true);
    assert.equal(matchesDeclaredIssuer({ iss: ISS, statusUri: undefined }, x509Declared), true, 'before verification');
    assert.equal(matchesDeclaredIssuer({ trustPath: 'did', iss: ISS, statusUri: `${ISS}/status/1` }, x509Declared), false, 'the DID path with the issuer URL as iss');
    assert.equal(matchesDeclaredIssuer({ iss: DID, statusUri: undefined }, x509Declared), false);

    // A DID credential whose only failure is its status list: "not checked yet" only with a status URI of the DID-path form.
    const checks = [{ id: 'signature', ok: true, code: null }, { id: 'status', ok: false, code: 'STATUS_UNAVAILABLE' }] as never;
    const listsDown = (uri: string) => onlyListsUnavailable({ checks, credential: { trustPath: 'did', vct: 'x', iss: DID, iat: 0, issuerDid: DID, issuerDisplayName: null, issuer: null, status: { idx: 1, uri } } });
    assert.equal(listsDown(statusUri), true);
    for (const uri of [`${DID}/status/1`, 'https://localhost/issuers/truong-did/status/1', 'https://127.0.0.1/s/status/1', `${DID_ISS}/status/0`]) assert.equal(listsDown(uri), false, uri);
  });

  test('identra_issuer_did longer than MAX_DID_LENGTH is OFFER_INVALID; with dpki.network, a DID of another network is TRUST_PATH_UNSUPPORTED at resolve', async () => {
    const prefix = 'did:certnet:local:';
    const ofLength = (n: number) => prefix + 'a'.repeat(n - prefix.length);
    assert.equal(MAX_DID_LENGTH, 128);
    const longest = await createWorld(listener, { did: {} });
    patchMetadata('truong-did', (m) => (m['identra_issuer_did'] = ofLength(MAX_DID_LENGTH)));
    assert.equal((await resolved(longest, recognisingAll(longest))).offer.issuerDid, ofLength(MAX_DID_LENGTH));
    for (const did of [ofLength(MAX_DID_LENGTH + 1), `did:certnet:mainnet:${'A'.repeat(20_000)}`]) {
      const world = await createWorld(listener, { did: {} });
      patchMetadata('truong-did', (m) => (m['identra_issuer_did'] = did));
      for (const w of [world.newDidWallet(), world.newWallet()]) {
        assert.deepEqual(await w.wallet.offers.resolve((await world.offer()).offerUri), { ok: false, code: 'OFFER_INVALID' }, `${did.length} characters`);
      }
      assert.equal(listener.requests.some((r) => r.includes('/token')), false);
    }

    const world = await createWorld(listener, { did: {} }); // DID is of the network local
    const onNetwork = (network: string) => world.newDidWallet({ dpki: { ...world.gateway.dpki(world.clock), network: network as 'local' } });
    assert.equal((await resolved(world, onNetwork('local'))).offer.issuerDid, DID);
    assert.equal((await resolved(world, world.newDidWallet())).offer.issuerDid, DID, 'no network given: as before');
    for (const network of ['testnet', 'mainnet']) {
      const w = onNetwork(network);
      assert.deepEqual(await w.wallet.offers.resolve((await world.offer()).offerUri), { ok: false, code: 'TRUST_PATH_UNSUPPORTED' }, network);
      assert.equal(w.secrets.size, 0);
    }
    assert.equal(listener.requests.some((r) => r.includes('/token')), false, 'no PIN spent');
    assert.equal(world.gateway.state.calls.length, 2, 'only the recognition of the two resolves that passed (LG-02); none for another network');
    assert.ok(world.gateway.state.calls.every((u) => u.includes('/v1/trust-registry/issuers/')));
    assert.throws(() => onNetwork('devnet'), TypeError);
  });

  test('a malformed identra_issuer_did makes the offer invalid before anything is spent, with or without dpki', async () => {
    for (const bad of ['did:web:truong.example.vn', 'did:certnet:local:', 'did:certnet:other:abc', `${DID}#key-1`, 42, null, '']) {
      const world = await createWorld(listener, { did: {} });
      patchMetadata('truong-did', (m) => (m['identra_issuer_did'] = bad));
      for (const w of [world.newDidWallet(), world.newWallet()]) {
        const created = await world.offer();
        assert.deepEqual(await w.wallet.offers.resolve(created.offerUri), { ok: false, code: 'OFFER_INVALID' }, String(bad));
      }
      assert.equal(listener.requests.some((r) => r.includes('/token')), false);
    }
  });

  test('resolve says which path the issuer declared: its DID after one trust registry request (LG-02), no DID resolution; null for an X.509 issuer', async () => {
    const world = await createWorld(listener, { did: {} });
    const { offer } = await resolved(world, world.newDidWallet());
    assert.equal(offer.issuerDid, DID);
    assert.equal(world.gateway.state.calls.length, 1);
    assert.ok(world.gateway.state.calls[0]!.startsWith(`${world.gateway.base}/v1/trust-registry/issuers/`));
    const x509 = await createWorld(listener);
    assert.equal((await resolved(x509, x509.newWallet())).offer.issuerDid, null);
    assert.equal((await resolved(x509, x509.newDidWallet())).offer.issuerDid, null);
  });

  test('without dpki: an offer of a DID issuer is TRUST_PATH_UNSUPPORTED at resolve, before any PIN or key; a DID credential is never accepted', async () => {
    const world = await createWorld(listener, { did: {} });
    const plain = world.newWallet();
    assert.deepEqual(await plain.wallet.offers.resolve((await world.offer()).offerUri), { ok: false, code: 'TRUST_PATH_UNSUPPORTED' });
    assert.equal(listener.requests.some((r) => r.includes('/token')), false);
    assert.equal(plain.secrets.size, 0);
    patchMetadata('truong-did', (m) => delete m['identra_issuer_did']);
    const { offer, txCode } = await resolved(world, plain);
    const r = await plain.wallet.offers.accept(offer, { txCode });
    // Refused by the receipt rule on the decoded payload, before verification (as with dpki).
    assert.deepEqual([r.ok, !r.ok && r.code, !r.ok && r.checks], [false, 'ISSUER_MISMATCH', undefined]);
    assert.deepEqual([plain.rows.size, plain.secrets.size], [0, 0]);
    assert.deepEqual(world.gateway.state.calls, []);
  });
});

test('didIssuerNameOf: the wallet gives a name only with its own sight of a passing issuer_trust check (defence in depth, whatever core puts in the credential)', () => {
  const credential = { trustPath: 'did' as const, vct: VCT.diploma, iss: DID, iat: 0, issuerDid: DID, issuerDisplayName: NAME, issuer: null };
  const trust = (ok: boolean, code: string | null) => [{ id: 'did_resolution', ok: true, code: null }, { id: 'issuer_trust', ok, code }] as never;
  assert.equal(didIssuerNameOf({ ok: true, checks: trust(true, null), credential }), NAME);
  for (const code of ['ISSUER_NOT_TRUSTED', 'TRUST_LIST_UNAVAILABLE', 'SKIPPED']) assert.equal(didIssuerNameOf({ ok: false, checks: trust(false, code), credential }), null, code);
  assert.equal(didIssuerNameOf({ ok: false, checks: [{ id: 'did_resolution', ok: true, code: null }] as never, credential }), null, 'no issuer_trust check');
  assert.equal(didIssuerNameOf({ ok: false, checks: trust(true, null) }), null, 'no credential');
});

describe('not checked yet versus refused', () => {
  test('DID unresolvable at receipt: nothing stored, retryable NETWORK_ERROR; the next accept verifies the same credential without asking the issuer again', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = recognisedUntilPin(world);
    const { offer, txCode } = await resolved(world, w);
    world.gateway.state.down = true;
    const first = await w.wallet.offers.accept(offer, { txCode });
    assert.deepEqual({ ...first, checks: undefined }, { ok: false, code: 'NETWORK_ERROR', retryable: true, codeRedeemed: true, checks: undefined });
    assert.equal(!first.ok && codeAt(first.checks, 'did_resolution'), 'DID_RESOLUTION_UNAVAILABLE');
    assert.deepEqual([w.rows.size, w.secrets.size], [0, 1], 'not stored; its key is kept for the retry');
    const again = await w.wallet.offers.accept(offer);
    assert.equal(!again.ok && again.code, 'NETWORK_ERROR', 'still down');
    world.gateway.state.down = false;
    const credentialRequests = listener.requests.filter((r) => r === 'POST /issuers/truong-did/credential').length;
    const ok = await w.wallet.offers.accept(offer);
    assert.deepEqual({ ...ok, credentialId: 'x' }, { ok: true, credentialId: 'x', vct: VCT.diploma, issuerName: null, issuerDid: DID, issuerDisplayName: NAME, status: 'valid' });
    assert.equal(listener.requests.filter((r) => r === 'POST /issuers/truong-did/credential').length, credentialRequests, 'no second credential request');
    assert.deepEqual([w.rows.size, w.secrets.size], [1, 1]);

    // Abandoned while down: discard deletes the kept key.
    const w2 = recognisedUntilPin(world);
    const second = await resolved(world, w2);
    world.gateway.state.down = true;
    assert.equal((await w2.wallet.offers.accept(second.offer, { txCode: second.txCode })).ok, false);
    assert.equal(w2.secrets.size, 1);
    await w2.wallet.offers.discard(second.offer);
    assert.deepEqual([w2.rows.size, w2.secrets.size], [0, 0]);
  });

  test('the verifier cannot reach the gateway: submit is DID_RESOLUTION_UNAVAILABLE, the request stays usable, and the same request verifies once it is back', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const session = await newSession(verifier);
    const request = await w.wallet.presentations.resolve(session.qr);
    assert.ok(request.ok);
    world.gateway.state.down = true;
    const seen = listener.log.length;
    for (let i = 0; i < 2; i++) {
      assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'DID_RESOLUTION_UNAVAILABLE', delivered: true });
    }
    assert.deepEqual(listener.log.slice(seen).filter((l) => l.path.startsWith('/oid4vp/response/')).map((l) => l.status), [503, 503]);
    assert.equal((await verifier.session(session.id))?.status, 'request_retrieved');
    world.gateway.state.down = false;
    assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId, claimSetIndex: 1 }), { ok: true });
    assert.equal((await verifier.session(session.id))?.status, 'verified');
    assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_INVALID' }, 'answered: forgotten');
  });

  test('only a 503 with issuer_registry_unavailable is that failure: other answers stay VERIFIER_ERROR; after a 5xx the same response is sent again (LG-16), after a 4xx the request is forgotten', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const json = (error: string) => JSON.stringify({ error, error_description: 'x' });
    for (const [status, body] of [[503, json('temporarily_unavailable')], [503, ''], [503, 'issuer_registry_unavailable'], [500, json('issuer_registry_unavailable')], [400, json('issuer_registry_unavailable')]] as const) {
      const posts: string[] = [];
      listener.routes.set('POST /oid4vp/response/*', async (req) => (posts.push(req.body), { status, headers: { 'Content-Type': 'application/json' }, body }));
      const request = await w.wallet.presentations.resolve((await newSession(verifier)).qr);
      assert.ok(request.ok);
      assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'VERIFIER_ERROR' }, `${status} ${body}`);
      assert.deepEqual(await w.wallet.presentations.submit(request.request, { credentialId, claimSetIndex: 1 }), { ok: false, code: status >= 500 ? 'VERIFIER_ERROR' : 'REQUEST_INVALID' }, `${status} ${body}`);
      assert.equal(posts.length, status >= 500 ? 2 : 1, `${status} ${body}`);
      assert.equal(new Set(posts).size, 1, `${status} ${body}: the very same response`);
    }
  });

  test('DID unresolvable for a credential the metadata did not announce: refused at once, nothing kept', async () => {
    const world = await createWorld(listener, { did: {} });
    patchMetadata('truong-did', (m) => delete m['identra_issuer_did']);
    const w = world.newDidWallet();
    const { offer, txCode } = await resolved(world, w);
    world.gateway.state.down = true;
    assert.deepEqual(await w.wallet.offers.accept(offer, { txCode }), { ok: false, code: 'ISSUER_MISMATCH', retryable: false, codeRedeemed: true });
    assert.deepEqual([w.rows.size, w.secrets.size], [0, 0]);
  });

  test('trust registry down at receipt: stored as not checked yet, then valid on a later re-check; rejected or unrecognized later: not valid; gateway down later: unknown. The name only with a passing recognition check, never kept from an earlier one', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = recognisedUntilPin(world);
    const nameNow = async (id: string) => {
      const d = await w.wallet.credentials.get(id);
      assert.ok(d.ok);
      return d.credential.issuerDisplayName;
    };
    const { offer, txCode } = await resolved(world, w);
    world.gateway.state.tirDown = true;
    const accepted = await w.wallet.offers.accept(offer, { txCode });
    assert.deepEqual({ ...accepted, credentialId: 'x' }, { ok: true, credentialId: 'x', vct: VCT.diploma, issuerName: null, issuerDid: DID, issuerDisplayName: null, status: 'unknown' });
    if (!accepted.ok) return;
    const id = accepted.credentialId;
    assert.equal([...w.rows.values()][0]!.status_cache, 'unavailable');
    const still = await w.wallet.credentials.refreshStatus(id);
    assert.deepEqual([still.ok && still.status, still.ok && codeAt(still.checks, 'issuer_trust'), still.ok && still.issuerDisplayName], ['unknown', 'TRUST_LIST_UNAVAILABLE', null]);
    assert.equal(await nameNow(id), null, 'registry unreachable: the DID alone');
    world.gateway.state.tirDown = false;
    const valid = await w.wallet.credentials.refreshStatus(id);
    assert.deepEqual([valid.ok && valid.status, valid.ok && valid.issuerDisplayName], ['valid', NAME]);
    assert.equal(await nameNow(id), NAME);

    world.gateway.state.down = true;
    world.clock.advance(61); // past the resolver's cache of the DID document
    const down = await w.wallet.credentials.refreshStatus(id);
    assert.deepEqual([down.ok && down.status, down.ok && codeAt(down.checks, 'did_resolution'), down.ok && down.issuerDisplayName], ['unknown', 'DID_RESOLUTION_UNAVAILABLE', null]);
    assert.equal(await nameNow(id), null, 'CertNet unreachable after a successful check: the last name is not shown');
    world.gateway.state.down = false;

    for (const recognition of ['rejected', 'unrecognized']) {
      world.gateway.state.recognition = recognition;
      const refused = await w.wallet.credentials.refreshStatus(id);
      assert.deepEqual([refused.ok && refused.status, refused.ok && codeAt(refused.checks, 'issuer_trust'), refused.ok && refused.issuerDisplayName], ['invalid', 'ISSUER_NOT_TRUSTED', null], recognition);
      assert.equal((await w.wallet.credentials.list())[0]!.status, 'invalid', recognition);
      assert.equal(await nameNow(id), null, recognition);
    }
  });

  test('a stored DID credential re-checked in a wallet without dpki is unknown (nothing checked); with dpki a definitive DID failure stays invalid', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const id = await world.issueTo(w);
    // The same key store and vault, the DID path switched off.
    const off = world.newWallet('noble', undefined, world.clock, { keyStore: w.keyStore, vault: w.vault });
    const unchecked = await off.wallet.credentials.refreshStatus(id);
    assert.deepEqual([unchecked.ok && unchecked.status, unchecked.ok && codeAt(unchecked.checks, 'did_resolution'), unchecked.ok && unchecked.issuerDisplayName], ['unknown', 'DID_RESOLUTION_FAILED', null]);
    assert.equal(w.rows.get(id)!.status_cache, 'unavailable');
    const calls = world.gateway.state.calls.length;
    const details = await off.wallet.credentials.get(id);
    assert.deepEqual([details.ok, details.ok && details.credential.issuerDid, details.ok && details.credential.issuerDisplayName], [true, DID, null]);
    assert.equal(world.gateway.state.calls.length, calls, 'no gateway request without dpki');
    // A gateway that does not know the DID (404): definitive, so invalid.
    const unknownDid = world.newWallet('noble', undefined, world.clock, { keyStore: w.keyStore, vault: w.vault, dpki: fakeGateway().dpki(world.clock) });
    const failed = await unknownDid.wallet.credentials.refreshStatus(id);
    assert.deepEqual([failed.ok && failed.status, failed.ok && codeAt(failed.checks, 'did_resolution')], ['invalid', 'DID_RESOLUTION_FAILED']);
  });

  test('issuer rejected or unrecognized by the trust registry at receipt (recognised at resolve and right before the PIN): refused as invalid, not retryable', async () => {
    for (const recognition of ['rejected', 'unrecognized']) {
      const world = await createWorld(listener, { did: {} });
      // Recognised for the two questions before the code is spent, withdrawn by the time the credential arrives.
      const w = recognisedUntilPin(world);
      const { offer, txCode } = await resolved(world, w);
      world.gateway.state.recognition = recognition;
      const r = await w.wallet.offers.accept(offer, { txCode });
      assert.deepEqual([r.ok, !r.ok && r.code, !r.ok && r.retryable, !r.ok && codeAt(r.checks, 'issuer_trust')], [false, 'CREDENTIAL_INVALID', false, 'ISSUER_NOT_TRUSTED'], recognition);
      assert.deepEqual([w.rows.size, w.secrets.size], [0, 0], recognition);
    }
  });

  test('LG-02 (re-walk D2): recognition withdrawn between the scan and pressing accept: ISSUER_NOT_TRUSTED before the PIN is sent; CertNet silent then: TRUST_LIST_UNAVAILABLE, retryable', async () => {
    for (const recognition of ['rejected', 'unrecognized']) {
      const world = await createWorld(listener, { did: {} });
      const w = world.newDidWallet();
      const { offer, txCode } = await resolved(world, w);
      world.gateway.state.recognition = recognition;
      const before = listener.requests.filter((r) => r.includes('/token')).length;
      assert.deepEqual(await w.wallet.offers.accept(offer, { txCode }), { ok: false, code: 'ISSUER_NOT_TRUSTED', retryable: false, codeRedeemed: false }, recognition);
      assert.equal(listener.requests.filter((r) => r.includes('/token')).length, before, `${recognition}: the PIN was not sent`);
      assert.equal(world.issued.length, 0);
    }
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const { offer, txCode } = await resolved(world, w);
    world.gateway.state.tirDown = true;
    assert.deepEqual(await w.wallet.offers.accept(offer, { txCode }), { ok: false, code: 'TRUST_LIST_UNAVAILABLE', retryable: true, codeRedeemed: false });
    world.gateway.state.tirDown = false;
    assert.equal((await w.wallet.offers.accept(offer, { txCode })).ok, true, 'back: the same offer completes');
  });
});

describe('the verifier says it could not reach CertNet (503 issuer_registry_unavailable)', () => {
  test('an X.509 credential: VERIFIER_ERROR and the request is forgotten, in a wallet with or without dpki; a second submit sends nothing', async () => {
    const world = await createWorld(listener);
    for (const w of [world.newWallet(), world.newDidWallet()]) {
      const credentialId = await world.issueTo(w);
      const verifier = await world.newVerifier({ dpki: true });
      const posts = answerRegistryDown();
      const request = await resolvedRequest(w, verifier);
      assert.equal(request.matches[0]!.trustPath, 'x509');
      assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'VERIFIER_ERROR' });
      assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 0 }), { ok: false, code: 'REQUEST_INVALID' });
      assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_INVALID' });
      assert.equal(posts.length, 1);
    }
  });

  test('a DID credential in a wallet without dpki: VERIFIER_ERROR, never DID_RESOLUTION_UNAVAILABLE; the same response is sent again at most MAX_PRESENTATION_SENDS times in all', async () => {
    const world = await createWorld(listener, { did: {} });
    const holder = world.newDidWallet();
    const credentialId = await world.issueTo(holder);
    const off = world.newWallet('noble', undefined, world.clock, { keyStore: holder.keyStore, vault: holder.vault });
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const request = await resolvedRequest(off, verifier);
    assert.equal(request.matches[0]!.trustPath, 'did');
    for (let i = 0; i < MAX_PRESENTATION_SENDS; i++) assert.deepEqual(await off.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'VERIFIER_ERROR' }, `send ${i + 1}`);
    assert.deepEqual(await off.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_INVALID' });
    assert.equal(posts.length, MAX_PRESENTATION_SENDS);
    assert.equal(new Set(posts).size, 1, 'the very same response each time (LG-16)');
  });

  test('a DID credential with dpki: kept with delivered: true and pinned to what was sent; another claim set or credential is refused and sends nothing', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const first = await world.issueTo(w);
    const second = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const sent = { credentialId: first, claimSetIndex: 1 };

    const kept = await resolvedRequest(w, verifier);
    assert.deepEqual(await w.wallet.presentations.submit(kept, sent), UNAVAILABLE);
    assert.deepEqual(await w.wallet.presentations.submit(kept, sent), UNAVAILABLE, 'the same selection is sent again');
    assert.equal(posts.length, 2);

    for (const other of [{ credentialId: first, claimSetIndex: 0 }, { credentialId: second, claimSetIndex: 1 }]) {
      const request = await resolvedRequest(w, verifier);
      assert.deepEqual(await w.wallet.presentations.submit(request, sent), UNAVAILABLE);
      const sentBefore: number = posts.length;
      assert.deepEqual(await w.wallet.presentations.submit(request, other), { ok: false, code: 'REQUEST_INVALID' }, JSON.stringify(other));
      assert.deepEqual(await w.wallet.presentations.submit(request, sent), { ok: false, code: 'REQUEST_INVALID' }, 'forgotten');
      assert.deepEqual(await w.wallet.presentations.decline(request), { ok: false, code: 'REQUEST_INVALID' });
      assert.equal(posts.length, sentBefore, 'nothing sent');
    }
    // Still a programming error to name a choice that was never offered.
    const request = await resolvedRequest(w, verifier);
    assert.deepEqual(await w.wallet.presentations.submit(request, sent), UNAVAILABLE);
    await assert.rejects(w.wallet.presentations.submit(request, { credentialId: first, claimSetIndex: 5 }), TypeError);
  });

  test(`at most MAX_PRESENTATION_SENDS (${MAX_PRESENTATION_SENDS}) sends per request: the last 503 is VERIFIER_ERROR and the request is forgotten`, async () => {
    assert.equal(MAX_PRESENTATION_SENDS, 3);
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const request = await resolvedRequest(w, verifier);
    for (let i = 1; i < MAX_PRESENTATION_SENDS; i++) assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), UNAVAILABLE, `send ${i}`);
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'VERIFIER_ERROR' });
    assert.deepEqual(await w.wallet.presentations.submit(request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_INVALID' });
    assert.equal(posts.length, MAX_PRESENTATION_SENDS);
  });

  test('declined (or submitted again) while the POST is in flight: not put back when the 503 arrives', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const choice = { credentialId, claimSetIndex: 1 };
    for (const touch of ['decline', 'submit'] as const) {
      const request = await resolvedRequest(w, verifier);
      let during: unknown;
      let posts = 0;
      listener.routes.set('POST /oid4vp/response/*', async () => {
        posts++;
        during = touch === 'decline' ? await w.wallet.presentations.decline(request) : await w.wallet.presentations.submit(request, choice);
        return REGISTRY_DOWN;
      });
      assert.deepEqual(await w.wallet.presentations.submit(request, choice), { ok: false, code: 'VERIFIER_ERROR' }, touch);
      assert.deepEqual(during, { ok: false, code: 'REQUEST_INVALID' }, touch);
      assert.deepEqual(await w.wallet.presentations.submit(request, choice), { ok: false, code: 'REQUEST_INVALID' }, `${touch}: not put back`);
      assert.equal(posts, 1, touch);
    }
  });
});

describe('stored records', () => {
  test('a record written before the DID path (no issuer_did, or NULL from the new column) reads as X.509 and still opens', async () => {
    const world = await createWorld(listener);
    const w = world.newWallet();
    const id = await world.issueTo(w);
    const row = w.rows.get(id)!;
    assert.equal('issuer_did' in row, false, 'an X.509 row is written exactly as before');
    for (const old of [{ ...row }, { ...row, issuer_did: null }]) {
      w.rows.set(id, old);
      const [summary] = await w.wallet.credentials.list();
      assert.deepEqual([summary!.issuerUri, summary!.trustPath, summary!.issuerDid], [ISS, 'x509', null]);
      const details = await w.wallet.credentials.get(id);
      assert.deepEqual([details.ok, details.ok && details.credential.issuerName], [true, 'Trường Mẫu (TEST)']);
      assert.equal(details.ok && 'issuerDisplayName' in details.credential, false, 'X.509 details keep their shape');
      const refreshed = await w.wallet.credentials.refreshStatus(id);
      assert.deepEqual([refreshed.ok && refreshed.status, 'issuerDisplayName' in refreshed], ['valid', false], 'X.509 re-check keeps its shape');
    }
  });

  test('the issuer DID is bound to the sealed credential: changing or dropping it makes the row unopenable', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const id = await world.issueTo(w);
    const row = w.rows.get(id)!;
    for (const changed of [{ ...row, issuer_did: OTHER_DID }, { ...row, issuer_did: null }]) {
      w.rows.set(id, changed);
      await assert.rejects(w.vault.open(id), { code: 'UNDECRYPTABLE' });
    }
    w.rows.set(id, row);
    assert.equal(typeof (await w.vault.open(id)), 'string');
    await assert.rejects(w.vault.save({ compact: 'a.b.c~', vct: VCT.diploma, issuer: DID_ISS, issuerDid: 'did:web:x', keyId: 'k' }), TypeError);
  });
});

describe('what the issuer names cost: resolve asks CertNet once per (DID, type), all at once; get can skip it', () => {
  const TIR = '/v1/trust-registry/issuers/';
  const DIDS = '/v1/dids/';
  const count = (calls: string[], route: string) => calls.filter((u) => new URL(u).pathname.startsWith(route)).length;
  const until = async (done: () => boolean) => {
    while (!done()) await new Promise((r) => setTimeout(r, 2));
  };

  /** A diploma of OTHER_DID (a second recognised DID issuer on the world's gateway) saved into `w` with its first row's holder key. */
  async function addOtherIssuerCredential(world: World, w: TestWallet) {
    const signer = await newDidSigner(OTHER_DID);
    world.gateway.register(signer);
    const first = [...w.rows.values()][0]!;
    const cnfJwk = (decodeCredentialUnverified(await w.vault.open(first.id)).payload['cnf'] as { jwk: EcPublicJwk }).jwk;
    const compact = await issueDiploma({
      signer, hasher: webCryptoHasher, random: webCryptoRandom, clock: world.clock, iss: OTHER_DID, cnfJwk, status: { idx: 1, uri: `${DID_ISS}/status/1` }, claims: DIPLOMA,
    });
    return w.vault.save({ compact, vct: VCT.diploma, issuer: DID_ISS, issuerDid: OTHER_DID, keyId: first.key_id });
  }

  /** The same vault and keys behind a fresh DID path (empty resolver cache) whose gateway requests go through `fetch`. */
  const sameVaultOver = (world: World, w: TestWallet, fetch: HttpFetch) => world.newWallet('noble', undefined, world.clock, {
    keyStore: w.keyStore, vault: w.vault,
    dpki: {
      resolver: createCertNetDidResolver({ gatewayUrl: world.gateway.base, network: 'local', fetch, clock: world.clock }),
      trustRegistry: createCertNetTrustRegistry({ gatewayUrl: world.gateway.base, network: 'local', fetch }),
    },
  });

  test('three DID credentials of one issuer and type: one trust registry request and one DID request for the whole resolve, each match still named', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const ids = [await world.issueTo(w), await world.issueTo(w), await world.issueTo(w)];
    const fresh = sameVaultOver(world, w, world.gateway.fetch);
    const verifier = await world.newVerifier();
    const before = world.gateway.state.calls.length;
    const r = await fresh.wallet.presentations.resolve((await newSession(verifier)).qr);
    assert.ok(r.ok, JSON.stringify(r));
    const calls = world.gateway.state.calls.slice(before);
    assert.deepEqual([count(calls, TIR), count(calls, DIDS), calls.length], [1, 1, 2], JSON.stringify(calls));
    assert.deepEqual(r.request.matches.map((m) => [m.credentialId, m.issuerDid, m.issuerName, m.issuerDisplayName]).sort(), ids.map((id) => [id, DID, null, NAME]).sort());
  });

  test('askingOnce: one DID, two types: two trust registry lookups, each type keeps its own answer (recognised for one, not the other)', async () => {
    const OTHER_VCT = 'https://identra.example/vct/chung-chi-khac';
    const asked: string[] = [];
    const inner = {
      resolver: { resolve: async () => { throw new Error('not asked here'); } },
      trustRegistry: {
        lookupIssuer: async (did: string, vct: string) => (asked.push(`${did} ${vct}`), vct === VCT.diploma ? { trusted: true as const, displayName: NAME } : { trusted: false as const, detail: 'not for this type' }),
      },
    };
    const once = askingOnce(inner as unknown as Parameters<typeof askingOnce>[0]);
    const at = new Date();
    const answers = await Promise.all([VCT.diploma, OTHER_VCT, VCT.diploma, OTHER_VCT].map((vct) => once.trustRegistry.lookupIssuer(DID, vct, at)));
    assert.deepEqual(asked.sort(), [`${DID} ${OTHER_VCT}`, `${DID} ${VCT.diploma}`].sort());
    assert.deepEqual(answers.map((a) => (a.trusted ? a.displayName : null)), [NAME, null, NAME, null], 'the name only on the recognised type');
  });

  test('two issuers: their trust registry lookups are in flight at the same time', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const first = await world.issueTo(w);
    const other = await addOtherIssuerCredential(world, w);
    // A registry request is answered only once both are pending (or after 1 s, so a sequential wallet fails instead of hanging).
    let pending = 0;
    let maxPending = 0;
    let release!: () => void;
    const bothPending = new Promise<void>((r) => (release = r));
    const timer = setTimeout(release, 1000);
    const gated: HttpFetch = async (url, init) => {
      if (!new URL(url).pathname.startsWith(TIR)) return world.gateway.fetch(url, init);
      maxPending = Math.max(maxPending, ++pending);
      if (pending === 2) release();
      await bothPending;
      return world.gateway.fetch(url, init);
    };
    const r = await sameVaultOver(world, w, gated).wallet.presentations.resolve((await newSession(await world.newVerifier())).qr);
    clearTimeout(timer);
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(maxPending, 2, 'both lookups pending together');
    assert.deepEqual(r.request.matches.map((m) => [m.credentialId, m.issuerDid, m.issuerDisplayName]).sort(), [[first, DID, NAME], [other, OTHER_DID, NAME]].sort());
  });

  test('a hanging trust registry: three DID credentials of two issuers cost one timeout for the whole resolve; every match is null, not a name', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    await world.issueTo(w);
    await world.issueTo(w);
    await addOtherIssuerCredential(world, w);
    // Registry requests hang until the test lets their timeout pass: every request pending at that moment fails, as requests started together time out together.
    const hanging: (() => void)[] = [];
    const tirCalls: string[] = [];
    const fetch: HttpFetch = (url, init) => {
      if (!new URL(url).pathname.startsWith(TIR)) return world.gateway.fetch(url, init);
      tirCalls.push(url);
      return new Promise((_resolve, reject) => hanging.push(() => reject(new Error(`timed out after ${init?.timeoutMs} ms`))));
    };
    const fresh = sameVaultOver(world, w, fetch);
    const qr = (await newSession(await world.newVerifier())).qr;
    let settled = false;
    const resolving = fresh.wallet.presentations.resolve(qr).finally(() => (settled = true));
    let timeouts = 0;
    for (;;) {
      await until(() => settled || hanging.length > 0);
      if (settled || timeouts === 5) break;
      timeouts++;
      hanging.splice(0).forEach((timeOut) => timeOut());
      await new Promise((r) => setTimeout(r, 20));
    }
    const r = await resolving;
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(timeouts, 1, 'one timeout, not one per credential or per issuer');
    assert.equal(tirCalls.length, 2, 'one per (DID, type)');
    assert.deepEqual(r.request.matches.map((m) => [m.trustPath, 'issuerDisplayName' in m, m.issuerDisplayName]), [['did', true, null], ['did', true, null], ['did', true, null]]);
  });

  test('get with skipIssuerDisplayName: no request of any kind, the claims, and no issuerDisplayName property; the default get is unchanged', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const id = await world.issueTo(w);
    const [gateway, http] = [world.gateway.state.calls.length, listener.requests.length];
    const skipped = await w.wallet.credentials.get(id, { skipIssuerDisplayName: true });
    assert.deepEqual([world.gateway.state.calls.length, listener.requests.length], [gateway, http], 'nothing asked');
    assert.ok(skipped.ok);
    assert.equal('issuerDisplayName' in skipped.credential, false, 'not asked: absent, not null');
    assert.deepEqual([skipped.credential.trustPath, skipped.credential.issuerDid, skipped.credential.issuerName], ['did', DID, null]);

    const full = await w.wallet.credentials.get(id);
    assert.ok(full.ok);
    assert.equal(full.credential.issuerDisplayName, NAME);
    assert.deepEqual(world.gateway.state.calls.slice(gateway).map((u) => new URL(u).pathname.startsWith(TIR)), [true], 'the default asks the trust registry now (the DID document from the cache)');
    const { issuerDisplayName, ...rest } = full.credential;
    void issuerDisplayName;
    assert.deepEqual(skipped.credential, rest, 'the same answer otherwise');
    assert.equal(skipped.credential.claims['ho_ten'], DIPLOMA.ho_ten);
  });

  test('an X.509 credential: skipIssuerDisplayName changes nothing and no gateway is asked either way', async () => {
    const world = await createWorld(listener);
    const w = world.newWallet('noble', undefined, world.clock, { dpki: world.gateway.dpki(world.clock) });
    const id = await world.issueTo(w);
    const calls = world.gateway.state.calls.length;
    const skipped = await w.wallet.credentials.get(id, { skipIssuerDisplayName: true });
    const full = await w.wallet.credentials.get(id);
    assert.deepEqual(skipped, full);
    assert.deepEqual([full.ok && full.credential.issuerName, full.ok && 'issuerDisplayName' in full.credential], ['Trường Mẫu (TEST)', false]);
    assert.equal(world.gateway.state.calls.length, calls);
  });
});

type Verifier = Awaited<ReturnType<World['newVerifier']>>;
const INVALID = { ok: false, code: 'REQUEST_INVALID' };
const VERIFIER_ERROR = { ok: false, code: 'VERIFIER_ERROR' };

/**
 * A verifier's fixed QR whose request URI serves, on every fetch, the request object of a NEW session
 * (new nonce, state and response_uri) signed with the real request certificate; `edit` rewrites the
 * credential query, `signer` signs it as another verifier (client_id of its certificate). What a
 * hostile verifier controls behind a QR it cannot change.
 */
const clientIdOf = async (signer: Signer) => `x509_hash:${base64UrlEncode(await webCryptoHasher.sha256(base64Decode(signer.x5c![0]!)))}`;
async function fixedQr(verifier: Verifier) {
  const clientId = new URLSearchParams((await newSession(verifier)).qr.split('?')[1]).get('client_id')!;
  const served = { fetches: 0, seen: new Set<string>(), edit: null as ((cq: Record<string, unknown[]>) => void) | null, signer: null as Signer | null };
  listener.routes.set('GET /oid4vp/request/fixed', async () => {
    served.fetches++;
    const r = (await verifier.requestObject((await newSession(verifier)).requestId))!;
    const p = JSON.parse(utf8Decode(base64UrlDecode(r.body.split('.')[1]!))) as Record<string, unknown> & { dcql_query: { credentials: Record<string, unknown[]>[] } };
    served.seen.add(JSON.stringify([p['nonce'], p['state'], p['response_uri']]));
    if (!served.edit && !served.signer) return r;
    served.edit?.(p.dcql_query.credentials[0]!);
    if (served.signer) p['client_id'] = await clientIdOf(served.signer);
    return { ...r, body: await signJws({ typ: 'oauth-authz-req+jwt' }, utf8Encode(JSON.stringify(p)), served.signer ?? (await leafSigner('request'))) };
  });
  const qr = `openid4vp://?client_id=${encodeURIComponent(clientId)}&request_uri=${encodeURIComponent(`${ORIGIN}/oid4vp/request/fixed`)}`;
  return { qr, served, clientId };
}

/** A software key store whose signer() reads (where the platform prompts) are counted and can be held. */
function promptingKeyStore() {
  const inner = createSoftwareKeyStore({ secrets: createInMemorySecretStorage(), random: webCryptoRandom });
  const prompts = { count: 0, hold: null as Promise<void> | null };
  const keyStore: WalletKeyStore = {
    create: () => inner.create(),
    delete: (id) => inner.delete(id),
    async signer(id) {
      prompts.count++;
      await prompts.hold;
      return inner.signer(id);
    },
  };
  return { keyStore, prompts };
}

async function resolveQr(w: TestWallet, qr: string): Promise<ResolvedPresentation> {
  const r = await w.wallet.presentations.resolve(qr);
  assert.ok(r.ok, JSON.stringify(r));
  return r.request;
}

describe('a delivered request stays pinned in the wallet, whatever object resolve returns for it (same client_id, same request_uri)', () => {
  test('the re-review scenario: 5 resolves x 3 sends of one QR, every POST answered with the 503: MAX_PRESENTATION_SENDS POSTs, all of the first selection', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr } = await fixedQr(verifier);
    const results: string[] = [];
    for (let round = 0; round < 5; round++) {
      const r = await w.wallet.presentations.resolve(qr);
      for (let i = 0; i < 3; i++) {
        results.push(r.ok ? (await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: round % 2 }) as { code?: string }).code ?? 'ok' : `resolve ${r.code}`);
      }
    }
    assert.deepEqual(results.slice(0, 4), ['DID_RESOLUTION_UNAVAILABLE', 'DID_RESOLUTION_UNAVAILABLE', 'VERIFIER_ERROR', 'resolve REQUEST_INVALID']);
    assert.ok(results.slice(3).every((r) => r === 'resolve REQUEST_INVALID'), results.join());
    assert.equal(posts.length, MAX_PRESENTATION_SENDS);
    assert.equal(new Set(posts.map((b) => b.length)).size, 1, 'the same claims each time');
  });

  test('one send per resolve, alternating claim sets: only the first selection is sent, more or fewer claims are refused', async () => {
    const lengths: number[] = [];
    for (const first of [1, 0]) {
      const world = await createWorld(listener, { did: {} });
      const w = world.newDidWallet();
      const credentialId = await world.issueTo(w);
      const verifier = await world.newVerifier({ dpki: true });
      const posts = answerRegistryDown();
      const { qr } = await fixedQr(verifier);
      const results: unknown[] = [];
      for (let round = 0; round < 6; round++) {
        const r = await w.wallet.presentations.resolve(qr);
        results.push(r.ok ? await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: (first + round) % 2 }) : r);
      }
      assert.deepEqual(results, [UNAVAILABLE, INVALID, UNAVAILABLE, INVALID, VERIFIER_ERROR, INVALID], `first ${first}`);
      assert.equal(posts.length, MAX_PRESENTATION_SENDS);
      assert.equal(new Set(posts.map((b) => b.length)).size, 1);
      lengths.push(posts[0]!.length);
    }
    assert.notEqual(lengths[0], lengths[1], 'the two claim sets are told apart by the POST size');
  });

  test('re-resolved: pinned, with the count carried over; another claim set or credential is refused before any prompt and sends nothing; used up: REQUEST_INVALID without a fetch', async () => {
    const world = await createWorld(listener, { did: {} });
    const { keyStore, prompts } = promptingKeyStore();
    const w = world.newDidWallet({ keyStore });
    const first = await world.issueTo(w);
    const second = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr, served } = await fixedQr(verifier);
    const sent = { credentialId: first, claimSetIndex: 1 };
    const submit = (r: ResolvedPresentation, c: typeof sent) => w.wallet.presentations.submit(r, c);

    const r1 = await resolveQr(w, qr);
    assert.equal(r1.pinned, null);
    assert.deepEqual(await submit(r1, sent), UNAVAILABLE);
    const r2 = await resolveQr(w, qr);
    assert.deepEqual(r2.pinned, { ...sent, sends: 1 });
    assert.ok(Date.parse(r2.expiresAt) > world.clock.now().getTime());
    for (const other of [{ credentialId: first, claimSetIndex: 0 }, { credentialId: second, claimSetIndex: 1 }]) {
      const r = await resolveQr(w, qr);
      assert.deepEqual(r.pinned, { ...sent, sends: 1 });
      const before = prompts.count;
      assert.deepEqual(await submit(r, other), INVALID, JSON.stringify(other));
      assert.equal(prompts.count, before, 'refused before the prompt');
      assert.deepEqual(await submit(r, sent), INVALID, 'that object is forgotten');
    }
    assert.equal(posts.length, 1);
    assert.deepEqual(await submit(r2, sent), UNAVAILABLE, 'the second send, from an object resolved while pinned');
    const r3 = await resolveQr(w, qr);
    const stale = await resolveQr(w, qr);
    assert.deepEqual([r3.pinned, stale.pinned], [{ ...sent, sends: 2 }, { ...sent, sends: 2 }]);
    assert.deepEqual(await submit(r3, sent), VERIFIER_ERROR, 'the third send: the last 503 is the verifier error');
    assert.deepEqual(await submit(stale, sent), INVALID, 'resolved before the bound was reached: nothing more');
    assert.deepEqual(await submit(r1, sent), INVALID, 'the first object too');
    assert.equal(posts.length, MAX_PRESENTATION_SENDS);
    const fetches = served.fetches;
    assert.deepEqual(await w.wallet.presentations.resolve(qr), INVALID);
    assert.equal(served.fetches, fetches, 'used up: not fetched again');
    assert.equal(served.seen.size, served.fetches, 'nonce, state and response_uri changed on every fetch');
  });

  test('objects resolved before the delivery obey it, also one being signed when it happens; decline lifts nothing; two objects never send at once', async () => {
    const world = await createWorld(listener, { did: {} });
    const { keyStore, prompts } = promptingKeyStore();
    const w = world.newDidWallet({ keyStore });
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr } = await fixedQr(verifier);
    const narrow = { credentialId, claimSetIndex: 1 };
    const broad = { credentialId, claimSetIndex: 0 };
    const [a, b, c] = [await resolveQr(w, qr), await resolveQr(w, qr), await resolveQr(w, qr)];

    // c is at its prompt while a is delivered.
    let release!: () => void;
    prompts.hold = new Promise((r) => (release = r));
    const before = prompts.count;
    const signing = w.wallet.presentations.submit(c, broad);
    while (prompts.count === before) await new Promise((r) => setImmediate(r));
    prompts.hold = null;
    assert.deepEqual(await w.wallet.presentations.submit(a, narrow), UNAVAILABLE);
    release();
    assert.deepEqual(await signing, INVALID);
    assert.deepEqual(await w.wallet.presentations.submit(b, broad), INVALID, 'resolved before the delivery');
    assert.equal(posts.length, 1);

    assert.deepEqual(await w.wallet.presentations.decline(a), { ok: true, notified: false }, 'pinned: the verifier may hold a presentation, no decline is sent');
    const d = await resolveQr(w, qr);
    assert.deepEqual(d.pinned, { ...narrow, sends: 1 }, 'declining and scanning again unlocks nothing');
    assert.deepEqual(await w.wallet.presentations.submit(d, broad), INVALID);

    // Two objects submitted at once: one POST; the other is refused.
    const [e, f] = [await resolveQr(w, qr), await resolveQr(w, qr)];
    listener.routes.set('POST /oid4vp/response/*', async (req) => {
      posts.push(req.body);
      await new Promise((r) => setTimeout(r, 100));
      return REGISTRY_DOWN;
    });
    const both = await Promise.all([w.wallet.presentations.submit(e, narrow), w.wallet.presentations.submit(f, narrow)]);
    assert.deepEqual(both.map((r) => (r as { code: string }).code).sort(), ['DID_RESOLUTION_UNAVAILABLE', 'REQUEST_INVALID']);
    assert.equal(posts.length, 2);
    assert.deepEqual((await resolveQr(w, qr)).pinned, { ...narrow, sends: 2 });
  });

  test('the verifier changes what the pinned claim set asks for, or the credential is gone: REQUEST_INVALID, nothing sent', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr, served } = await fixedQr(verifier);
    const sent = { credentialId, claimSetIndex: 1 };
    // Index 1 asks for three claims instead of two.
    const widen = (cq: Record<string, unknown[]>) => (cq['claim_sets'] = [cq['claim_sets']![0], (cq['claim_sets']![0] as unknown[]).slice(0, 3)]);
    served.edit = widen;
    const early = await resolveQr(w, qr);
    assert.deepEqual(early.matches[0]!.claimSets[1]!.claims.length, 3);
    served.edit = null;
    assert.deepEqual(await w.wallet.presentations.submit(await resolveQr(w, qr), sent), UNAVAILABLE);
    assert.deepEqual(await w.wallet.presentations.submit(early, sent), INVALID, 'resolved before the delivery, other claims under the same index');
    served.edit = widen;
    assert.deepEqual(await w.wallet.presentations.resolve(qr), INVALID);
    // Index 1 asks for two claims again, but the two that were not sent.
    served.edit = (cq) => {
      const [all, sentIds] = cq['claim_sets'] as unknown[][];
      cq['claim_sets'] = [all, all!.filter((id) => !sentIds!.includes(id))];
    };
    assert.equal((await w.wallet.presentations.resolve(qr) as { code?: string }).code, 'REQUEST_INVALID');
    served.edit = null;
    assert.deepEqual((await resolveQr(w, qr)).pinned, { ...sent, sends: 1 });
    assert.deepEqual(await w.wallet.credentials.remove(credentialId), { ok: true });
    assert.deepEqual(await w.wallet.presentations.resolve(qr), INVALID, 'the pinned credential is no longer offered');
    assert.equal(posts.length, 1);
  });

  test('scope: another request URI of the same verifier, another wallet instance and another client_id are not pinned by it', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr, clientId, served } = await fixedQr(verifier);
    assert.deepEqual(await w.wallet.presentations.submit(await resolveQr(w, qr), { credentialId, claimSetIndex: 1 }), UNAVAILABLE);
    const fresh = await resolvedRequest(w, verifier);
    assert.equal(fresh.pinned, null, 'a new QR of the same verifier');
    assert.deepEqual(await w.wallet.presentations.submit(fresh, { credentialId, claimSetIndex: 0 }), UNAVAILABLE);
    // The memory is per wallet instance (documented): a wallet restarted on the same storage starts afresh.
    const restarted = world.newDidWallet({ keyStore: w.keyStore, vault: w.vault });
    assert.equal((await resolveQr(restarted, qr)).pinned, null);
    // The same request URI under another client_id: refuted by the request object's certificate...
    const other = (id: string) => qr.replace(encodeURIComponent(clientId), encodeURIComponent(id));
    assert.deepEqual(await w.wallet.presentations.resolve(other(`x509_hash:${'A'.repeat(43)}`)), { ok: false, code: 'CLIENT_ID_MISMATCH' });
    // ...or another verifier identity (here an untrusted one) serving that URI: another request, shown under its own name.
    served.signer = await leafSigner('vc');
    const elsewhere = await resolveQr(w, other(await clientIdOf(served.signer)));
    assert.deepEqual([elsewhere.verifier, elsewhere.pinned], [{ trusted: false }, null]);
    assert.deepEqual(await w.wallet.presentations.submit(elsewhere, { credentialId, claimSetIndex: 0, allowUntrusted: true }), UNAVAILABLE);
    assert.equal(posts.length, 3);
    served.signer = null;
    assert.deepEqual((await resolveQr(w, qr)).pinned, { credentialId, claimSetIndex: 1, sends: 1 }, 'the first one is still pinned');
  });

  test('declined while the POST is in flight: that object is gone, the request is still pinned to what the verifier received', async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const { qr } = await fixedQr(verifier);
    const narrow = { credentialId, claimSetIndex: 1 };
    const request = await resolveQr(w, qr);
    let posts = 0;
    listener.routes.set('POST /oid4vp/response/*', async () => (posts++, w.wallet.presentations.decline(request), REGISTRY_DOWN));
    assert.deepEqual(await w.wallet.presentations.submit(request, narrow), VERIFIER_ERROR);
    assert.deepEqual(await w.wallet.presentations.submit(request, narrow), INVALID);
    const again = await resolveQr(w, qr);
    assert.deepEqual(again.pinned, { ...narrow, sends: 1 });
    assert.deepEqual(await w.wallet.presentations.submit(again, { credentialId, claimSetIndex: 0 }), INVALID);
    assert.equal(posts, 1);
  });

  test(`a pin lives ${600} s from the delivery (MAX_REQUEST_SECONDS); a request resolved while pinned expires with it; afterwards the QR resolves afresh`, async () => {
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const { qr } = await fixedQr(verifier);
    const narrow = { credentialId, claimSetIndex: 1 };
    assert.deepEqual(await w.wallet.presentations.submit(await resolveQr(w, qr), narrow), UNAVAILABLE);
    const delivered = world.clock.now().getTime();
    world.clock.advance(590);
    const late = await resolveQr(w, qr);
    assert.deepEqual(late.pinned, { ...narrow, sends: 1 });
    assert.equal(late.expiresAt, new Date(delivered + 600_000).toISOString(), 'its own exp would be 300 s later');
    world.clock.advance(9);
    assert.deepEqual((await resolveQr(w, qr)).pinned, { ...narrow, sends: 1 });
    world.clock.advance(1);
    assert.deepEqual(await w.wallet.presentations.submit(late, narrow), { ok: false, code: 'REQUEST_EXPIRED' });
    const after = await resolveQr(w, qr);
    assert.equal(after.pinned, null);
    assert.deepEqual(await w.wallet.presentations.submit(after, { credentialId, claimSetIndex: 0 }), UNAVAILABLE);
    assert.equal(posts.length, 2);
  });

  test(`at most MAX_PRESENTATION_PINS (${MAX_PRESENTATION_PINS}) live pins: the next such 503 is VERIFIER_ERROR and not kept; expired pins make room`, async () => {
    assert.equal(MAX_PRESENTATION_PINS, 32);
    const world = await createWorld(listener, { did: {} });
    const w = world.newDidWallet();
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const posts = answerRegistryDown();
    const choice = { credentialId, claimSetIndex: 1 };
    for (let i = 0; i < MAX_PRESENTATION_PINS; i++) assert.deepEqual(await w.wallet.presentations.submit(await resolvedRequest(w, verifier), choice), UNAVAILABLE, `pin ${i}`);
    const over = await resolvedRequest(w, verifier);
    assert.deepEqual(await w.wallet.presentations.submit(over, choice), VERIFIER_ERROR);
    assert.deepEqual(await w.wallet.presentations.submit(over, choice), INVALID);
    assert.equal(posts.length, MAX_PRESENTATION_PINS + 1);
    world.clock.advance(600);
    assert.deepEqual(await w.wallet.presentations.submit(await resolvedRequest(w, verifier), choice), UNAVAILABLE);
  });
});

describe('any failure once the POST started pins the request too (M1): the verifier may hold the presentation', () => {
  const json = (status: number, error: string) => async () => ({ status, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ error, error_description: 'x' }) });
  /** The wallet's fetch, delivering every response POST to the verifier and then failing as `drop` says (connection lost, or the app's fetch timing out). */
  const failingAfterDelivery = (drop: 'drop' | 'timeout'): HttpFetch => {
    const inner = createMappedFetch(nodeHttpFetch, { [ORIGIN]: listener.localOrigin });
    return async (url, init) => {
      const r = await inner(url, init);
      if (init?.method !== 'POST' || !url.includes('/oid4vp/response/')) return r;
      throw drop === 'drop' ? new TypeError('socket hang up') : new DOMException('The operation was aborted', 'AbortError');
    };
  };
  const NETWORK = { ok: false, code: 'NETWORK_ERROR' };
  // `resend`: the object itself stays usable for the same response (5xx, network: LG-16); a 4xx forgets it.
  const cases: { name: string; did: boolean; answer?: Handler; drop?: 'drop' | 'timeout'; result: unknown; resend: boolean }[] = [
    { name: 'X.509, 500', did: false, answer: json(500, 'server_error'), result: VERIFIER_ERROR, resend: true },
    { name: 'X.509, 503 issuer_registry_unavailable', did: false, answer: async () => REGISTRY_DOWN, result: VERIFIER_ERROR, resend: true },
    { name: 'X.509, 400', did: false, answer: json(400, 'invalid_request'), result: VERIFIER_ERROR, resend: false },
    { name: 'DID, 500', did: true, answer: json(500, 'server_error'), result: VERIFIER_ERROR, resend: true },
    { name: 'DID, 503 of another kind', did: true, answer: json(503, 'temporarily_unavailable'), result: VERIFIER_ERROR, resend: true },
    { name: 'X.509, connection dropped after the body was written', did: false, drop: 'drop', result: NETWORK, resend: true },
    { name: 'DID, timeout after the body was written', did: true, drop: 'timeout', result: NETWORK, resend: true },
  ];
  for (const c of cases) {
    test(`${c.name}: reopening the same QR is pinned to the selection sent; another claim set is REQUEST_INVALID and sends nothing; at most ${MAX_PRESENTATION_SENDS} sends`, async () => {
      const world = await createWorld(listener, c.did ? { did: {} } : {});
      const fetch = c.drop ? failingAfterDelivery(c.drop) : undefined;
      const w = world.newWallet('noble', fetch, world.clock, c.did ? { dpki: world.gateway.dpki(world.clock) } : {});
      const credentialId = await world.issueTo(w);
      const verifier = await world.newVerifier({ dpki: true });
      const { qr } = await fixedQr(verifier);
      const posts: string[] = [];
      if (c.answer) {
        const answer = c.answer;
        listener.routes.set('POST /oid4vp/response/*', async (req) => (posts.push(req.body), answer(req)));
      } else {
        const inner = listener.routes.get('POST /oid4vp/response/*')!;
        listener.routes.set('POST /oid4vp/response/*', async (req) => (posts.push(req.body), inner(req)));
      }
      const narrow = { credentialId, claimSetIndex: 1 };
      const broad = { credentialId, claimSetIndex: 0 };
      const first = await resolveQr(w, qr);
      assert.equal(first.matches[0]!.trustPath, c.did ? 'did' : 'x509');
      assert.equal(first.pinned, null);
      assert.deepEqual(await w.wallet.presentations.submit(first, narrow), c.result);
      assert.deepEqual(await w.wallet.presentations.submit(first, broad), INVALID, 'that object refuses another claim set and forgets itself');
      assert.deepEqual(await w.wallet.presentations.submit(first, narrow), INVALID, 'that object is answered');
      // The reviewer's scenario: the same QR reopened with the broad claim set.
      for (let i = 0; i < 4; i++) {
        const again = await resolveQr(w, qr);
        assert.deepEqual(again.pinned, { ...narrow, sends: 1 }, `reopen ${i}`);
        assert.deepEqual(await w.wallet.presentations.submit(again, broad), INVALID, `reopen ${i}`);
      }
      assert.equal(posts.length, 1, 'nothing sent with the broad claim set');
      const kept = await resolveQr(w, qr);
      assert.deepEqual(await w.wallet.presentations.submit(kept, narrow), c.result, 'send 2');
      // LG-16: after a 5xx or a network failure the same object sends the same response again; after a 4xx it is forgotten.
      assert.deepEqual(await w.wallet.presentations.submit(kept, narrow), c.resend ? c.result : INVALID, 'send 3 on the same object');
      if (!c.resend) assert.deepEqual(await w.wallet.presentations.submit(await resolveQr(w, qr), narrow), c.result, 'send 3 after a new scan');
      assert.deepEqual(await w.wallet.presentations.resolve(qr), INVALID, 'used up');
      assert.equal(posts.length, MAX_PRESENTATION_SENDS);
      // fixedQr serves a new nonce on every fetch, so each new scan signs anew: the same claims each time.
      assert.equal(new Set(posts.map((b) => b.length)).size, 1, 'the same claims each time');
      if (c.resend) assert.equal(posts[2], posts[1], 'the same object sent the very same response again (LG-16)');
    });
  }

  test('a failure certainly before the POST pins nothing: key failure, expired request', async () => {
    const world = await createWorld(listener, { did: {} });
    const keyStore = createSoftwareKeyStore({ secrets: createInMemorySecretStorage(), random: webCryptoRandom });
    let failKey = false;
    const w = world.newDidWallet({ keyStore: { ...keyStore, signer: (id) => (failKey ? Promise.reject(new Error('no key')) : keyStore.signer(id)) } });
    const credentialId = await world.issueTo(w);
    const verifier = await world.newVerifier({ dpki: true });
    const { qr } = await fixedQr(verifier);
    const posts: string[] = [];
    listener.routes.set('POST /oid4vp/response/*', async (req) => (posts.push(req.body), json(500, 'server_error')()));
    failKey = true;
    assert.deepEqual(await w.wallet.presentations.submit(await resolveQr(w, qr), { credentialId, claimSetIndex: 1 }), { ok: false, code: 'STORAGE_ERROR' });
    failKey = false;
    const late = await resolveQr(w, qr);
    world.clock.advance(3600);
    assert.deepEqual(await w.wallet.presentations.submit(late, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'REQUEST_EXPIRED' });
    world.clock.advance(-3600);
    const fresh = await resolveQr(w, qr);
    assert.equal(fresh.pinned, null);
    assert.equal(posts.length, 0);
    assert.deepEqual(await w.wallet.presentations.submit(fresh, { credentialId, claimSetIndex: 0 }), VERIFIER_ERROR, 'the broad set is still free: nothing was sent');
    assert.deepEqual((await resolveQr(w, qr)).pinned, { credentialId, claimSetIndex: 0, sends: 1 });
  });
});
