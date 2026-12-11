// The wallet and a verifier identified by its DID (ADR-0020 addendum 2026-12-12, DESIGN B2/B3) and a
// credential whose status is a list on CertNet (A1/A5), over REAL HTTP (127.0.0.1:47648). The CertNet
// gateway is a FAKE (certnetGateway below: DIDs, the trust registry, `GET /v1/credential-statuses/{id}`);
// keys are generated at run time. The verifier is the SDK's createPresentationVerifier with a DID signer.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { CompactEncrypt, importJWK, type JWK } from 'jose';
import {
  base64UrlDecode, base64UrlEncode, createCertificateChainValidator, createCertNetDidResolver, createCertNetStatusLists, createCertNetTrustRegistry, createMappedFetch, createPresentation,
  createStatusListChecker, utf8Decode, utf8Encode, VCT, VERIFIER_ROLE_TYPE, type Clock, type HttpFetch, type Signer,
} from '@identra/sdk-core';
import { webCryptoHasher, webCryptoRandom, webCryptoVerifier } from '@identra/sdk-core/webcrypto';
import { createCredentialIssuer, createMemoryStateStore, createPresentationVerifier, generateIssuerKeys, type IssuedEvent, type PresentationVerifier } from '@identra/sdk-server';
import { matchesDeclaredIssuer, onlyListsUnavailable } from '../dist/wallet/issuance.js';
import {
  createWorld, DIPLOMA, DID, ISSUERS, leafSigner, mountIssuer, mountVerifier, newDidSigner, newSession, nodeHttpFetch, ORIGIN, rootDer, startListener, UNG_TUYEN, type Listener, type World,
} from './helpers/world.js';

let listener: Listener;
before(async () => (listener = await startListener(47648)));
after(() => listener.close());

const GATEWAY = 'https://gateway.certnet.test';
const VERIFIER_DID = 'did:certnet:local:nhatuyendung0001';
const VERIFIER_NAME = 'Nhà Tuyển Dụng DID Mẫu (TEST)';
const OWNER = 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p';
const LIST_ID = 'identra-truong-did-certnet-1';
const OTHER_DID = 'did:certnet:local:khacdid0002';
const CLIENT_ID = `decentralized_identifier:${VERIFIER_DID}`;
const listBody = (patch: Record<string, unknown> = {}) => ({ statusListId: LIST_ID, owner: OWNER, maxIndex: 1000, entries: {}, chain: { blockHeight: 12 }, ...patch });

/**
 * A FAKE CertNet gateway: `GET /v1/dids/{did}`, `GET /v1/trust-registry/issuers/{did}?vcType=` (recognised only for the
 * types listed) and `GET /v1/credential-statuses/{id}`. Everything is scripted through `state`; `calls` has every URL.
 */
function certnetGateway() {
  const dids = new Map<string, { kid: string; jwk: object; authentication: string[]; assertionMethod: string[]; controllerAddress?: string }>();
  const registry = new Map<string, { displayName: unknown; vcTypes: string[] }>();
  const lists = new Map<string, unknown>();
  const state = { didDown: false, tirDown: false, listsDown: false, calls: [] as string[], tirTypes: [] as string[], listCalls: [] as string[] };
  const answer = (status: number, body: unknown) => ({ status, headers: { get: () => null }, text: async () => JSON.stringify(body) });
  const fetch: HttpFetch = async (url) => {
    state.calls.push(url);
    const u = new URL(url);
    if (u.origin !== GATEWAY) throw new Error('host unreachable');
    const last = decodeURIComponent(u.pathname.split('/').pop()!);
    if (u.pathname.startsWith('/v1/dids/')) {
      if (state.didDown) return answer(503, { error: 'unavailable' });
      const d = dids.get(last);
      if (!d) return answer(404, { error: 'not found' });
      return answer(200, {
        did: last,
        document: {
          '@context': ['https://www.w3.org/ns/did/v1'], id: last,
          verificationMethod: [{ id: d.kid, type: 'JsonWebKey2020', controller: last, publicKeyJwk: d.jwk }], authentication: d.authentication, assertionMethod: d.assertionMethod,
        },
        metadata: { deactivated: false, ...(d.controllerAddress ? { controllerAddress: d.controllerAddress } : {}) },
        chain: { blockHeight: 12 },
      });
    }
    if (u.pathname.startsWith('/v1/trust-registry/issuers/')) {
      if (state.tirDown) return answer(503, { error: 'unavailable' });
      const vcType = u.searchParams.get('vcType') ?? '';
      state.tirTypes.push(vcType);
      const r = registry.get(last);
      const recognised = !!r && r.vcTypes.includes(vcType);
      return answer(200, {
        issuerDid: last, ...(r && r.displayName !== undefined ? { displayName: r.displayName } : {}), recognition: recognised ? 'recognized' : 'unrecognized',
        scopes: ['education'], vcTypes: r?.vcTypes ?? [], validFrom: null, validUntil: null, chain: { blockHeight: 12 },
      });
    }
    if (u.pathname.startsWith('/v1/credential-statuses/')) {
      state.listCalls.push(url);
      const body = lists.get(last);
      if (state.listsDown) return answer(503, { error: 'unavailable' });
      return body === undefined ? answer(404, { error: 'not found' }) : answer(200, body);
    }
    return answer(404, { error: 'not found' });
  };
  return {
    fetch, state, dids, registry, lists,
    addDid(signer: Signer, o: { controllerAddress?: string } = {}) {
      const did = signer.kid!.split('#')[0]!;
      dids.set(did, { kid: signer.kid!, jwk: signer.publicJwk, authentication: [signer.kid!], assertionMethod: [signer.kid!], ...o });
      return dids.get(did)!;
    },
    /** The name is `name[0]` when given (even undefined: "no name"), else a default one. */
    recognise(did: string, vcTypes: string[], ...name: unknown[]) {
      registry.set(did, { displayName: name.length ? name[0] : 'Tên (TEST)', vcTypes });
    },
    dpki: (clock: Clock) => ({
      resolver: createCertNetDidResolver({ gatewayUrl: GATEWAY, network: 'local', fetch, clock }),
      trustRegistry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: 'local', fetch }),
    }),
    statusLists: () => createCertNetStatusLists({ gatewayUrl: GATEWAY, network: 'local', fetch }),
  };
}
type TestWallet = ReturnType<World['newWallet']>;

const http = () => createMappedFetch(nodeHttpFetch, { [ORIGIN]: listener.localOrigin });
const qrFor = (clientId: string, requestUri: string) => `openid4vp://?client_id=${encodeURIComponent(clientId)}&request_uri=${encodeURIComponent(requestUri)}`;
const b64json = (v: unknown) => base64UrlEncode(utf8Encode(JSON.stringify(v)));

/** A verifier whose request objects are signed by its DID: `createPresentationVerifier` with a DID signer, mounted at the section 6 paths. */
async function didVerifierWorld(o: { displayName?: unknown } = {}) {
  const world = await createWorld(listener);
  const gw = certnetGateway();
  const signer = await newDidSigner(VERIFIER_DID);
  gw.addDid(signer);
  gw.recognise(VERIFIER_DID, [VERIFIER_ROLE_TYPE], 'displayName' in o ? o.displayName : VERIFIER_NAME);
  const chainValidator = createCertificateChainValidator({ trustedRoots: [rootDer()], verifier: webCryptoVerifier, hasher: webCryptoHasher });
  const dpki = gw.dpki(world.clock);
  const statusChecker = createStatusListChecker({ fetch: world.serverFetch, verifier: webCryptoVerifier, chainValidator, trustRegistry: world.serverRegistry, clock: world.clock, maxAgeSeconds: 0, didResolver: dpki.resolver });
  const verifier = await createPresentationVerifier({
    apiOrigin: ORIGIN, signer,
    verification: { verifier: webCryptoVerifier, hasher: webCryptoHasher, chainValidator, trustRegistry: world.serverRegistry, statusChecker, supportedVcts: [VCT.diploma], dpki },
    random: webCryptoRandom, clock: world.clock, store: createMemoryStateStore(world.clock), scenarios: { 'ung-tuyen': UNG_TUYEN },
  });
  mountVerifier(listener.routes, verifier);
  const wallet = (extra: { dpki?: object | false } = {}) =>
    world.newWallet('noble', undefined, world.clock, extra.dpki === false ? {} : { dpki: extra.dpki ?? gw.dpki(world.clock) } as never);
  return { world, gw, signer, verifier, wallet, calls: () => gw.state.calls.length };
}

/** Signs `edit(payload of a real session)` with `signer` and the header, and serves it at /oid4vp/request/crafted. */
async function crafted(verifier: PresentationVerifier, edit: (p: Record<string, unknown>) => void, signer: Signer, o: { header?: Record<string, unknown>; tamper?: boolean } = {}) {
  const session = await newSession(verifier);
  const jwt = (await verifier.requestObject(session.requestId))!.body;
  const payload = JSON.parse(utf8Decode(base64UrlDecode(jwt.split('.')[1]!))) as Record<string, unknown>;
  edit(payload);
  const input = `${b64json({ alg: 'ES256', typ: 'oauth-authz-req+jwt', kid: signer.kid, ...o.header })}.${b64json(payload)}`;
  const signature = base64UrlEncode(await signer.sign(utf8Encode(input)));
  const served = o.tamper ? `${input.split('.')[0]}.${b64json({ ...payload, nonce: 'changed-after-signing-xxxx' })}.${signature}` : `${input}.${signature}`;
  listener.routes.set('GET /oid4vp/request/crafted', async () => ({ status: 200, headers: { 'Content-Type': 'application/oauth-authz-req+jwt' }, body: served }));
  return `${ORIGIN}/oid4vp/request/crafted`;
}

describe('a request signed by a DID verifier (decentralized_identifier)', () => {
  test('recognised for VERIFIER_ROLE_TYPE: { trusted, ten = the registry name, did }, the purpose is shown, the matches are offered, the TIR is asked for that type only', async () => {
    const { world, gw, verifier, wallet } = await didVerifierWorld();
    const w = wallet();
    const credentialId = await world.issueTo(w);
    assert.equal(verifier.clientId, CLIENT_ID);
    assert.equal(verifier.did, VERIFIER_DID);
    gw.state.tirTypes.length = 0;
    const session = await newSession(verifier);
    assert.match(session.qr, /^openid4vp:\/\/\?client_id=decentralized_identifier%3Adid%3Acertnet%3Alocal%3Anhatuyendung0001&request_uri=/);
    const r = await w.wallet.presentations.resolve(session.qr);
    assert.ok(r.ok, JSON.stringify(r));
    assert.deepEqual(r.request.verifier, { trusted: true, ten: VERIFIER_NAME, did: VERIFIER_DID });
    assert.equal('maToChuc' in r.request.verifier, false);
    assert.equal(r.request.clientId, CLIENT_ID);
    assert.equal(r.request.warning, undefined);
    assert.deepEqual(r.request.purpose, UNG_TUYEN.purpose);
    assert.deepEqual(r.request.matches.map((m) => m.credentialId), [credentialId]);
    assert.deepEqual([...new Set(gw.state.tirTypes)], [VERIFIER_ROLE_TYPE], 'only the verifier role type is asked');
  });

  test('submit: the KB-JWT audience is the decentralized_identifier client_id; the verifier verifies; the bare DID or another prefix as audience is refused', async () => {
    const { world, verifier, wallet } = await didVerifierWorld();
    const w = wallet();
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    const r = await w.wallet.presentations.resolve(session.qr);
    assert.ok(r.ok, JSON.stringify(r));
    assert.deepEqual(await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: 1 }), { ok: true });
    const done = (await verifier.session(session.id))!;
    assert.equal(done.status, 'verified', JSON.stringify(done.result));
    assert.deepEqual(done.result?.claims, { ho_ten: DIPLOMA.ho_ten, nganh: DIPLOMA.nganh });
    assert.equal(done.verifier.name, VERIFIER_NAME);

    // The same verifier checks the audience: hand-made responses with other audiences are 400, the DID client_id is 200.
    type P = { nonce: string; state: string; client_metadata: { jwks: { keys: (Record<string, string> & { kid: string })[] } } };
    const payloadOf = async (requestId: string) => JSON.parse(utf8Decode(base64UrlDecode((await (await http()(`${ORIGIN}/oid4vp/request/${requestId}`)).text()).split('.')[1]!))) as P;
    const post = async (requestId: string, p: P, audience: string) => {
      const row = (await w.vault.getMeta(credentialId))!;
      const vp = await createPresentation({ compact: await w.vault.open(credentialId), disclose: UNG_TUYEN.claimSets[1]!, holderSigner: await w.keyStore.signer(row.key_id), audience, nonce: p.nonce, now: world.clock.now(), hasher: webCryptoHasher });
      const { kty, crv, x, y, kid } = p.client_metadata.jwks.keys[0]!;
      const jwe = await new CompactEncrypt(utf8Encode(JSON.stringify({ vp_token: { credential: [vp] }, state: p.state }))).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid }).encrypt(await importJWK({ kty, crv, x, y } as JWK, 'ECDH-ES'));
      return (await http()(`${ORIGIN}/oid4vp/response/${requestId}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `response=${jwe}` })).status;
    };
    const second = await newSession(verifier);
    const p = await payloadOf(second.requestId);
    for (const audience of [VERIFIER_DID, `x509_hash:${'A'.repeat(43)}`, 'decentralized_identifier:did:certnet:local:khacdid0002']) assert.equal(await post(second.requestId, p, audience), 400, audience);
    assert.equal((await verifier.session(second.id))?.status, 'request_retrieved');
    assert.equal(await post(second.requestId, p, CLIENT_ID), 200);
    assert.equal((await verifier.session(second.id))?.status, 'verified');
  });

  test('the name is the DID when the registry has none or an unusable one; a usable one is sanitised', async () => {
    for (const [displayName, ten] of [[undefined, VERIFIER_DID], [null, VERIFIER_DID], ['', VERIFIER_DID], [42, VERIFIER_DID], ['x'.repeat(121), VERIFIER_DID], ['Nhà‮ gnỜ', VERIFIER_DID], ['Nhà\n', VERIFIER_DID],
      [`  ${VERIFIER_NAME}  `, VERIFIER_NAME]] as const) {
      const { verifier, wallet } = await didVerifierWorld({ displayName });
      const session = await newSession(verifier);
      const r = await wallet().wallet.presentations.resolve(session.qr);
      assert.ok(r.ok, JSON.stringify(r));
      assert.deepEqual(r.request.verifier, { trusted: true, ten, did: VERIFIER_DID }, JSON.stringify(displayName));
      assert.equal((await verifier.session(session.id))?.verifier.name, ten);
    }
  });

  test('not recognised any more: { trusted: false }, VERIFIER_NOT_TRUSTED, no purpose; submit refuses unless allowUntrusted', async () => {
    const { world, gw, verifier, wallet } = await didVerifierWorld();
    const w = wallet();
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    assert.equal(((await w.wallet.presentations.resolve(session.qr)) as { request: { verifier: { trusted: boolean } } }).request.verifier.trusted, true, 'recognised first');
    for (const withdrawn of [() => gw.registry.delete(VERIFIER_DID), () => gw.recognise(VERIFIER_DID, [VCT.diploma]), () => gw.recognise(VERIFIER_DID, [])]) {
      gw.recognise(VERIFIER_DID, [VERIFIER_ROLE_TYPE], VERIFIER_NAME);
      withdrawn();
      const r = await w.wallet.presentations.resolve(session.qr);
      assert.ok(r.ok, JSON.stringify(r));
      assert.deepEqual(r.request.verifier, { trusted: false });
      assert.equal(r.request.warning, 'VERIFIER_NOT_TRUSTED');
      assert.equal('purpose' in r.request, false, 'free text of an unrecognised party is not shown');
      assert.equal(r.request.matches.length, 1, 'the matches are still shown, under the warning');
    }
    const r = await w.wallet.presentations.resolve(session.qr);
    assert.ok(r.ok);
    assert.equal(r.request.verifier.trusted, false, 'recognition is still withdrawn');
    assert.deepEqual(await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: 1 }), { ok: false, code: 'VERIFIER_NOT_TRUSTED' });
    assert.equal((await verifier.session(session.id))?.status, 'request_retrieved', 'nothing was sent');
    assert.deepEqual(await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: 1, allowUntrusted: true }), { ok: true });
    assert.equal((await verifier.session(session.id))?.status, 'verified');
  });

  test('the trust registry not answering is TRUST_LIST_UNAVAILABLE; a DID the gateway cannot resolve is DID_RESOLUTION_UNAVAILABLE', async () => {
    const { gw, verifier, wallet } = await didVerifierWorld();
    const session = await newSession(verifier);
    gw.state.tirDown = true;
    assert.deepEqual(await wallet().wallet.presentations.resolve(session.qr), { ok: false, code: 'TRUST_LIST_UNAVAILABLE' });
    gw.state.tirDown = false;
    gw.state.didDown = true;
    assert.deepEqual(await wallet().wallet.presentations.resolve(session.qr), { ok: false, code: 'DID_RESOLUTION_UNAVAILABLE' });
    gw.state.didDown = false;
    assert.equal((await wallet().wallet.presentations.resolve(session.qr)).ok, true, 'both back: the same request resolves');
  });

  test('a DID the gateway does not know, or a key that is only in assertionMethod, is KEY_NOT_FOUND', async () => {
    const { gw, verifier, wallet } = await didVerifierWorld();
    const session = await newSession(verifier);
    gw.dids.get(VERIFIER_DID)!.authentication = [];
    assert.deepEqual(await wallet().wallet.presentations.resolve(session.qr), { ok: false, code: 'KEY_NOT_FOUND' }, 'only in assertionMethod');
    gw.dids.get(VERIFIER_DID)!.authentication = [`${VERIFIER_DID}#key-9`];
    assert.deepEqual(await wallet().wallet.presentations.resolve(session.qr), { ok: false, code: 'KEY_NOT_FOUND' }, 'authentication names another key');
    gw.dids.get(VERIFIER_DID)!.authentication = [`${VERIFIER_DID}#key-1`];
    assert.equal((await wallet().wallet.presentations.resolve(session.qr)).ok, true, 'in authentication');
    gw.dids.delete(VERIFIER_DID);
    const refused = await wallet().wallet.presentations.resolve(session.qr);
    assert.equal(refused.ok, false, 'a DID CertNet does not know');
    assert.notEqual(!refused.ok && refused.code, 'DID_RESOLUTION_UNAVAILABLE', 'a definitive answer, not "could not be checked"');
  });

  test('the signature is checked: a payload changed after signing, a signature by another key under the same kid', async () => {
    const { verifier, wallet, signer } = await didVerifierWorld();
    const w = wallet();
    const other = Object.assign(await newDidSigner(VERIFIER_DID), { kid: signer.kid });
    const tampered = await crafted(verifier, () => {}, signer, { tamper: true });
    assert.deepEqual(await w.wallet.presentations.resolve(qrFor(CLIENT_ID, tampered)), { ok: false, code: 'SIGNATURE_INVALID' });
    const byOther = await crafted(verifier, () => {}, other);
    assert.deepEqual(await w.wallet.presentations.resolve(qrFor(CLIENT_ID, byOther)), { ok: false, code: 'SIGNATURE_INVALID' });
    assert.equal((await w.wallet.presentations.resolve(qrFor(CLIENT_ID, await crafted(verifier, () => {}, signer)))).ok, true, 'the genuine key');
  });

  test('before any request to CertNet: a kid of another DID, an x5c in the header, a payload client_id that differs are refused', async () => {
    const { gw, verifier, wallet, signer } = await didVerifierWorld();
    const w = wallet();
    gw.addDid(await newDidSigner(OTHER_DID));
    const foreign = await newDidSigner(OTHER_DID);
    const x5c = (await leafSigner('request')).x5c;
    const cases: [string, () => Promise<string>, string][] = [
      ['a kid of another DID', () => crafted(verifier, () => {}, foreign), 'CLIENT_ID_MISMATCH'],
      ['a kid that is not a DID URL', () => crafted(verifier, () => {}, signer, { header: { kid: 'key-1' } }), 'REQUEST_INVALID'],
      ['a kid without a fragment', () => crafted(verifier, () => {}, signer, { header: { kid: VERIFIER_DID } }), 'CLIENT_ID_MISMATCH'],
      ['an x5c next to the DID kid', () => crafted(verifier, () => {}, signer, { header: { x5c } }), 'CLIENT_ID_MISMATCH'],
    ];
    for (const [name, make, code] of cases) {
      const uri = await make();
      const before = gw.state.calls.length;
      const r = await w.wallet.presentations.resolve(qrFor(CLIENT_ID, uri));
      assert.equal(r.ok, false, name);
      assert.equal(!r.ok && r.code, code, name);
      assert.equal(gw.state.calls.length, before, `${name}: CertNet was not asked`);
    }
  });

  test('a payload client_id that is not the QR one is CLIENT_ID_MISMATCH even when the signature is the DID\'s', async () => {
    const { verifier, wallet, signer } = await didVerifierWorld();
    const w = wallet();
    for (const clientId of [`decentralized_identifier:${OTHER_DID}`, VERIFIER_DID]) {
      const uri = await crafted(verifier, (p) => (p['client_id'] = clientId), signer);
      assert.deepEqual(await w.wallet.presentations.resolve(qrFor(CLIENT_ID, uri)), { ok: false, code: 'CLIENT_ID_MISMATCH' }, clientId);
    }
    // The client_id of another kind makes the library look for an x5c: refused too (REQUEST_INVALID).
    const asX509 = await crafted(verifier, (p) => (p['client_id'] = `x509_hash:${'A'.repeat(43)}`), signer);
    assert.deepEqual(await w.wallet.presentations.resolve(qrFor(CLIENT_ID, asX509)), { ok: false, code: 'REQUEST_INVALID' });
  });

  test('a QR client_id of the DID kind that is not a did:certnet DID is REQUEST_INVALID without any request', async () => {
    const { gw, verifier, wallet, signer } = await didVerifierWorld();
    const w = wallet();
    const uri = await crafted(verifier, () => {}, signer);
    const before = gw.state.calls.length;
    for (const clientId of ['decentralized_identifier:did:web:example.com', 'decentralized_identifier:', 'decentralized_identifier:did:certnet:local:a.b', `decentralized_identifier:${VERIFIER_DID}#key-1`,
      `Decentralized_Identifier:${VERIFIER_DID}`, `decentralized_identifier:${VERIFIER_DID} `]) {
      assert.deepEqual(await w.wallet.presentations.resolve(qrFor(clientId, uri)), { ok: false, code: 'REQUEST_INVALID' }, clientId);
    }
    assert.equal(gw.state.calls.length, before);
  });

  test('a wallet without dpki refuses it as REQUEST_INVALID, and asks CertNet nothing', async () => {
    const { gw, verifier, wallet } = await didVerifierWorld();
    const session = await newSession(verifier);
    const before = gw.state.calls.length;
    assert.deepEqual(await wallet({ dpki: false }).wallet.presentations.resolve(session.qr), { ok: false, code: 'REQUEST_INVALID' });
    assert.equal(gw.state.calls.length, before);
  });

  test('a DID of another network than dpki.network is REQUEST_INVALID, without any request; the configured network resolves', async () => {
    const { world, gw, verifier, wallet } = await didVerifierWorld();
    const session = await newSession(verifier);
    const before = gw.state.calls.length;
    for (const network of ['testnet', 'mainnet'] as const) {
      assert.deepEqual(await wallet({ dpki: { ...gw.dpki(world.clock), network } }).wallet.presentations.resolve(session.qr), { ok: false, code: 'REQUEST_INVALID' }, network);
    }
    assert.equal(gw.state.calls.length, before);
    assert.equal((await wallet({ dpki: { ...gw.dpki(world.clock), network: 'local' } }).wallet.presentations.resolve(session.qr)).ok, true);
  });

  test('regression: the X.509 request path is unchanged on a wallet with dpki: { trusted, ten, maToChuc }, x509_hash client_id', async () => {
    const world = await createWorld(listener);
    const gw = certnetGateway();
    const verifier = await world.newVerifier();
    const w = world.newWallet('noble', undefined, world.clock, { dpki: gw.dpki(world.clock) });
    const credentialId = await world.issueTo(w);
    const session = await newSession(verifier);
    assert.match(session.qr, /client_id=x509_hash%3A/);
    const r = await w.wallet.presentations.resolve(session.qr);
    assert.ok(r.ok, JSON.stringify(r));
    assert.deepEqual(r.request.verifier, { trusted: true, ten: world.verifierEntry.ten, maToChuc: world.verifierEntry.ma_to_chuc });
    assert.equal('did' in r.request.verifier, false);
    assert.equal(gw.state.calls.length, 0, 'CertNet is not asked for an X.509 verifier');
    assert.deepEqual(await w.wallet.presentations.submit(r.request, { credentialId, claimSetIndex: 1 }), { ok: true });
    assert.equal((await verifier.session(session.id))?.status, 'verified');
  });
});

describe('a credential whose status is a list on CertNet', () => {
  /** A DID issuer (truong-did) whose credentials carry `certnet_status_list`, on the fake gateway, with a list that says everything is valid. */
  async function didIssuerWorld() {
    const world = await createWorld(listener);
    const gw = certnetGateway();
    const signer = await newDidSigner(DID);
    gw.addDid(signer, { controllerAddress: OWNER });
    gw.recognise(DID, [VCT.diploma], 'Trường DID Mẫu (TEST)');
    gw.lists.set(LIST_ID, listBody());
    const issued: IssuedEvent[] = [];
    let idx = 7;
    const issuer = createCredentialIssuer({
      issuerUri: `${ISSUERS}/truong-did`, display: { vi: 'Trường DID', en: 'DID University' }, signer, allocateStatus: async () => ({ statusListId: LIST_ID, idx: idx++ }),
      hasher: webCryptoHasher, verifier: webCryptoVerifier, random: webCryptoRandom, clock: world.clock, store: createMemoryStateStore(world.clock), keys: await generateIssuerKeys(webCryptoRandom),
      credentials: { 'bang-tot-nghiep-v1': { resolveClaims: async () => ({ ...DIPLOMA }), onIssued: async (e) => (issued.push(e), { credentialId: `cred-${issued.length}` }) } },
    });
    mountIssuer(listener.routes, 'truong-did', issuer);
    const wallet = (statusLists: boolean) => world.newWallet('noble', undefined, world.clock, { dpki: { ...gw.dpki(world.clock), ...(statusLists ? { statusLists: gw.statusLists() } : {}) } });
    const receive = async (w: TestWallet) => {
      const { offerUri, txCode } = await issuer.createOffer({ subjectRef: 'sv001', configurationId: 'bang-tot-nghiep-v1' });
      const resolved = await w.wallet.offers.resolve(offerUri);
      assert.ok(resolved.ok, JSON.stringify(resolved));
      return w.wallet.offers.accept(resolved.offer, { txCode });
    };
    return { world, gw, issuer, issued, wallet, receive };
  }

  test('receipt: accepted when iss is the declared DID; stored with its DID; the CertNet list was asked with no query string', async () => {
    const { gw, issued, wallet, receive } = await didIssuerWorld();
    const w = wallet(true);
    const accepted = await receive(w);
    assert.deepEqual({ ...accepted, credentialId: 'x' }, { ok: true, credentialId: 'x', vct: VCT.diploma, issuerName: null, issuerDid: DID, issuerDisplayName: 'Trường DID Mẫu (TEST)', status: 'valid' });
    assert.deepEqual([issued[0]!.statusListId, issued[0]!.statusIdx, issued[0]!.statusUri], [LIST_ID, 7, undefined], 'the server records the list id, not a URL');
    const row = [...w.rows.values()][0]!;
    assert.deepEqual([row.issuer_did, row.status_cache], [DID, 'valid']);
    assert.ok(gw.state.listCalls.length >= 1);
    assert.ok(gw.state.listCalls.every((u) => u === `${GATEWAY}/v1/credential-statuses/${LIST_ID}`), 'GET .../credential-statuses/<id> only: no index, no prove');
    assert.equal(listener.requests.some((r) => r.includes('/status/')), false, 'the issuer serves no list for it');
  });

  test('a stored credential reads valid, then revoked and suspended from CertNet at the next check; the gateway down is unknown (never valid)', async () => {
    const { gw, wallet, receive } = await didIssuerWorld();
    const w = wallet(true);
    const accepted = await receive(w);
    assert.ok(accepted.ok);
    const statusNow = async () => {
      const r = await w.wallet.credentials.refreshStatus(accepted.credentialId);
      assert.ok(r.ok);
      return r.status;
    };
    assert.equal(await statusNow(), 'valid');
    gw.lists.set(LIST_ID, listBody({ entries: { '7': 'revoked' } }));
    assert.equal(await statusNow(), 'revoked');
    gw.lists.set(LIST_ID, listBody({ entries: { '7': 'suspended' } }));
    assert.equal(await statusNow(), 'suspended');
    gw.lists.set(LIST_ID, listBody({ entries: { '8': 'revoked' } }));
    assert.equal(await statusNow(), 'valid', 'another entry of the list');
    gw.state.listsDown = true;
    assert.equal(await statusNow(), 'unknown', 'never valid without an answer');
    gw.state.listsDown = false;
    gw.lists.set(LIST_ID, listBody({ owner: 'certnet1someoneelse' }));
    assert.equal(await statusNow(), 'unknown', 'a list of another account does not stand in');
    const [summary] = await w.wallet.credentials.list();
    assert.equal(summary!.status, 'unknown');
  });

  test('without dpki.statusLists the status is unknown ("could not be checked"), never valid, and CertNet is not asked for a list', async () => {
    const { gw, wallet, receive } = await didIssuerWorld();
    const w = wallet(false);
    const accepted = await receive(w);
    assert.ok(accepted.ok);
    assert.equal(accepted.status, 'unknown');
    const r = await w.wallet.credentials.refreshStatus(accepted.credentialId);
    assert.ok(r.ok);
    assert.equal(r.status, 'unknown');
    assert.equal(r.checks.find((c) => c.id === 'status')?.code, 'STATUS_UNAVAILABLE');
    assert.equal(gw.state.listCalls.length, 0);
    // Even a revoked list changes nothing: it is not read.
    gw.lists.set(LIST_ID, listBody({ entries: { '7': 'revoked' } }));
    assert.equal((await w.wallet.credentials.refreshStatus(accepted.credentialId) as { status: string }).status, 'unknown');
  });

  test('createWallet refuses dpki.statusLists that are not CertNetStatusLists', async () => {
    const { world, gw } = await didIssuerWorld();
    for (const statusLists of [{}, 'x', { fetchList: 1 }, null]) {
      assert.throws(() => world.newWallet('noble', undefined, world.clock, { dpki: { ...gw.dpki(world.clock), statusLists } } as never), TypeError, JSON.stringify(statusLists));
    }
  });

  test('receipt: a DID credential whose issuer declares no DID (an X.509 issuer) is ISSUER_MISMATCH; nothing is stored', async () => {
    const { world, issuer, wallet } = await didIssuerWorld();
    const key = 'GET /.well-known/openid-credential-issuer/issuers/truong-did';
    const inner = listener.routes.get(key)!;
    listener.routes.set(key, async (req) => {
      const r = await inner(req);
      const m = JSON.parse(r.body) as Record<string, unknown>;
      delete m['identra_issuer_did'];
      return { ...r, body: JSON.stringify(m) };
    });
    const w = wallet(true);
    const { offerUri, txCode } = await issuer.createOffer({ subjectRef: 'sv001', configurationId: 'bang-tot-nghiep-v1' });
    const resolved = await w.wallet.offers.resolve(offerUri);
    assert.ok(resolved.ok, JSON.stringify(resolved));
    assert.deepEqual(await w.wallet.offers.accept(resolved.offer, { txCode }), { ok: false, code: 'ISSUER_MISMATCH', retryable: false, codeRedeemed: true });
    assert.deepEqual([w.rows.size, w.secrets.size], [0, 0]);
    void world;
  });

  test('the receipt rule: a list on CertNet counts for a declared DID only, and only for iss = that DID', () => {
    const declared = { issuerUri: `${ISSUERS}/truong-did`, issuerDid: DID };
    const x509 = { issuerUri: `${ISSUERS}/truong-mau`, issuerDid: null };
    const c = (o: object) => ({ iss: DID, statusUri: undefined, certnetStatus: true, ...o });
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did' }), declared), true);
    assert.equal(matchesDeclaredIssuer(c({}), declared), true, 'before verification');
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did', iss: OTHER_DID }), declared), false, 'iss is not the declared DID');
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'x509' }), declared), false, 'the X.509 path');
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did', certnetStatus: false }), declared), false, 'no list at all');
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did', certnetStatus: undefined }), declared), false);
    // An X.509 issuer is declared: a DID credential is refused, whatever its status.
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did' }), x509), false);
    assert.equal(matchesDeclaredIssuer(c({ trustPath: 'did', iss: x509.issuerUri }), x509), false);
    assert.equal(matchesDeclaredIssuer({ trustPath: 'x509', iss: x509.issuerUri, statusUri: `${x509.issuerUri}/status/1` }, x509), true, 'the X.509 rule is unchanged');
  });

  test('onlyListsUnavailable: a list on CertNet that could not be read is "not checked yet" on the DID path, never on the X.509 path', () => {
    const checks = (statusCode: string | null) => [
      { id: 'structure', ok: true, code: null }, { id: 'algorithm', ok: true, code: null }, { id: 'did_resolution', ok: true, code: null }, { id: 'signature', ok: true, code: null },
      { id: 'validity_time', ok: true, code: null }, { id: 'credential_type', ok: true, code: null }, { id: 'issuer_trust', ok: true, code: null },
      { id: 'status', ok: statusCode === null, code: statusCode }, { id: 'holder_binding', ok: true, code: null },
    ];
    const result = (trustPath: 'did' | 'x509', status: unknown, statusCode: string | null) =>
      ({ checks: checks(statusCode), credential: { trustPath, iss: trustPath === 'did' ? DID : `${ISSUERS}/truong-mau`, status } }) as never;
    const certnet = { statusListId: LIST_ID, idx: 7 };
    assert.equal(onlyListsUnavailable(result('did', certnet, 'STATUS_UNAVAILABLE')), true);
    assert.equal(onlyListsUnavailable(result('x509', certnet, 'STATUS_UNAVAILABLE')), false, 'a list on CertNet is never an X.509 issuer\'s');
    assert.equal(onlyListsUnavailable(result('did', certnet, 'REVOKED')), false);
    assert.equal(onlyListsUnavailable(result('did', undefined, 'STATUS_UNAVAILABLE')), false);
    assert.equal(onlyListsUnavailable(result('did', { uri: `${ISSUERS}/truong-did/status/1`, idx: 7 }, 'STATUS_UNAVAILABLE')), true, 'the legacy form is unchanged');
    assert.equal(onlyListsUnavailable(result('did', { uri: 'https://elsewhere.example/status/1', idx: 7 }, 'STATUS_UNAVAILABLE')), false);
  });
});
