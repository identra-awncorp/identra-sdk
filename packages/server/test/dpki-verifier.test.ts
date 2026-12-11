// The OpenID4VP verifier identified by its DID (ADR-0020 addendum 2026-12-12, DESIGN B2): construction rules,
// the request object (kid, no x5c, client_id decentralized_identifier:<did>), its name from the CertNet trust
// registry, an end-to-end response from a wallet, and the hourly "still recognised" re-check. The CertNet
// gateway is the FAKE of helpers.ts; keys are generated at run time.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { CompactEncrypt, importJWK, type JWK } from 'jose';
import {
  base64Decode, base64Encode, base64UrlDecode, base64UrlEncode, createCertificateChainValidator, createCertNetDidResolver, createCertNetTrustRegistry, createPresentation, decodeJws, issueDiploma,
  utf8Decode, utf8Encode, VCT, VERIFIER_ROLE_TYPE, verifyJws, type HttpFetch, type Signer, type TrustEntry,
} from '@identra/sdk-core';
import { createWebCryptoSigner, generateWebCryptoKeyPair, webCryptoHasher, webCryptoRandom, webCryptoVerifier } from '@identra/sdk-core/webcrypto';
import { createMemoryStateStore, createPresentationVerifier, TRUST_RECHECK_SECONDS } from '@identra/sdk-server';
import { fakeClock, fakeGateway, newDidSigner } from './helpers.js';

const NOW = new Date('2026-06-01T00:00:00Z');
const VERIFIER_DID = 'did:certnet:local:nhatuyendung0001';
const CLIENT_ID = `decentralized_identifier:${VERIFIER_DID}`;
const NAME = 'Nhà Tuyển Dụng DID Mẫu (TEST)';
const ISS = 'https://api-identra.awncorp.vn/issuers/truong-mau';
const PKI = new URL('../../../.pki/test/', import.meta.url);
const pem = (p: string) => readFileSync(new URL(p, PKI), 'utf8');
const der = (p: string) => base64Decode(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END/.exec(pem(p))![1]!.replace(/\s+/g, ''));
const vcSigner = () => createWebCryptoSigner({ privateKey: pem('leaf/vc.key.pem'), x5c: [base64Encode(der('leaf/vc.cert.pem')), base64Encode(der('ca/issuing/ca.cert.pem'))] });
const vcFingerprint = async () => base64UrlEncode(await webCryptoHasher.sha256(der('leaf/vc.cert.pem')));
const requestX5c = () => [base64Encode(der('leaf/request.cert.pem')), base64Encode(der('ca/issuing/ca.cert.pem'))];
const chainValidator = createCertificateChainValidator({ trustedRoots: [der('ca/root/ca.cert.pem')], verifier: webCryptoVerifier, hasher: webCryptoHasher });
const SCENARIO = { vct: VCT.diploma, claimSets: [['ho_ten', 'nganh', 'hang_tot_nghiep', 'nam_tot_nghiep'], ['ho_ten', 'nganh']], purpose: { vi: 'Ứng tuyển', en: 'Job application' } };
const DIPLOMA = { ho_ten: 'Nguyễn Văn A', ngay_sinh: '2001-02-03', ma_sinh_vien: 'SV1', nganh: 'CNTT', hang_tot_nghiep: 'Giỏi', nam_tot_nghiep: '2024', so_hieu_bang: 'B-1' };
type Payload = { nonce: string; state: string; client_id: string; client_metadata: { jwks: { keys: { kty: string; crv: string; x: string; y: string; kid: string }[] } } };
const headerOf = (jws: string) => JSON.parse(utf8Decode(base64UrlDecode(jws.split('.')[0]!))) as Record<string, unknown>;

/**
 * A DID verifier over the fake gateway. `docPatch` rewrites the DID document the gateway serves (e.g. authentication);
 * the gateway recognises the DID for VERIFIER_ROLE_TYPE unless `recognised` is false.
 */
async function world(o: {
  recognised?: boolean; displayName?: unknown; docPatch?: (doc: Record<string, unknown>) => void; signer?: Signer; registered?: Signer | null; dpki?: boolean; mutate?: (s: Signer) => Signer;
} = {}) {
  const clock = fakeClock(NOW);
  const gateway = fakeGateway();
  const signer = o.signer ?? (await newDidSigner(VERIFIER_DID));
  if (o.registered !== null) gateway.register(o.registered ?? signer);
  gateway.state.vcTypes = o.recognised === false ? [VCT.diploma] : [VERIFIER_ROLE_TYPE];
  if ('displayName' in o) gateway.state.displayName = o.displayName;
  const state = { docPatch: o.docPatch };
  const fetch: HttpFetch = async (url, init) => {
    const r = await gateway.fetch(url, init);
    if (!state.docPatch || !new URL(url).pathname.startsWith('/v1/dids/')) return r;
    const body = JSON.parse(await r.text()) as { document?: Record<string, unknown> };
    if (body.document) state.docPatch(body.document);
    return { status: r.status, headers: r.headers, text: async () => JSON.stringify(body) };
  };
  const dpki = {
    resolver: createCertNetDidResolver({ gatewayUrl: gateway.base, network: 'local', fetch, clock }),
    trustRegistry: createCertNetTrustRegistry({ gatewayUrl: gateway.base, network: 'local', fetch: gateway.fetch }),
  };
  const entries = new Map<string, TrustEntry | null>([[await vcFingerprint(), { maToChuc: 'VATVN-0100000001', ten: 'Trường Mẫu', mucDich: 'vc', vct: [VCT.diploma] }]]);
  const trustRegistry = { lookup: async (fp: string) => entries.get(fp) ?? null };
  const build = () => createPresentationVerifier({
    apiOrigin: 'https://api-identra.awncorp.vn', signer: o.mutate ? o.mutate(signer) : signer,
    verification: { verifier: webCryptoVerifier, hasher: webCryptoHasher, chainValidator, trustRegistry, statusChecker: { check: async () => 'valid' }, supportedVcts: [VCT.diploma], ...(o.dpki === false ? {} : { dpki }) },
    random: webCryptoRandom, clock, store: createMemoryStateStore(clock), scenarios: { 'ung-tuyen': SCENARIO },
  });
  return { clock, gateway, signer, dpki, state, build, verifier: undefined as Awaited<ReturnType<typeof build>> | undefined };
}
async function started(o: Parameters<typeof world>[0] = {}) {
  const w = await world(o);
  const verifier = await w.build();
  const holder = await createWebCryptoSigner(await generateWebCryptoKeyPair());
  const credential = await issueDiploma({
    signer: await vcSigner(), hasher: webCryptoHasher, random: webCryptoRandom, clock: w.clock, iss: ISS, cnfJwk: holder.publicJwk, status: { idx: 7, uri: `${ISS}/status/1` }, claims: DIPLOMA,
  });
  const session = async () => {
    const r = await verifier.createSession({ scenario: 'ung-tuyen' });
    assert.ok(r.ok);
    const jwt = (await verifier.requestObject(r.session.requestId))!.body;
    return { ...r.session, jwt, payload: JSON.parse(utf8Decode(base64UrlDecode(jwt.split('.')[1]!))) as Payload };
  };
  const answer = async (s: Awaited<ReturnType<typeof session>>, audience: string) => {
    const vp = await createPresentation({ compact: credential, disclose: SCENARIO.claimSets[1]!, holderSigner: holder, audience, nonce: s.payload.nonce, now: w.clock.now(), hasher: webCryptoHasher });
    const { kty, crv, x, y, kid } = s.payload.client_metadata.jwks.keys[0]!;
    const jwe = await new CompactEncrypt(utf8Encode(JSON.stringify({ vp_token: { credential: [vp] }, state: s.payload.state }))).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid }).encrypt(await importJWK({ kty, crv, x, y } as JWK, 'ECDH-ES'));
    return (await verifier.handleResponse(s.requestId, { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `response=${jwe}` }))!;
  };
  return { ...w, verifier, session, answer };
}

describe('a verifier with a DID signer', () => {
  test('clientId is decentralized_identifier:<did>, did is set, the name is the registry\'s (sanitised); the request is asked for VERIFIER_ROLE_TYPE', async () => {
    const w = await started({ displayName: `  ${NAME}  ` });
    assert.deepEqual([w.verifier.clientId, w.verifier.did, w.verifier.name], [CLIENT_ID, VERIFIER_DID, NAME]);
    assert.ok(w.gateway.state.calls.some((u) => u.includes('/v1/trust-registry/issuers/') && u.includes(encodeURIComponent(VERIFIER_ROLE_TYPE))));
    assert.ok(w.gateway.state.calls.every((u) => !u.includes('/v1/trust-registry/issuers/') || u.endsWith(`vcType=${encodeURIComponent(VERIFIER_ROLE_TYPE)}`)));
  });

  test('the name is the DID when the registry has no usable one', async () => {
    for (const displayName of [undefined, null, '', 42, 'x'.repeat(121), 'Nhà‮ gnỜ', 'Nhà\n']) {
      const w = await started({ displayName });
      assert.deepEqual([w.verifier.clientId, w.verifier.name], [CLIENT_ID, VERIFIER_DID], JSON.stringify(displayName));
    }
  });

  test('construction fails when the DID is not recognised for VERIFIER_ROLE_TYPE (another type, rejected, unknown) or the registry does not answer', async () => {
    await assert.rejects((await world({ recognised: false })).build(), /not recognised as a verifier/);
    const rejected = await world();
    rejected.gateway.state.recognition = 'rejected';
    await assert.rejects(rejected.build(), /not recognised as a verifier/);
    const unknown = await world();
    unknown.gateway.state.vcTypes = [];
    await assert.rejects(unknown.build(), /not recognised as a verifier/);
    const down = await world();
    down.gateway.state.tirDown = true;
    await assert.rejects(down.build());
  });

  test('construction fails when the signer key is not an authentication key of the DID (only in assertionMethod, or listed for another key)', async () => {
    await assert.rejects((await world({ docPatch: (d) => (d['authentication'] = []) })).build(), /not an authentication key.*KEY_NOT_FOUND/);
    await assert.rejects((await world({ docPatch: (d) => (d['authentication'] = [`${VERIFIER_DID}#key-2`]) })).build(), /not an authentication key.*KEY_NOT_FOUND/);
    await assert.rejects((await world({ docPatch: (d) => delete d['authentication'] })).build(), /not an authentication key/);
    // The same document with the key in authentication builds.
    assert.equal((await (await world({ docPatch: (d) => (d['authentication'] = [`${VERIFIER_DID}#key-1`]) })).build()).clientId, CLIENT_ID);
  });

  test('construction fails when the signer public key is not the one of the document, or the DID is unknown to CertNet', async () => {
    const other = await newDidSigner(VERIFIER_DID);
    await assert.rejects((await world({ registered: other })).build(), /differs from the key/);
    await assert.rejects((await world({ registered: null })).build(), /not an authentication key.*DID_RESOLUTION_FAILED/);
  });

  test('construction fails without verification.dpki, with an x5c next to the DID kid, with a kid that is not a did:certnet DID URL, or with another alg', async () => {
    await assert.rejects((await world({ dpki: false })).build(), /needs verification\.dpki/);
    const signer = await newDidSigner(VERIFIER_DID);
    await assert.rejects((await world({ signer, mutate: (s) => ({ ...s, x5c: requestX5c() }) })).build(), TypeError);
    for (const kid of ['did:web:example.com#key-1', 'did:certnet:local:a.b#key-1', 'did:certnet:testnet:nhatuyendung0001#key-1']) {
      const bad = Object.assign(await newDidSigner(VERIFIER_DID), { kid });
      await assert.rejects((await world({ signer: bad, registered: signer })).build(), kid.startsWith('did:certnet:testnet') ? Error : TypeError, kid);
    }
    await assert.rejects((await world({ signer, mutate: (s) => ({ ...s, kid: 'key-1' }) })).build(), TypeError, 'neither x5c nor a DID kid');
    await assert.rejects((await world({ signer, mutate: (s) => ({ ...s, alg: 'ES384' as never }) })).build(), TypeError);
  });

  test('the request object: kid and no x5c in the header, signed by the DID key, client_id in the payload is the DID client id', async () => {
    const w = await started();
    const s = await w.session();
    const header = headerOf(s.jwt);
    assert.deepEqual(header, { typ: 'oauth-authz-req+jwt', alg: 'ES256', kid: w.signer.kid });
    assert.equal('x5c' in header, false);
    assert.equal(s.payload.client_id, CLIENT_ID);
    assert.match(s.qr, /^openid4vp:\/\/\?client_id=decentralized_identifier%3Adid%3Acertnet%3Alocal%3Anhatuyendung0001&request_uri=/);
    const decoded = decodeJws(s.jwt, 16_384);
    assert.ok(decoded.ok);
    assert.equal(await verifyJws(decoded.jws, w.signer.publicJwk, webCryptoVerifier), null);
  });

  test('end to end: a wallet response with aud = the DID client id is accepted; the bare DID, an x509_hash or another DID as aud is refused and the session stays open', async () => {
    const w = await started({ displayName: NAME });
    const s = await w.session();
    for (const audience of [VERIFIER_DID, `x509_hash:${'A'.repeat(43)}`, 'decentralized_identifier:did:certnet:local:khacdid0002']) {
      const refused = await w.answer(s, audience);
      assert.equal(refused.response.status, 400, audience);
      assert.equal(refused.outcome.final, false, audience);
    }
    assert.equal((await w.verifier.session(s.id))?.status, 'request_retrieved');
    const good = await w.answer(s, CLIENT_ID);
    assert.deepEqual([good.response.status, good.outcome], [200, { sessionId: s.id, final: true, ok: true }]);
    const done = (await w.verifier.session(s.id))!;
    assert.equal(done.status, 'verified');
    assert.deepEqual(done.result?.claims, { ho_ten: DIPLOMA.ho_ten, nganh: DIPLOMA.nganh });
    assert.equal(done.verifier.name, NAME);
  });
});

describe('the hourly "still recognised" re-check of a DID verifier', () => {
  test('recognition withdrawn: sessions are still created within the hour, then verifier_not_listed; restored: created again', async () => {
    const w = await started();
    w.gateway.state.vcTypes = [];
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, true, 'not re-checked yet');
    w.clock.advance(TRUST_RECHECK_SECONDS - 1);
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, true, 'one second before the hour');
    w.clock.advance(1);
    assert.deepEqual(await w.verifier.createSession({ scenario: 'ung-tuyen' }), { ok: false, reason: 'verifier_not_listed' });
    w.gateway.state.vcTypes = [VERIFIER_ROLE_TYPE];
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, false, 'asked at most once an hour');
    w.clock.advance(TRUST_RECHECK_SECONDS);
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, true);
  });

  test('"rejected" and "unrecognized" by the registry both end it; the name follows the registry', async () => {
    const w = await started();
    w.gateway.state.displayName = 'Tên mới';
    w.clock.advance(TRUST_RECHECK_SECONDS);
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, true);
    assert.equal(w.verifier.name, 'Tên mới');
    for (const recognition of ['rejected', 'unrecognized']) {
      const v = await started();
      v.gateway.state.recognition = recognition;
      v.clock.advance(TRUST_RECHECK_SECONDS);
      assert.deepEqual(await v.verifier.createSession({ scenario: 'ung-tuyen' }), { ok: false, reason: 'verifier_not_listed' }, recognition);
    }
  });

  test('a registry that does not answer keeps the last answer (listed) and is asked again next time', async () => {
    const w = await started();
    w.gateway.state.tirDown = true;
    w.clock.advance(TRUST_RECHECK_SECONDS);
    assert.equal((await w.verifier.createSession({ scenario: 'ung-tuyen' })).ok, true, 'unreadable: still listed');
    w.gateway.state.tirDown = false;
    w.gateway.state.vcTypes = [];
    assert.deepEqual(await w.verifier.createSession({ scenario: 'ung-tuyen' }), { ok: false, reason: 'verifier_not_listed' }, 'the failed re-check did not count as a check');
  });
});
