// The did:certnet resolver and the CertNet trust registry (ADR-0020 decisions 4, 5, 9, 11-13 and 15)
// against a scripted gateway whose answers follow the CertNet contract 0.2.0 (3-openapi-0.2.0.yaml),
// the 0.2.0 test vectors (2-test-vectors.md) as parsing fixtures, and the display-name rule.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  createCertNetDidResolver, createCertNetTrustRegistry, createMappedFetch, DID_CERTNET_ERRORS, isCertNetDid, isDidStatusListUri,
  ISSUER_DISPLAY_NAME_MAX_LENGTH, resolveDidVerificationKey, sanitizeIssuerDisplayName, TrustListUnavailableError, VCT, type DidResolutionResult,
} from '@identra/sdk-core';
import { sanitizeIssuerDisplayName as fromTextEntry } from '@identra/sdk-core/text';
import { NOW } from './helpers/pki.js';
import { fakeClock, ok, scriptedFetch, type Route } from './helpers/lists.js';
import { DID, didBody, didUrl, DISPLAY_NAME, ED25519_JWK, GATEWAY, issuerSigner, KID, json, OTHER_DID, tirBody, tirUrl } from './helpers/dpki.js';

function resolverWith(routes: Record<string, Route | (() => Route)>, o: { cacheSeconds?: number; clock?: ReturnType<typeof fakeClock>; maxEntries?: number } = {}) {
  const clock = o.clock ?? fakeClock();
  const s = scriptedFetch(routes);
  const resolver = createCertNetDidResolver({
    gatewayUrl: GATEWAY, network: 'local', fetch: s.fetch, clock,
    ...(o.cacheSeconds !== undefined ? { cacheSeconds: o.cacheSeconds } : {}), ...(o.maxEntries !== undefined ? { maxEntries: o.maxEntries } : {}),
  });
  return { resolver, clock, ...s };
}
const errorOf = (r: DidResolutionResult) => r.didResolutionMetadata.error ?? null;

describe('did:certnet resolver', () => {
  test('resolves a contract-shaped answer with one GET of the encoded DID (5 s, 64 KiB)', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()) });
    const r = await w.resolver.resolve(DID);
    assert.equal(errorOf(r), null);
    assert.equal(r.didDocument?.id, DID);
    assert.deepEqual(r.didDocument?.assertionMethod, [KID]);
    assert.deepEqual(w.calls, [{ url: `${GATEWAY}/v1/dids/did%3Acertnet%3Alocal%3Aa1b2c3d4e5f67890`, timeoutMs: 5000, maxBytes: 65_536 }]);
  });

  test('refuses, before any request, DIDs that are not did:certnet of the configured network', async () => {
    const w = resolverWith({});
    for (const did of ['did:certnet:a1b2', 'did:certnet:devnet:a1b2', 'did:certnet:local:', 'did:certnet:local:a.b', 'did:certnet:local:a%3Ab', 'did:certnet:local:a b',
      'did:certnet:local:ab#key-1', 'did:web:example.com', 'did:certnet:testnet:a1b2', 'did:certnet:mainnet:a1b2', 42, undefined]) {
      assert.equal(errorOf(await w.resolver.resolve(did as string)), DID_CERTNET_ERRORS.invalidDid, String(did));
    }
    assert.equal(w.calls.length, 0);
    assert.equal(isCertNetDid('did:certnet:testnet:z6MkSampleResolver001'), true);
    assert.equal(isCertNetDid('did:certnet:testnet:z6MkSampleResolver001', 'local'), false);
  });

  test('versionTime is an explicit failure, never ignored, and makes no request', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()) });
    const r = await w.resolver.resolve(DID, { versionTime: '2026-11-01T00:00:00Z' });
    assert.equal(errorOf(r), DID_CERTNET_ERRORS.versionTimeNotSupported);
    assert.equal(r.didDocument, null);
    assert.equal(w.calls.length, 0);
  });

  test('404, 410 and 422 are definitive failures', async () => {
    for (const [status, error] of [[404, DID_CERTNET_ERRORS.notFound], [410, DID_CERTNET_ERRORS.deactivated], [422, DID_CERTNET_ERRORS.invalidDid]] as const) {
      const w = resolverWith({ [didUrl(DID)]: { status, body: JSON.stringify({ code: 'DID_NOT_FOUND', message: 'x' }) } });
      assert.equal(errorOf(await w.resolver.resolve(DID)), error, String(status));
    }
  });

  test('5xx, other statuses, timeout, rejection, oversized and non-JSON bodies are "temporarily unavailable"', async () => {
    const answers: Route[] = [
      { status: 503, body: '{"code":"CHAIN_UNAVAILABLE","message":"x"}' }, { status: 500, body: '' }, { status: 501, body: '' },
      { status: 302, body: '' }, { status: 201, body: JSON.stringify(didBody()) }, { status: 400, body: '' },
      new Error('timeout after 5000 ms'), new Error('ECONNREFUSED'),
      ok(JSON.stringify({ ...didBody(), pad: 'a'.repeat(65_536) })), ok('ứ'.repeat(30_000)), ok('<html>'), ok(''),
    ];
    for (const a of answers) {
      const w = resolverWith({ [didUrl(DID)]: a });
      const r = await w.resolver.resolve(DID);
      assert.equal(errorOf(r), DID_CERTNET_ERRORS.unavailable, a instanceof Error ? a.message : `${a.status} ${a.body.slice(0, 20)}`);
      assert.equal(r.didDocument, null);
    }
  });

  test('a 200 JSON answer that breaks the contract is a definitive failure', async () => {
    const vm = didBody().document.verificationMethod[0]!;
    const broken: [string, unknown][] = [
      ['not an object', [didBody()]],
      ['did of another DID', didBody({ top: { did: OTHER_DID } })],
      ['did missing', didBody({ top: { did: undefined } })],
      ['document.id of another DID', didBody({ document: { id: OTHER_DID } })],
      ['document missing', didBody({ top: { document: undefined } })],
      ['verificationMethod missing', didBody({ document: { verificationMethod: undefined } })],
      ['method controlled by another DID', didBody({ document: { verificationMethod: [{ ...vm, controller: OTHER_DID }] } })],
      ['method id of another DID', didBody({ document: { verificationMethod: [{ ...vm, id: `${OTHER_DID}#key-1` }] } })],
      ['method id equal to the DID', didBody({ document: { verificationMethod: [{ ...vm, id: DID }] } })],
      ['a second foreign method', didBody({ document: { verificationMethod: [vm, { ...vm, id: `${DID}#key-2`, controller: OTHER_DID }] } })],
      ['method without publicKeyJwk', didBody({ document: { verificationMethod: [{ ...vm, publicKeyJwk: undefined }] } })],
      ['method without type', didBody({ document: { verificationMethod: [{ ...vm, type: undefined }] } })],
      ['two methods with one id', didBody({ document: { verificationMethod: [vm, vm] } })],
      ['assertionMethod not a list of strings', didBody({ document: { assertionMethod: KID } })],
      ['authentication with an object', didBody({ document: { authentication: [{ id: KID }] } })],
      ['@context a string', didBody({ document: { '@context': 'https://www.w3.org/ns/did/v1' } })],
      ['metadata not an object', didBody({ top: { metadata: 'deactivated' } })],
      ['metadata.deactivated not a boolean', didBody({ metadata: { deactivated: 'true' } })],
    ];
    for (const [name, body] of broken) {
      const w = resolverWith({ [didUrl(DID)]: json(body) });
      assert.equal(errorOf(await w.resolver.resolve(DID)), DID_CERTNET_ERRORS.invalidDidDocument, name);
    }
    const w = resolverWith({ [didUrl(DID)]: json(didBody({ metadata: { deactivated: true } })) });
    assert.equal(errorOf(await w.resolver.resolve(DID)), DID_CERTNET_ERRORS.deactivated, 'metadata.deactivated');
  });

  test('gateway URL with a path prefix, and the development origin mapping', async () => {
    const s = scriptedFetch({ [`http://127.0.0.1:8000/certnet/v1/dids/${encodeURIComponent(DID)}`]: json(didBody()) });
    const fetch = createMappedFetch(s.fetch, { 'https://gateway.certnet.test': 'http://127.0.0.1:8000' });
    const resolver = createCertNetDidResolver({ gatewayUrl: `${GATEWAY}/certnet/`, network: 'local', fetch, clock: fakeClock() });
    assert.equal(errorOf(await resolver.resolve(DID)), null);
  });

  test('bad options are TypeErrors', () => {
    const base = { gatewayUrl: GATEWAY, network: 'local' as const, fetch: scriptedFetch({}).fetch, clock: fakeClock() };
    for (const gatewayUrl of ['http://gateway.certnet.test', 'https://gateway.certnet.test?x=1', 'https://gateway.certnet.test#f', 'https://u@gateway.certnet.test',
      'https://gateway.certnet.test/a/../b', 'https://gateway.certnet.test/%2e', 'gateway.certnet.test', '']) {
      assert.throws(() => createCertNetDidResolver({ ...base, gatewayUrl }), TypeError, gatewayUrl);
      assert.throws(() => createCertNetTrustRegistry({ ...base, gatewayUrl }), TypeError, gatewayUrl);
    }
    assert.throws(() => createCertNetDidResolver({ ...base, network: 'devnet' as never }), TypeError);
    assert.throws(() => createCertNetDidResolver({ ...base, cacheSeconds: 301 }), TypeError);
    assert.throws(() => createCertNetDidResolver({ ...base, cacheSeconds: -1 }), TypeError);
    assert.throws(() => createCertNetDidResolver({ ...base, clock: undefined as never }), TypeError);
    assert.throws(() => createCertNetDidResolver({ ...base, maxEntries: 0 }), TypeError);
  });
});

describe('did:certnet resolver against contract 0.2.0', () => {
  // 2-test-vectors.md section 1.1: the P-256 fixture of the Identra DPKI flow, as the gateway answers it.
  const VECTOR_DID = 'did:certnet:testnet:zDnaSampleP256Issuer01';
  const VECTOR_KID = `${VECTOR_DID}#key-1`;
  const VECTOR_JWK = { kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY', y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' };
  const vectorBody = (patch: Record<string, unknown> = {}) => ({
    did: VECTOR_DID,
    document: {
      '@context': ['https://www.w3.org/ns/did/v1'], id: VECTOR_DID,
      verificationMethod: [{ id: VECTOR_KID, type: 'JsonWebKey2020', controller: VECTOR_DID, publicKeyJwk: VECTOR_JWK }],
      authentication: [VECTOR_KID], assertionMethod: [VECTOR_KID],
    },
    metadata: { created: '2026-11-13T00:00:00Z', updated: '2026-11-13T00:00:00Z', deactivated: false, versionId: 1, controllerAddress: 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p' },
    chain: { blockHeight: 128 },
    ...patch,
  });
  const testnet = (route: Route) => {
    const s = scriptedFetch({ [`${GATEWAY}/v1/dids/${encodeURIComponent(VECTOR_DID)}`]: route });
    return { resolver: createCertNetDidResolver({ gatewayUrl: GATEWAY, network: 'testnet', fetch: s.fetch, clock: fakeClock() }), ...s };
  };

  test('the P-256 test vector parses: its key is the assertionMethod key of key-1; one GET of the bare DID URL, no versionTime, versionId or prove', async () => {
    const w = testnet(json(vectorBody()));
    const r = await w.resolver.resolve(VECTOR_DID);
    assert.equal(errorOf(r), null);
    assert.deepEqual(r.didDocument?.verificationMethod, [{ id: VECTOR_KID, type: 'JsonWebKey2020', controller: VECTOR_DID, publicKeyJwk: VECTOR_JWK }]);
    assert.deepEqual(r.didDocumentMetadata, { created: '2026-11-13T00:00:00Z', updated: '2026-11-13T00:00:00Z', versionId: 1, deactivated: false, controllerAddress: 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p' });
    assert.deepEqual(await resolveDidVerificationKey(VECTOR_KID, w.resolver), { ok: true, publicJwk: VECTOR_JWK });
    assert.deepEqual(w.calls.map((c) => c.url), [`${GATEWAY}/v1/dids/did%3Acertnet%3Atestnet%3AzDnaSampleP256Issuer01`]);
  });

  test('chain and a Merkle proof are tolerated and never used: whatever they hold, the same document', async () => {
    const plain = (await testnet(json(vectorBody())).resolver.resolve(VECTOR_DID)).didDocument;
    for (const patch of [
      { proof: { height: 128, key: '00ff', ops: { ops: [{ type: 'ics23:iavl', key: 'x', data: 'y' }] } } },
      { proof: 'not even an object', chain: { blockHeight: 'high' } },
      { chain: undefined }, { chain: null, proof: null }, { chain: { blockHeight: -1, appHash: 'ff' } },
    ]) {
      const r = await testnet(json(vectorBody(patch))).resolver.resolve(VECTOR_DID);
      assert.equal(errorOf(r), null, JSON.stringify(patch));
      assert.deepEqual(r.didDocument, plain, JSON.stringify(patch));
      assert.equal('proof' in r.didDocumentMetadata || 'chain' in r.didDocumentMetadata, false);
    }
  });

  test('versionTime is refused with the decision-12 reason, before any request', async () => {
    const w = testnet(json(vectorBody()));
    const r = await w.resolver.resolve(VECTOR_DID, { versionTime: '2026-11-01T00:00:00Z' });
    assert.equal(errorOf(r), DID_CERTNET_ERRORS.versionTimeNotSupported);
    assert.match(r.didResolutionMetadata.message ?? '', /only the current DID document/);
    assert.doesNotMatch(r.didResolutionMetadata.message ?? '', /501/);
    assert.equal(w.calls.length, 0);
  });

  test('deactivated: 410 DID_DEACTIVATED, metadata.deactivated or document.deactivated true; a non-boolean flag in either place is a malformed answer', async () => {
    assert.equal(errorOf(await testnet({ status: 410, body: '{"code":"DID_DEACTIVATED","message":"x"}' }).resolver.resolve(VECTOR_DID)), DID_CERTNET_ERRORS.deactivated);
    const doc = vectorBody().document;
    for (const body of [vectorBody({ metadata: { ...vectorBody().metadata, deactivated: true } }), vectorBody({ document: { ...doc, deactivated: true } })]) {
      const r = await testnet(json(body)).resolver.resolve(VECTOR_DID);
      assert.deepEqual([errorOf(r), r.didDocument], [DID_CERTNET_ERRORS.deactivated, null]);
    }
    for (const bad of ['true', 1, null, {}]) {
      assert.equal(errorOf(await testnet(json(vectorBody({ document: { ...doc, deactivated: bad } }))).resolver.resolve(VECTOR_DID)), DID_CERTNET_ERRORS.invalidDidDocument, `document ${JSON.stringify(bad)}`);
      assert.equal(errorOf(await testnet(json(vectorBody({ metadata: { deactivated: bad } }))).resolver.resolve(VECTOR_DID)), DID_CERTNET_ERRORS.invalidDidDocument, `metadata ${JSON.stringify(bad)}`);
    }
    assert.equal(errorOf(await testnet(json(vectorBody({ document: { ...doc, deactivated: false } }))).resolver.resolve(VECTOR_DID)), null, 'false in both');
  });

  test('429 is "temporarily unavailable", like 503, and is not cached', async () => {
    const w = testnet({ status: 429, body: '{"code":"INTERNAL_ERROR","message":"slow down"}' });
    assert.equal(errorOf(await w.resolver.resolve(VECTOR_DID)), DID_CERTNET_ERRORS.unavailable);
    w.routes[`${GATEWAY}/v1/dids/${encodeURIComponent(VECTOR_DID)}`] = json(vectorBody());
    assert.equal(errorOf(await w.resolver.resolve(VECTOR_DID)), null);
  });

  test('a document with several methods, one of them Ed25519 (the 0.2.0 vector key), resolves whole; each kid gets its own answer', async () => {
    const ed = `${DID}#key-ed`;
    const key2 = `${DID}#key-2`;
    const mixed = didBody({
      document: {
        verificationMethod: [
          ...didBody().document.verificationMethod,
          { id: ed, type: 'JsonWebKey2020', controller: DID, publicKeyJwk: ED25519_JWK },
          { id: key2, type: 'JsonWebKey2020', controller: DID, publicKeyJwk: issuerSigner.publicJwk },
        ],
        authentication: [KID, ed, key2], assertionMethod: [KID, ed],
      },
    });
    const w = resolverWith({ [didUrl(DID)]: json(mixed) });
    const r = await w.resolver.resolve(DID);
    assert.equal(errorOf(r), null);
    assert.deepEqual(r.didDocument?.verificationMethod?.map((m) => m.id), [KID, ed, key2]);
    assert.deepEqual(await resolveDidVerificationKey(KID, w.resolver), { ok: true, publicJwk: issuerSigner.publicJwk });
    assert.equal((await resolveDidVerificationKey(ed, w.resolver) as { code?: string }).code, 'ALG_NOT_ALLOWED');
    assert.equal((await resolveDidVerificationKey(key2, w.resolver) as { code?: string }).code, 'KEY_NOT_FOUND', 'a method outside assertionMethod');
    assert.equal((await resolveDidVerificationKey(`${DID}#key-gone`, w.resolver) as { code?: string }).code, 'KEY_NOT_FOUND', 'no such method');
  });
});

describe('did:certnet resolver cache', () => {
  test('a second resolution within 60 s makes no request; after 60 s it does', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()) });
    await w.resolver.resolve(DID);
    w.clock.advance(59);
    assert.equal(errorOf(await w.resolver.resolve(DID)), null);
    assert.equal(w.calls.length, 1);
    w.clock.advance(1);
    await w.resolver.resolve(DID);
    assert.equal(w.calls.length, 2);
  });

  test('failures are never cached: 404 then 200, 503 then 200', async () => {
    for (const first of [{ status: 404, body: '' }, { status: 503, body: '' }]) {
      const w = resolverWith({ [didUrl(DID)]: first });
      assert.notEqual(errorOf(await w.resolver.resolve(DID)), null);
      w.routes[didUrl(DID)] = json(didBody());
      assert.equal(errorOf(await w.resolver.resolve(DID)), null);
      assert.equal(w.calls.length, 2);
    }
  });

  test('a clock stepped back makes the entry stale; cacheSeconds bounds the age; 0 disables the cache', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()) });
    await w.resolver.resolve(DID);
    w.clock.advance(-1);
    await w.resolver.resolve(DID);
    assert.equal(w.calls.length, 2, 'stepped back');
    const capped = resolverWith({ [didUrl(DID)]: json(didBody()) }, { cacheSeconds: 300 });
    await capped.resolver.resolve(DID);
    capped.clock.advance(299);
    await capped.resolver.resolve(DID);
    capped.clock.advance(1);
    await capped.resolver.resolve(DID);
    assert.equal(capped.calls.length, 2, '300 s');
    const none = resolverWith({ [didUrl(DID)]: json(didBody()) }, { cacheSeconds: 0 });
    await none.resolver.resolve(DID);
    await none.resolver.resolve(DID);
    assert.equal(none.calls.length, 2, 'no cache');
  });

  test('callers get copies: changing a result does not change the cache', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()) });
    const first = await w.resolver.resolve(DID);
    first.didDocument!.assertionMethod!.push(`${DID}#evil`);
    assert.deepEqual((await w.resolver.resolve(DID)).didDocument!.assertionMethod, [KID]);
  });

  test('concurrent resolutions of one uncached DID share one request; a shared failure is not cached', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()), [didUrl(OTHER_DID)]: json(didBody({ did: OTHER_DID })) });
    const results = await Promise.all([w.resolver.resolve(DID), w.resolver.resolve(DID), w.resolver.resolve(DID), w.resolver.resolve(OTHER_DID)]);
    assert.deepEqual(results.map(errorOf), [null, null, null, null]);
    assert.equal(w.calls.length, 2, 'one request per DID');
    results[0]!.didDocument!.assertionMethod!.push(`${DID}#evil`);
    assert.deepEqual(results[1]!.didDocument!.assertionMethod, [KID], 'each caller still gets its own copy');
    const down = resolverWith({ [didUrl(DID)]: { status: 503, body: '' } });
    const failed = await Promise.all([down.resolver.resolve(DID), down.resolver.resolve(DID)]);
    assert.deepEqual(failed.map(errorOf), [DID_CERTNET_ERRORS.unavailable, DID_CERTNET_ERRORS.unavailable]);
    assert.equal(down.calls.length, 1);
    down.routes[didUrl(DID)] = json(didBody());
    assert.equal(errorOf(await down.resolver.resolve(DID)), null);
    assert.equal(down.calls.length, 2, 'the failure was not cached');
  });

  test('the least recently used DID is dropped first: one in constant use stays cached', async () => {
    const THIRD = 'did:certnet:local:third0001';
    const w = resolverWith({ [didUrl(DID)]: json(didBody()), [didUrl(OTHER_DID)]: json(didBody({ did: OTHER_DID })), [didUrl(THIRD)]: json(didBody({ did: THIRD })) }, { maxEntries: 2 });
    await w.resolver.resolve(DID);
    await w.resolver.resolve(OTHER_DID);
    await w.resolver.resolve(DID); // a hit: DID is now the most recently used
    await w.resolver.resolve(THIRD); // full: drops OTHER_DID, not DID
    await w.resolver.resolve(DID);
    assert.equal(w.calls.length, 3, 'DID still cached');
    await w.resolver.resolve(OTHER_DID);
    assert.equal(w.calls.length, 4, 'OTHER_DID was dropped');
  });

  test('at most maxEntries DIDs are held', async () => {
    const w = resolverWith({ [didUrl(DID)]: json(didBody()), [didUrl(OTHER_DID)]: json(didBody({ did: OTHER_DID })) }, { maxEntries: 1 });
    await w.resolver.resolve(DID);
    await w.resolver.resolve(OTHER_DID);
    await w.resolver.resolve(DID);
    assert.equal(w.calls.length, 3);
  });
});

describe('CertNet trust registry', () => {
  const registryWith = (routes: Record<string, Route | (() => Route)>) => {
    const s = scriptedFetch(routes);
    return { registry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: 'local', fetch: s.fetch }), ...s };
  };
  const lookup = (body: unknown, at = NOW, vct: string = VCT.diploma) => registryWith({ [tirUrl(DID, vct)]: json(body) }).registry.lookupIssuer(DID, vct, at);
  const s = (ms: number) => new Date(NOW.getTime() + ms).toISOString();

  test('a recognised issuer for exactly this vct, with one GET of the encoded DID and vcType', async () => {
    const w = registryWith({ [tirUrl(DID)]: json(tirBody()) });
    assert.deepEqual(await w.registry.lookupIssuer(DID, VCT.diploma, NOW), { trusted: true, displayName: DISPLAY_NAME });
    assert.deepEqual(w.calls, [{ url: `${GATEWAY}/v1/trust-registry/issuers/did%3Acertnet%3Alocal%3Aa1b2c3d4e5f67890?vcType=https%3A%2F%2Fidentra.awncorp.vn%2Fvct%2Fbang-tot-nghiep%2Fv1`, timeoutMs: 5000, maxBytes: 65_536 }]);
  });

  test('not trusted: 404, rejected, another type, vct compared exactly, no vcTypes', async () => {
    assert.equal((await registryWith({ [tirUrl(DID)]: { status: 404, body: '{"code":"ISSUER_NOT_FOUND","message":"x"}' } }).registry.lookupIssuer(DID, VCT.diploma, NOW)).trusted, false);
    for (const patch of [{ recognition: 'rejected', reason: 'withdrawn' }, { vcTypes: ['UniversityDegreeCredential'] }, { vcTypes: [`${VCT.diploma}/x`] },
      { vcTypes: [VCT.diploma.toUpperCase()] }, { vcTypes: [] }, { vcTypes: undefined }]) {
      assert.equal((await lookup(tirBody(patch))).trusted, false, JSON.stringify(patch));
    }
  });

  test('the validity window, when present and not null, with 60 s skew', async () => {
    assert.equal((await lookup(tirBody({ validFrom: null, validUntil: null }))).trusted, true);
    assert.equal((await lookup(tirBody({ validFrom: s(60_000), validUntil: s(3600_000) }))).trusted, true, 'starts within the skew');
    assert.equal((await lookup(tirBody({ validFrom: s(61_000) }))).trusted, false, 'not yet valid');
    assert.equal((await lookup(tirBody({ validUntil: s(-60_000) }))).trusted, true, 'ended within the skew');
    assert.equal((await lookup(tirBody({ validUntil: s(-61_000) }))).trusted, false, 'expired');
    assert.equal((await lookup(tirBody({ validUntil: '2026-06-01T07:00:30+07:00' }))).trusted, true, 'offset form');
    assert.equal((await lookup(tirBody({ validUntil: '2026-06-01T06:58:58.999999999+07:00' }))).trusted, false, 'nanoseconds and offset');
  });

  test('a date-time that names no real instant, or an offset out of range, is no usable answer', async () => {
    for (const patch of [
      { validUntil: '2026-02-30T00:00:00Z' }, { validFrom: '2026-01-01T24:00:00Z' }, { validUntil: '2026-12-31T23:59:60Z' }, { validFrom: '0050-01-01T00:00:00Z' },
      { validFrom: '2026-01-01T00:00:00+24:00' }, { validUntil: '2027-01-01T00:00:00+00:60' }, { validFrom: '2026-01-01T00:00:00-24:00' },
    ]) {
      await assert.rejects(lookup(tirBody(patch)), TrustListUnavailableError, JSON.stringify(patch));
    }
    assert.equal((await lookup(tirBody({ validFrom: '2026-01-01T00:00:00+23:59', validUntil: '2027-01-01T00:00:00-23:59' }))).trusted, true, 'the largest offsets');
  });

  test('no usable answer rejects with TrustListUnavailableError', async () => {
    const answers: Route[] = [
      { status: 503, body: '' }, { status: 500, body: '' }, { status: 302, body: '' }, { status: 201, body: JSON.stringify(tirBody()) },
      new Error('timeout after 5000 ms'), ok('not json'), ok(JSON.stringify({ ...tirBody(), pad: 'a'.repeat(65_536) })),
      json(tirBody({ issuerDid: OTHER_DID })), json(tirBody({ issuerDid: undefined })), json(tirBody({ recognition: 'pending' })),
      json(tirBody({ vcTypes: VCT.diploma })), json(tirBody({ validUntil: '2026-02-30T00:00:00Z' })), json(tirBody({ validFrom: 1767225600 })), json([tirBody()]),
    ];
    for (const a of answers) {
      const w = registryWith({ [tirUrl(DID)]: a });
      await assert.rejects(w.registry.lookupIssuer(DID, VCT.diploma, NOW), TrustListUnavailableError, a instanceof Error ? a.message : `${a.status} ${a.body.slice(0, 40)}`);
    }
  });

  test('DIDs of another network or shape are not trusted without a request; nothing is cached; bad at is a TypeError', async () => {
    const w = registryWith({ [tirUrl(DID)]: json(tirBody()) });
    for (const did of ['did:certnet:testnet:a1b2', 'did:web:example.com', 'did:certnet:local:a.b']) assert.equal((await w.registry.lookupIssuer(did, VCT.diploma, NOW)).trusted, false);
    assert.equal(w.calls.length, 0);
    await w.registry.lookupIssuer(DID, VCT.diploma, NOW);
    w.routes[tirUrl(DID)] = json(tirBody({ recognition: 'rejected' }));
    assert.equal((await w.registry.lookupIssuer(DID, VCT.diploma, NOW)).trusted, false, 'a withdrawal is seen at once');
    assert.equal(w.calls.length, 2);
    await assert.rejects(w.registry.lookupIssuer(DID, VCT.diploma, new Date(NaN)), TypeError);
  });
});

describe('CertNet trust registry against contract 0.2.0', () => {
  const registryWith = (routes: Record<string, Route | (() => Route)>, network: 'local' | 'testnet' = 'local') => {
    const s = scriptedFetch(routes);
    return { registry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network, fetch: s.fetch }), ...s };
  };
  const lookup = (body: unknown, vct: string = VCT.diploma) => registryWith({ [tirUrl(DID, vct)]: json(body) }).registry.lookupIssuer(DID, vct, NOW);

  test('unrecognized (the gateway: another type or outside the window) is a definitive "not trusted", never an outage, whatever else the answer holds', async () => {
    for (const patch of [{ recognition: 'unrecognized' }, { recognition: 'unrecognized', vcTypes: [VCT.diploma], validFrom: null, validUntil: null }, { recognition: 'unrecognized', displayName: 'X' }]) {
      const r = await lookup(tirBody(patch));
      assert.equal(r.trusted, false, JSON.stringify(patch));
      assert.equal('displayName' in r, false, 'no name with an answer that is not trusted');
    }
  });

  test('only a value outside the three of the contract is a malformed answer', async () => {
    for (const recognition of ['pending', 'Recognized', 'UNRECOGNIZED', 'not_recognized', '', null, true, undefined]) {
      await assert.rejects(lookup(tirBody({ recognition })), TrustListUnavailableError, String(recognition));
    }
    for (const recognition of ['rejected', 'unrecognized']) assert.equal((await lookup(tirBody({ recognition }))).trusted, false, recognition);
    assert.equal((await lookup(tirBody())).trusted, true);
  });

  test('429 is no usable answer: TrustListUnavailableError', async () => {
    await assert.rejects(registryWith({ [tirUrl(DID)]: { status: 429, body: '{"code":"INTERNAL_ERROR","message":"x"}' } }).registry.lookupIssuer(DID, VCT.diploma, NOW), TrustListUnavailableError);
  });

  test('displayName: sanitised with a trusted answer; absent, mistyped or unusable is null and never fails the lookup', async () => {
    assert.deepEqual(await lookup(tirBody({ displayName: `  ${DISPLAY_NAME} ` })), { trusted: true, displayName: DISPLAY_NAME });
    for (const displayName of [undefined, null, 42, ['A'], { vi: 'A' }, '', '   ', 'A‮B', 'x'.repeat(121), '﻿Trường']) {
      assert.deepEqual(await lookup(tirBody({ displayName })), { trusted: true, displayName: null }, JSON.stringify(displayName));
    }
    // The local checks still decide: the name of an answer that fails one is never given.
    for (const patch of [{ vcTypes: ['UniversityDegreeCredential'] }, { validUntil: new Date(NOW.getTime() - 3_600_000).toISOString() }, { recognition: 'rejected' }]) {
      const r = await lookup(tirBody(patch));
      assert.deepEqual([r.trusted, 'displayName' in r], [false, false], JSON.stringify(patch));
    }
  });

  test('the 0.2.0 TIR vectors: recognised with its displayName for UniversityDegreeCredential; vcType DrivingLicense unrecognized; rejected; not found. Only vcType is sent', async () => {
    const VECTOR_DID = 'did:certnet:testnet:zDnaSampleP256Issuer01';
    const url = (did: string, vct: string) => `${GATEWAY}/v1/trust-registry/issuers/${encodeURIComponent(did)}?vcType=${encodeURIComponent(vct)}`;
    const base = { issuerDid: VECTOR_DID, displayName: 'Identra Sample P-256 University', scopes: ['education'], vcTypes: ['UniversityDegreeCredential'], chain: { blockHeight: 128 } };
    const w = registryWith({
      [url(VECTOR_DID, 'UniversityDegreeCredential')]: json({ ...base, recognition: 'recognized', proof: { height: 128, ops: {} } }),
      [url(VECTOR_DID, 'DrivingLicense')]: json({ ...base, recognition: 'unrecognized' }),
      [url('did:certnet:testnet:issuer-rejected', 'UniversityDegreeCredential')]: json({ issuerDid: 'did:certnet:testnet:issuer-rejected', recognition: 'rejected', reason: 'x', chain: { blockHeight: 128 } }),
      [url('did:certnet:testnet:issuer-unknown', 'UniversityDegreeCredential')]: { status: 404, body: '{"code":"ISSUER_NOT_FOUND","message":"x"}' },
    }, 'testnet');
    assert.deepEqual(await w.registry.lookupIssuer(VECTOR_DID, 'UniversityDegreeCredential', NOW), { trusted: true, displayName: 'Identra Sample P-256 University' });
    assert.equal((await w.registry.lookupIssuer(VECTOR_DID, 'DrivingLicense', NOW)).trusted, false);
    assert.equal((await w.registry.lookupIssuer('did:certnet:testnet:issuer-rejected', 'UniversityDegreeCredential', NOW)).trusted, false);
    assert.equal((await w.registry.lookupIssuer('did:certnet:testnet:issuer-unknown', 'UniversityDegreeCredential', NOW)).trusted, false);
    assert.deepEqual(w.calls.map((c) => new URL(c.url).searchParams.toString()), ['vcType=UniversityDegreeCredential', 'vcType=DrivingLicense', 'vcType=UniversityDegreeCredential', 'vcType=UniversityDegreeCredential']);
  });
});

describe('sanitizeIssuerDisplayName (ADR-0020 decision 13)', () => {
  const f = sanitizeIssuerDisplayName;
  test('one function, on both entry points', () => assert.equal(fromTextEntry, sanitizeIssuerDisplayName));

  test('only strings', () => {
    for (const v of [undefined, null, 42, true, {}, ['Trường'], new String('Trường')]) assert.equal(f(v), null, String(v));
  });

  test('NFC, then trimmed', () => {
    const decomposed = 'Trường';
    assert.notEqual(decomposed, 'Trường');
    assert.equal(f(decomposed), 'Trường');
    assert.equal(f('  Trường Mẫu  '), 'Trường Mẫu');
    assert.equal(f(' 　Trường '), 'Trường', 'other white space');
    assert.equal(f('Trường   Mẫu'), 'Trường   Mẫu', 'inner spaces kept');
  });

  test('1 to 120 code points after trimming, counted in code points, not UTF-16 units', () => {
    assert.equal(ISSUER_DISPLAY_NAME_MAX_LENGTH, 120);
    for (const v of ['', ' ', ' 　']) assert.equal(f(v), null, JSON.stringify(v));
    assert.equal(f('A'), 'A');
    assert.equal(f('ư'.repeat(120)), 'ư'.repeat(120));
    assert.equal(f('ư'.repeat(121)), null);
    assert.equal(f('ư'.repeat(120)), 'ư'.repeat(120), 'measured after NFC');
    assert.equal(f(` ${'a'.repeat(120)} `), 'a'.repeat(120), 'measured after trimming');
    assert.equal(f('\u{1D4E3}'.repeat(120)), '\u{1D4E3}'.repeat(120), '120 astral characters are 240 UTF-16 units');
    assert.equal(f('\u{1D4E3}'.repeat(121)), null);
  });

  test('any control, bidi control or zero-width character makes it no name, also at an end that trimming would remove', () => {
    const refused = [
      ...[0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f],
      0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c,
      0x200b, 0x200c, 0x200d, 0x2060, 0xfeff,
      // Everything the SDK's display rule (UNSAFE_DISPLAY_TEXT) refuses elsewhere is refused in a name too.
      0xad, 0x2028, 0x2029, 0xe0001, 0xe007f,
    ];
    for (const cp of refused) {
      const c = String.fromCodePoint(cp);
      for (const v of [`Trường${c}Mẫu`, `${c}Trường`, `Trường${c}`]) assert.equal(f(v), null, `U+${cp.toString(16)} in ${JSON.stringify(v)}`);
    }
    // Neighbours of those ranges, not in the rule, stay (U+FEFE, unassigned, is refused by the name's own rule).
    for (const cp of [0x20, 0xa0, 0xa1, 0x061b, 0x061d, 0x200a, 0x2010, 0x202f, 0x2070, 0xfefc, 0xff01]) {
      const v = `A${String.fromCodePoint(cp)}B`;
      assert.equal(f(v), v, `U+${cp.toString(16)}`);
    }
    assert.equal(f('Đại học Quốc gia Hà Nội — 東京大学 & جامعة "A"'), 'Đại học Quốc gia Hà Nội — 東京大学 & جامعة "A"');
  });

  test('also no name: format, private-use, unassigned and default-ignorable code points, blank fillers, stacked combining marks', () => {
    const refused = [
      0x2061, 0x2062, 0x2063, 0x2064, 0x206a, 0x206f, 0x180e, 0xfff9, 0xfffa, 0xfffb, 0x1d173, 0x0600, 0x110bd, // Cf
      0x034f, 0xfe00, 0xfe0f, 0xe0100, 0x17b4, // default-ignorable: grapheme joiner, variation selectors, Khmer vowel
      0x3164, 0x115f, 0x1160, 0xffa0, 0x2800, // render blank
      0xe000, 0xf8ff, 0xf0000, 0x10fffd, // Co
      0x0378, 0xfdd0, 0xffff, 0x1fffe, 0xe0080, // Cn
      0xd800, 0xdfff, // a lone surrogate
    ];
    for (const cp of refused) {
      const c = String.fromCodePoint(cp);
      for (const v of [`Trường${c}Mẫu`, `${c}Trường`, `Trường${c}`, c]) assert.equal(f(v), null, `U+${cp.toString(16)} in ${JSON.stringify(v)}`);
    }
    // Combining marks: at most 3 in a row after NFC (a decomposed Vietnamese letter composes to none).
    assert.equal(f('q\u0301\u0302\u0303'), 'q\u0301\u0302\u0303', '3 marks (no precomposed q)');
    assert.equal(f('e\u0302\u0323\u0301\u0300\u0309\u0303'), null, 'counted after NFC: ệ + 4 marks');
    for (const v of ['q\u0301\u0302\u0303\u0304', `A${'\u0301'.repeat(119)}`, `Trường ${'\u0336'.repeat(4)}`]) assert.equal(f(v), null, JSON.stringify(v));
    assert.equal(f('A\u0301\u0302\u0303\u0304'), 'Á\u0302\u0303\u0304', 'counted after NFC: Á + 3 marks');
  });

  test('real Vietnamese names stay usable, typed composed (NFC) or decomposed (NFD)', () => {
    for (const name of [
      'Trường Đại học Bách khoa Hà Nội', 'Học viện Kỹ thuật Mật mã', 'Đại học Quốc gia Thành phố Hồ Chí Minh', 'Trường Đại học Kinh tế Quốc dân',
      'Học viện Công nghệ Bưu chính Viễn thông', 'Trường Đại học Y Dược Huế', 'Trường Đại học Sư phạm Kỹ thuật Vĩnh Long', 'Trường THPT chuyên Lê Hồng Phong',
      'Ỷ Lạc, Ữ Ựa, Ẫ Ậ Ằ Ẳ Ẵ Ặ ễ ệ ỗ ộ ờ ở ỡ ợ ừ ử ữ ự ỳ ỵ ỷ ỹ', 'Trường Mẫu CertNet (DEMO)', 'Đại học Quốc gia Hà Nội — 東京大学 & جامعة "A"', 'Hangul 한국대학교',
    ]) {
      assert.equal(f(name), name, name);
      const decomposed = name.normalize('NFD');
      assert.equal(f(decomposed), name, `NFD ${name}`);
    }
  });
});

test('isDidStatusListUri: no IPv4 address in any notation, no single-label host (SSRF)', () => {
  for (const host of [
    '2130706433', '0x7f000001', '0X7F000001', '017700000001', '127.0.0.1', '127.1', '169.254.169.254', '10.0.0.1', '0', '0.0.0.0', 'a.1', 'a.0x7f', 'a.b.123',
    'localhost', 'intranet', 'metadata', 'a.-b', 'a.9b',
  ]) {
    assert.equal(isDidStatusListUri(`https://${host}/issuers/x/status/1`), false, host);
    assert.equal(isDidStatusListUri(`https://${host}:8443/issuers/x/status/1`), false, `${host}:8443`);
  }
  for (const host of ['a.vn', 'status.truong-did.example.vn', '1.example.com', 'xn--bcher-kva.com', 'a-b.c1', '10.0.0.1.nip.io']) {
    assert.equal(isDidStatusListUri(`https://${host}/issuers/x/status/1`), true, host);
  }
});

test('isDidStatusListUri: no host under a special-use or internal last label (RFC 6761, 6762, internal suffixes); any port', () => {
  const refused = ['localhost', 'local', 'localdomain', 'internal', 'intranet', 'lan', 'home', 'corp', 'svc', 'arpa', 'test', 'example', 'invalid', 'onion'];
  for (const tld of refused) {
    for (const host of [`a.${tld}`, `a.b.${tld}`, `a.${tld}:8443`]) assert.equal(isDidStatusListUri(`https://${host}/issuers/x/status/1`), false, host);
  }
  for (const host of ['a.localhost', 'localhost.localdomain', 'metadata.google.internal', 'kubernetes.default.svc', 'host.docker.internal', 'home.arpa', 'gateway.certnet.test']) {
    assert.equal(isDidStatusListUri(`https://${host}/issuers/x/status/1`), false, host);
  }
  // Only the LAST label counts, and ports are not restricted.
  for (const host of ['api-identra.awncorp.vn', 'api-identra.awncorp.vn:8443', 'a.b:6379', 'localhost.example.com', 'internal.corp.awncorp.vn', 'status.truong.edu.vn', 'svc.io', 'a.testing', 'a.locals']) {
    assert.equal(isDidStatusListUri(`https://${host}/issuers/x/status/1`), true, host);
  }
});

test('isDidStatusListUri: the strict DID-path status URI form', () => {
  for (const good of ['https://truong.example.vn/issuers/x/status/1', 'https://a.vn:8443/s/status/999999999', 'https://a-b.vn/v1.2/status/12']) assert.equal(isDidStatusListUri(good), true, good);
  for (const bad of [
    'http://a.vn/s/status/1', 'https://a.vn/status/1', 'https://a.vn/s/status/0', 'https://a.vn/s/status/01', 'https://a.vn/s/status/1000000000',
    'https://a.vn/s/status/1?x=1', 'https://a.vn/s/status/1#f', 'https://u@a.vn/s/status/1', 'https://a.vn/../status/1', 'https://a.vn/s/../status/1',
    'https://a.vn/./status/1', 'https://a.vn//status/1', 'https://a.vn/%2e%2e/status/1', 'https://a.vn/s\\x/status/1', 'https://a.vn/s x/status/1',
    'https://A.vn/s/status/1', 'https://a.vn:0/s/status/1', 'https://a.vn/s/status/1/', ' https://a.vn/s/status/1', 42,
  ]) assert.equal(isDidStatusListUri(bad), false, String(bad));
});
