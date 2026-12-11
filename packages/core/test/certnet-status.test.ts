// Status lists on CertNet (ADR-0020 addendum 2026-12-12, DESIGN A1-A5): the gateway client
// (createCertNetStatusLists), the checker's CertNet branch (owner = DID controller), verification of
// `status.certnet_status_list` on the DID path, issuance of it, the resolver's controllerAddress and
// resolveDidVerificationKey for another relationship. The gateway is scripted; keys are made at run time.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  createCertNetDidResolver, createCertNetStatusLists, createPresentation, createStatusListChecker, decodeCredentialUnverified, ErrorCodes, isDidStatusListUri, issueCredential, issueDiploma,
  issueProductEvent, resolveDidVerificationKey, VCT, verifyPresentation, verifyStoredCredential, type CertNetStatusLists, type CredentialVerificationResult, type HttpFetch, type StatusChecker,
  type StatusReference,
} from '@identra/sdk-core';
import { webCryptoHasher, webCryptoVerifier } from '@identra/sdk-core/webcrypto';
import { NOW } from './helpers/pki.js';
import { fakeClock, ok, scriptedFetch, type Route } from './helpers/lists.js';
import { AUD, check, codes, craft, DIPLOMA, holderKey, issuerContext, NONCE, validator, verifyOptions, visiblePayload, fakeTrust } from './helpers/sdjwt.js';
import { DID, DID_STATUS, didBody, didIssuerContext, didSigner, didUrl, dpkiWorld, GATEWAY, issuerSigner, json, KID, OTHER_DID } from './helpers/dpki.js';

const LIST_ID = 'identra-truong-mau-certnet-1';
const OWNER = 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p';
const listUrl = (id = LIST_ID) => `${GATEWAY}/v1/credential-statuses/${id}`;
const listBody = (patch: Record<string, unknown> = {}) => ({ statusListId: LIST_ID, owner: OWNER, maxIndex: 1000, entries: {}, chain: { blockHeight: 128 }, ...patch });
const controllerDid = (controllerAddress: unknown = OWNER) => json(didBody({ metadata: { controllerAddress } }));

type Answer = { status: number; body?: string; etag?: string } | Error;
type Call = { url: string; method: string | undefined; headers: Record<string, string>; timeoutMs: number | undefined; maxBytes: number | undefined };
/** A gateway: `answer(call, n)` gives the answer to the n-th request (0-based); every request is recorded with its headers. */
function gateway(answer: (call: Call, n: number) => Answer) {
  const calls: Call[] = [];
  const fetch: HttpFetch = async (url, init) => {
    const call = { url, method: init?.method, headers: Object.fromEntries(Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])), timeoutMs: init?.timeoutMs, maxBytes: init?.maxBytes };
    const a = answer(call, calls.length);
    calls.push(call);
    if (a instanceof Error) throw a;
    return { status: a.status, headers: { get: (n: string) => (n.toLowerCase() === 'etag' ? (a.etag ?? null) : null) }, text: async () => a.body ?? '' };
  };
  return { fetch, calls };
}
const served = (body: unknown, etag?: string): Answer => ({ status: 200, body: typeof body === 'string' ? body : JSON.stringify(body), ...(etag ? { etag } : {}) });
const listsOver = (g: { fetch: HttpFetch }) => createCertNetStatusLists({ gatewayUrl: GATEWAY, network: 'local', fetch: g.fetch });

describe('createCertNetStatusLists: the request', () => {
  test('one GET of exactly <gateway>/v1/credential-statuses/<id>: no query string, no index, no prove; 5 s and 256 KiB', async () => {
    const g = gateway(() => served(listBody()));
    for (const base of [GATEWAY, `${GATEWAY}/`]) {
      const lists = createCertNetStatusLists({ gatewayUrl: base, network: 'local', fetch: g.fetch });
      assert.deepEqual(await lists.fetchList(LIST_ID), { statusListId: LIST_ID, owner: OWNER, maxIndex: 1000, entries: new Map() });
    }
    assert.deepEqual(g.calls.map((c) => c.url), [listUrl(), listUrl()]);
    for (const c of g.calls) {
      assert.deepEqual([c.method, c.timeoutMs, c.maxBytes], ['GET', 5000, 262_144]);
      assert.equal(c.url.includes('?'), false);
      assert.equal(/index|prove/i.test(c.url + JSON.stringify(c.headers)), false);
      assert.equal(c.headers['if-none-match'], undefined, 'nothing held yet');
    }
  });

  test('an id of the allowed alphabet reaches the URL as is, up to 128 characters', async () => {
    const g = gateway(() => Error('nothing'));
    const lists = listsOver(g);
    for (const id of ['a', 'A.b_c-9', 'a'.repeat(128)]) await lists.fetchList(id);
    assert.deepEqual(g.calls.map((c) => c.url), ['a', 'A.b_c-9', 'a'.repeat(128)].map((id) => listUrl(id)));
  });

  test('a bad id is null and nothing is requested', async () => {
    const g = gateway(() => served(listBody()));
    const lists = listsOver(g);
    for (const id of ['a/b', '', 'a'.repeat(129), 'a b', 'a?index=1', 'a#x', '../x', '%2e', 'ứ', 'a\n', 42, undefined, null, {}]) {
      assert.equal(await lists.fetchList(id as string), null, String(id));
    }
    assert.equal(g.calls.length, 0);
  });

  test('bad options are a TypeError', () => {
    const fetch = gateway(() => Error('x')).fetch;
    for (const o of [{ gatewayUrl: 'http://gateway.certnet.test', network: 'local' }, { gatewayUrl: `${GATEWAY}?x=1`, network: 'local' }, { gatewayUrl: `${GATEWAY}/a/../b`, network: 'local' },
      { gatewayUrl: GATEWAY, network: 'devnet' }, { gatewayUrl: undefined, network: 'local' }]) {
      assert.throws(() => createCertNetStatusLists({ ...o, fetch } as never), TypeError, JSON.stringify(o));
    }
    assert.throws(() => createCertNetStatusLists({ gatewayUrl: GATEWAY, network: 'local' } as never), TypeError);
  });
});

describe('createCertNetStatusLists: ETag', () => {
  test('the last ETag goes in If-None-Match; a 304 answers the held list; a new 200 replaces both', async () => {
    const answers: Answer[] = [
      served(listBody({ entries: { '3': 'revoked' } }), '"v1"'), { status: 304 }, { status: 304 }, served(listBody({ entries: { '3': 'valid', '4': 'suspended' } }), '"v2"'), { status: 304 },
    ];
    const g = gateway((_, n) => answers[n]!);
    const lists = listsOver(g);
    const first = await lists.fetchList(LIST_ID);
    assert.deepEqual([...first!.entries], [[3, 'revoked']]);
    assert.deepEqual(await lists.fetchList(LIST_ID), first);
    assert.deepEqual(await lists.fetchList(LIST_ID), first);
    const changed = await lists.fetchList(LIST_ID);
    assert.deepEqual([...changed!.entries], [[3, 'valid'], [4, 'suspended']]);
    assert.deepEqual(await lists.fetchList(LIST_ID), changed);
    assert.deepEqual(g.calls.map((c) => c.headers['if-none-match']), [undefined, '"v1"', '"v1"', '"v1"', '"v2"']);
    assert.ok(g.calls.every((c) => c.url === listUrl()));
  });

  test('a 304 with nothing held is null; ETags are kept per list', async () => {
    const g = gateway((c) => (c.url === listUrl('other-list') ? served(listBody({ statusListId: 'other-list' }), '"o1"') : c.headers['if-none-match'] ? { status: 304 } : { status: 304 }));
    const lists = listsOver(g);
    assert.equal(await lists.fetchList(LIST_ID), null, '304 to a request without If-None-Match');
    assert.equal((await lists.fetchList('other-list'))?.statusListId, 'other-list');
    assert.equal(await lists.fetchList(LIST_ID), null, 'the ETag of another list is not this list\'s');
    assert.deepEqual(g.calls.map((c) => c.headers['if-none-match']), [undefined, undefined, undefined]);
    assert.equal((await lists.fetchList('other-list'))?.statusListId, 'other-list');
    assert.equal(g.calls[3]!.headers['if-none-match'], '"o1"');
  });

  test('a 200 without an ETag leaves nothing to ask with, so a later 304 is null', async () => {
    const answers: Answer[] = [served(listBody(), '"v1"'), served(listBody({ owner: 'certnet1other' })), { status: 304 }];
    const g = gateway((_, n) => answers[n]!);
    const lists = listsOver(g);
    await lists.fetchList(LIST_ID);
    assert.equal((await lists.fetchList(LIST_ID))?.owner, 'certnet1other');
    assert.equal(await lists.fetchList(LIST_ID), null);
    assert.deepEqual(g.calls.map((c) => c.headers['if-none-match']), [undefined, '"v1"', undefined]);
  });

  test('a failed fetch is null and never makes the held list current by itself; a later 304 still answers the held one', async () => {
    const answers: Answer[] = [served(listBody({ entries: { '1': 'revoked' } }), '"v1"'), { status: 500 }, new Error('timeout after 5000 ms'), { status: 304 }];
    const g = gateway((_, n) => answers[n]!);
    const lists = listsOver(g);
    const first = await lists.fetchList(LIST_ID);
    assert.equal(await lists.fetchList(LIST_ID), null);
    assert.equal(await lists.fetchList(LIST_ID), null);
    assert.deepEqual(await lists.fetchList(LIST_ID), first);
    assert.deepEqual(g.calls.map((c) => c.headers['if-none-match']), [undefined, '"v1"', '"v1"', '"v1"']);
  });

  test('at most 100 lists are held; the least recently used is dropped, and a 304 counts as a use', async () => {
    const id = (i: number) => `list-${i}`;
    const g = gateway((c) => (c.headers['if-none-match'] ? { status: 304 } : served(listBody({ statusListId: c.url.split('/').pop() }), `"e-${c.url.split('/').pop()}"`)));
    const lists = listsOver(g);
    for (let i = 0; i < 100; i++) await lists.fetchList(id(i));
    assert.equal((await lists.fetchList(id(0)))?.statusListId, id(0), 'list-0 used again');
    await lists.fetchList(id(100)); // 101st: drops the least recently used, list-1
    g.calls.length = 0;
    await lists.fetchList(id(0));
    await lists.fetchList(id(1));
    await lists.fetchList(id(100));
    assert.deepEqual(g.calls.map((c) => c.headers['if-none-match']), ['"e-list-0"', undefined, '"e-list-100"']);
  });
});

describe('createCertNetStatusLists: what is not a list', () => {
  const nulls: [string, Answer][] = [
    ['404', { status: 404 }], ['500', { status: 500 }], ['503', { status: 503 }], ['429', { status: 429 }], ['302', { status: 302 }], ['201', { status: 201, body: JSON.stringify(listBody()) }],
    ['204', { status: 204 }], ['timeout', new Error('timeout after 5000 ms')], ['unreachable', new Error('ECONNREFUSED')],
    ['oversized (ASCII)', served(`{"statusListId":"${LIST_ID}","pad":"${'a'.repeat(262_144)}"}`)],
    ['oversized in bytes, not in characters', served(JSON.stringify(listBody({ pad: 'ứ'.repeat(100_000) })))],
    ['not JSON', served('<html>')], ['empty', served('')], ['JSON null', served('null')], ['an array', served(JSON.stringify([listBody()]))], ['a string', served('"x"')],
    ['another statusListId', served(listBody({ statusListId: 'identra-someone-else-1' }))], ['no statusListId', served(listBody({ statusListId: undefined }))],
    ['no owner', served(listBody({ owner: undefined }))], ['empty owner', served(listBody({ owner: '' }))], ['numeric owner', served(listBody({ owner: 42 }))],
    ['no maxIndex', served(listBody({ maxIndex: undefined }))], ['maxIndex 0', served(listBody({ maxIndex: 0 }))], ['maxIndex -1', served(listBody({ maxIndex: -1 }))],
    ['maxIndex 1.5', served(listBody({ maxIndex: 1.5 }))], ['maxIndex "1000"', served(listBody({ maxIndex: '1000' }))], ['maxIndex null', served(listBody({ maxIndex: null }))],
    ['maxIndex beyond safe integers', served('{"statusListId":"' + LIST_ID + '","owner":"o","maxIndex":9007199254740993,"entries":{}}')],
    ['no entries', served(listBody({ entries: undefined }))], ['entries null', served(listBody({ entries: null }))], ['entries an array', served(listBody({ entries: ['revoked'] }))],
    ['entry key "01"', served(listBody({ entries: { '01': 'revoked' } }))], ['entry key "-1"', served(listBody({ entries: { '-1': 'revoked' } }))],
    ['entry key "1.0"', served(listBody({ entries: { '1.0': 'revoked' } }))], ['entry key "1e2"', served(listBody({ entries: { '1e2': 'revoked' } }))],
    ['entry key " 1"', served(listBody({ entries: { ' 1': 'revoked' } }))], ['entry key "a"', served(listBody({ entries: { a: 'revoked' } }))],
    ['entry key = maxIndex', served(listBody({ entries: { '1000': 'revoked' } }))], ['entry key above maxIndex', served(listBody({ entries: { '5000': 'revoked' } }))],
    ['one good entry and one beyond maxIndex', served(listBody({ entries: { '1': 'revoked', '1000': 'revoked' } }))],
    ['value "unknown"', served(listBody({ entries: { '1': 'unknown' } }))], ['value "REVOKED"', served(listBody({ entries: { '1': 'REVOKED' } }))],
    ['value 1', served(listBody({ entries: { '1': 1 } }))], ['value null', served(listBody({ entries: { '1': null } }))], ['one good value and one "unknown"', served(listBody({ entries: { '1': 'revoked', '2': 'unknown' } }))],
  ];
  for (const [name, answer] of nulls) {
    test(`${name}: null after one request`, async () => {
      const g = gateway(() => answer);
      assert.equal(await listsOver(g).fetchList(LIST_ID), null);
      assert.equal(g.calls.length, 1);
    });
  }

  test('a size over the cap is also refused when the fetch did not enforce maxBytes', async () => {
    const exactly = `{"statusListId":"${LIST_ID}","owner":"${OWNER}","maxIndex":1000,"entries":{},"pad":"`;
    const fill = (n: number) => `${exactly}${'a'.repeat(n - exactly.length - 2)}"}`;
    assert.equal(fill(262_144).length, 262_144);
    assert.notEqual(await listsOver(gateway(() => served(fill(262_144)))).fetchList(LIST_ID), null, 'exactly the cap');
    assert.equal(await listsOver(gateway(() => served(fill(262_145)))).fetchList(LIST_ID), null, 'one byte over');
  });

  test('the shapes the contract allows are lists', async () => {
    const dense = Object.fromEntries(Array.from({ length: 1000 }, (_, i) => [String(i), i % 2 ? 'revoked' : 'suspended']));
    const g = gateway((_, n) => served([listBody({ maxIndex: 1, entries: { '0': 'revoked' } }), listBody({ entries: { '999': 'suspended', '0': 'valid' } }), listBody({ entries: dense }), listBody({ maxIndex: 131_072 })][n]));
    const lists = listsOver(g);
    assert.deepEqual([...(await lists.fetchList(LIST_ID))!.entries], [[0, 'revoked']]);
    assert.deepEqual([...(await lists.fetchList(LIST_ID))!.entries], [[0, 'valid'], [999, 'suspended']]);
    assert.equal((await lists.fetchList(LIST_ID))!.entries.size, 1000);
    assert.equal((await lists.fetchList(LIST_ID))!.maxIndex, 131_072);
  });
});

describe('the checker with certnetStatusLists', () => {
  /** The real resolver over a scripted gateway (DID metadata with controllerAddress) and CertNet lists over `lists`. */
  async function world(o: { answer?: (call: Call, n: number) => Answer; didRoute?: Route | (() => Route); withLists?: boolean; resolver?: { resolve: never } } = {}) {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: o.didRoute ?? controllerDid() } });
    const g = gateway(o.answer ?? (() => served(listBody({ entries: { '7': 'revoked', '8': 'suspended' } }))));
    const certnetStatusLists = listsOver(g);
    const checker = createStatusListChecker({
      fetch: scriptedFetch({}).fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: fakeTrust(), clock: fakeClock(),
      didResolver: (o.resolver as never) ?? w.resolver, ...(o.withLists === false ? {} : { certnetStatusLists }),
    });
    const ref = (idx: number, id: unknown = LIST_ID) => ({ statusListId: id, idx }) as StatusReference;
    return { w, g, checker, ref, certnetStatusLists };
  }

  test('owner is the controller of the DID: the entry gives the answer, a missing entry is valid', async () => {
    const { checker, ref, g } = await world();
    assert.deepEqual(
      await Promise.all([7, 8, 0, 9, 999].map((i) => checker.check(ref(i), { did: DID }))),
      ['revoked', 'suspended', 'valid', 'valid', 'valid'],
    );
    assert.equal(g.calls.length, 5);
  });

  test('idx at or above maxIndex is unavailable, also when the list has no such entry', async () => {
    const { checker, ref } = await world();
    for (const idx of [1000, 1001, 131_071]) assert.equal(await checker.check(ref(idx), { did: DID }), 'unavailable', String(idx));
    assert.equal(await checker.check(ref(999), { did: DID }), 'valid');
  });

  test('owner of another account: unavailable, even for an index the list calls valid', async () => {
    const { checker, ref } = await world({ answer: () => served(listBody({ owner: 'certnet1someoneelse', entries: { '7': 'revoked' } })) });
    for (const idx of [7, 8, 0]) assert.equal(await checker.check(ref(idx), { did: DID }), 'unavailable');
  });

  test('a DID without controllerAddress (or with an unusable one) is unavailable', async () => {
    for (const route of [json(didBody()), json(didBody({ metadata: { deactivated: false } })), controllerDid(''), controllerDid(42), controllerDid(null), { status: 404, body: '' }, { status: 503, body: '' }]) {
      const { checker, ref, g } = await world({ didRoute: route });
      assert.equal(await checker.check(ref(0), { did: DID }), 'unavailable', JSON.stringify(route));
      assert.equal(g.calls.length, 0, 'no list request without a usable controller');
    }
    // A resolver of its own whose metadata holds a non-string controller.
    const w = await dpkiWorld();
    const live = await w.resolver.resolve(DID);
    for (const controllerAddress of [42, '', null, undefined, ['x']]) {
      const { checker, ref } = await world({ resolver: { resolve: async () => ({ ...live, didDocumentMetadata: { controllerAddress } }) } as never });
      assert.equal(await checker.check(ref(0), { did: DID }), 'unavailable', String(controllerAddress));
    }
    // ... and the same resolver with a string controller gives an answer.
    const good = await world({ resolver: { resolve: async () => ({ ...live, didDocumentMetadata: { controllerAddress: OWNER } }) } as never });
    assert.equal(await good.checker.check(good.ref(7), { did: DID }), 'revoked');
  });

  test('the gateway not answering is unavailable, never valid', async () => {
    for (const answer of [{ status: 503 }, { status: 404 }, { status: 429 }, new Error('timeout after 5000 ms'), served('<html>'), { status: 304 }] as Answer[]) {
      const { checker, ref } = await world({ answer: () => answer });
      assert.equal(await checker.check(ref(7), { did: DID }), 'unavailable');
      assert.equal(await checker.check(ref(0), { did: DID }), 'unavailable');
    }
  });

  test('it asks the gateway at every check: a revocation is seen at once, and an outage after a good answer is unavailable (no stale "valid")', async () => {
    const answers: Answer[] = [served(listBody(), '"v1"'), served(listBody({ entries: { '7': 'revoked' } }), '"v2"'), { status: 503 }, { status: 304 }];
    const { checker, ref, g } = await world({ answer: (_, n) => answers[n]! });
    assert.equal(await checker.check(ref(7), { did: DID }), 'valid');
    assert.equal(await checker.check(ref(7), { did: DID }), 'revoked');
    assert.equal(await checker.check(ref(7), { did: DID }), 'unavailable');
    assert.equal(await checker.check(ref(7), { did: DID }), 'revoked', 'a 304 answers the held list');
    assert.equal(g.calls.length, 4);
    assert.ok(g.calls.every((c) => c.url === listUrl() && !c.url.includes('?')));
  });

  test('an X.509 issuer cannot use a list on CertNet, and nothing is requested', async () => {
    const { checker, ref, g, w } = await world();
    assert.equal(await checker.check(ref(7), { maToChuc: 'VATVN-0100000001' }), 'unavailable');
    assert.equal(await checker.check(ref(7), { maToChuc: '' }), 'unavailable');
    assert.equal(await checker.check(ref(7), { did: DID, maToChuc: 'VATVN-0100000001' } as never), 'unavailable');
    assert.equal(g.calls.length, 0);
    assert.equal(w.calls.length, 0);
  });

  test('one reference names one place: uri together with statusListId is unavailable, nothing requested', async () => {
    const { checker, g, w } = await world();
    assert.equal(await checker.check({ statusListId: LIST_ID, uri: DID_STATUS.uri, idx: 7 } as never, { did: DID }), 'unavailable');
    assert.equal(await checker.check({ uri: DID_STATUS.uri, statusListId: LIST_ID, idx: 0 } as never, { did: DID }), 'unavailable');
    assert.equal(g.calls.length + w.calls.length, 0);
  });

  test('a bad reference or issuer is unavailable without a request', async () => {
    const { checker, ref, g, w } = await world();
    for (const bad of [ref(-1), ref(1.5), ref(Number.NaN), ref(2 ** 53), ref(0, 'a/b'), ref(0, ''), ref(0, 'a'.repeat(129)), ref(0, 42), ref(0, null)]) {
      assert.equal(await checker.check(bad, { did: DID }), 'unavailable', JSON.stringify(bad));
    }
    for (const did of ['did:web:example.com', 'did:certnet:local:a.b', '', 42, undefined]) assert.equal(await checker.check(ref(7), { did } as never), 'unavailable', String(did));
    assert.equal(g.calls.length + w.calls.length, 0);
  });

  test('certnetStatusLists not configured: a CertNet reference is unavailable, and no request goes to the list route', async () => {
    const { checker, ref, g } = await world({ withLists: false });
    assert.equal(await checker.check(ref(7), { did: DID }), 'unavailable');
    assert.equal(await checker.check(ref(0), { did: DID }), 'unavailable');
    assert.equal(g.calls.length, 0);
  });

  test('constructor: certnetStatusLists needs a didResolver and must be CertNetStatusLists', async () => {
    const w = await dpkiWorld();
    const base = { fetch: scriptedFetch({}).fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: fakeTrust(), clock: fakeClock() };
    const lists: CertNetStatusLists = { fetchList: async () => null };
    assert.throws(() => createStatusListChecker({ ...base, certnetStatusLists: lists }), TypeError);
    assert.throws(() => createStatusListChecker({ ...base, certnetStatusLists: {} as never, didResolver: w.resolver }), TypeError);
    assert.throws(() => createStatusListChecker({ ...base, certnetStatusLists: 'x' as never, didResolver: w.resolver }), TypeError);
    createStatusListChecker({ ...base, certnetStatusLists: lists, didResolver: w.resolver });
  });

  test('regression: a list served over HTTPS (uri) still works with certnetStatusLists configured, and never touches the CertNet route', async () => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const g = gateway(() => served(listBody()));
    const checker = createStatusListChecker({
      fetch: w.fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: fakeTrust(), clock: fakeClock(), didResolver: w.resolver, certnetStatusLists: listsOver(g),
    });
    assert.equal(await checker.check(DID_STATUS, { did: DID }), 'valid');
    assert.equal(g.calls.length, 0);
    assert.equal(await checker.check({ ...DID_STATUS, uri: `${DID_STATUS.uri}9` }, { did: DID }), 'unavailable', 'a list the gateway of the issuer does not serve');
  });
});

const holder = await holderKey();
const certnetCredential = (status: StatusReference = { idx: 7, statusListId: LIST_ID }, signer = issuerSigner) =>
  issueDiploma({ ...didIssuerContext(signer), iss: DID, cnfJwk: holder.publicJwk, status, claims: DIPLOMA });
const stored = await certnetCredential();

describe('verification of status.certnet_status_list (DID path)', () => {
  const didPayload = (patch: Record<string, unknown> = {}) => ({ ...visiblePayload(), iss: DID, status: { certnet_status_list: { id: LIST_ID, idx: 7 } }, ...patch });
  const crafted = (payload: Record<string, unknown>) => craft({ signer: issuerSigner, header: { x5c: undefined, kid: KID }, payload });
  const expectStatus = (r: CredentialVerificationResult, code: string) => {
    assert.equal(r.ok, false);
    assert.equal(check(r, 'status').code, code, JSON.stringify(codes(r)));
    assert.equal(r.credential?.claims, undefined, 'no claims unless everything passed');
  };

  /** The DID path with the real checker over CertNet lists answering `answer`. */
  async function verifierWorld(answer: (call: Call, n: number) => Answer = () => served(listBody({ entries: { '7': 'valid' } }))) {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const g = gateway(answer);
    const statusChecker = createStatusListChecker({
      fetch: w.fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: w.x509Trust, clock: w.clock, didResolver: w.resolver, certnetStatusLists: listsOver(g),
    });
    return { w, g, options: { ...w.options, statusChecker } };
  }
  /** The DID path with a checker that records what it is asked. */
  async function spyWorld() {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const asked: unknown[] = [];
    const statusChecker: StatusChecker = { check: async (ref, issuer) => (asked.push([ref, issuer]), 'valid') };
    return { w, asked, options: { ...w.options, statusChecker } };
  }

  test('CertNet says valid: the credential verifies, every check passes, and credential.status is { statusListId, idx }', async () => {
    const { options, g } = await verifierWorld();
    const r = await verifyStoredCredential(stored, options);
    assert.equal(r.ok, true, JSON.stringify(codes(r)));
    assert.deepEqual(codes(r).map(([, code]) => code), [null, null, null, null, null, null, null, null, null]);
    assert.deepEqual(r.credential?.status, { statusListId: LIST_ID, idx: 7 });
    assert.equal(r.credential?.trustPath, 'did');
    assert.deepEqual(g.calls.map((c) => c.url), [listUrl()]);
  });

  test('the checker is asked with the CertNet reference and the DID of the issuer', async () => {
    const { options, asked } = await spyWorld();
    assert.equal((await verifyStoredCredential(stored, options)).ok, true);
    assert.deepEqual(asked, [[{ idx: 7, statusListId: LIST_ID }, { did: DID }]]);
  });

  test('revoked and suspended on CertNet are REVOKED and SUSPENDED', async () => {
    expectStatus(await verifyStoredCredential(stored, (await verifierWorld(() => served(listBody({ entries: { '7': 'revoked' } })))).options), ErrorCodes.REVOKED);
    expectStatus(await verifyStoredCredential(stored, (await verifierWorld(() => served(listBody({ entries: { '7': 'suspended' } })))).options), ErrorCodes.SUSPENDED);
  });

  test('CertNet not answering, a list of another owner, an index beyond maxIndex: STATUS_UNAVAILABLE, never valid', async () => {
    for (const answer of [{ status: 503 }, { status: 404 }, new Error('timeout after 5000 ms'), served('<html>'), served(listBody({ owner: 'certnet1someoneelse' })), served(listBody({ maxIndex: 7 })),
      served(listBody({ statusListId: 'identra-other-1' }))] as Answer[]) {
      const { options } = await verifierWorld(() => answer);
      expectStatus(await verifyStoredCredential(stored, options), ErrorCodes.STATUS_UNAVAILABLE);
    }
  });

  test('a DID whose controllerAddress is unknown: STATUS_UNAVAILABLE', async () => {
    const w = await dpkiWorld();
    const statusChecker = createStatusListChecker({
      fetch: w.fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: w.x509Trust, clock: w.clock, didResolver: w.resolver, certnetStatusLists: listsOver(gateway(() => served(listBody()))),
    });
    expectStatus(await verifyStoredCredential(stored, { ...w.options, statusChecker }), ErrorCodes.STATUS_UNAVAILABLE);
  });

  test('no certnetStatusLists in the checker: STATUS_UNAVAILABLE', async () => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    expectStatus(await verifyStoredCredential(stored, w.options), ErrorCodes.STATUS_UNAVAILABLE);
  });

  test('a presentation verifies, and is REVOKED when CertNet says so', async () => {
    const presented = await createPresentation({ compact: stored, disclose: ['ho_ten'], holderSigner: holder, audience: AUD, nonce: NONCE, now: NOW, hasher: webCryptoHasher });
    const good = await verifierWorld();
    const r = await verifyPresentation(presented, { ...good.options, presentation: { nonce: NONCE, audience: AUD } });
    assert.equal(r.ok, true, JSON.stringify(codes(r)));
    assert.deepEqual([r.credential?.status, r.credential?.claims], [{ statusListId: LIST_ID, idx: 7 }, { ho_ten: DIPLOMA.ho_ten }]);
    const bad = await verifierWorld(() => served(listBody({ entries: { '7': 'revoked' } })));
    expectStatus(await verifyPresentation(presented, { ...bad.options, presentation: { nonce: NONCE, audience: AUD } }), ErrorCodes.REVOKED);
    const down = await verifierWorld(() => ({ status: 503 }));
    expectStatus(await verifyPresentation(presented, { ...down.options, presentation: { nonce: NONCE, audience: AUD } }), ErrorCodes.STATUS_UNAVAILABLE);
  });

  test('both status_list and certnet_status_list, or neither: STATUS_UNAVAILABLE, the checker is never asked', async () => {
    const cases: [string, unknown][] = [
      ['both', { status_list: DID_STATUS, certnet_status_list: { id: LIST_ID, idx: 7 } }],
      ['neither (empty)', {}], ['no status at all', undefined],
      ['an unknown member only', { other_list: { id: LIST_ID, idx: 7 } }],
      ['certnet_status_list: null', { certnet_status_list: null }], ['certnet_status_list: a string', { certnet_status_list: LIST_ID }],
      ['a malformed status_list next to a good certnet_status_list', { status_list: { idx: 'x' }, certnet_status_list: { id: LIST_ID, idx: 7 } }],
    ];
    for (const [name, status] of cases) {
      const { options, asked } = await spyWorld();
      expectStatus(await verifyStoredCredential(await crafted(didPayload({ status })), options), ErrorCodes.STATUS_UNAVAILABLE);
      assert.deepEqual(asked, [], name);
    }
  });

  test('a status that is not an object is MALFORMED at structure, and the checker is never asked', async () => {
    for (const status of ['x', [{ certnet_status_list: { id: LIST_ID, idx: 7 } }], 7]) {
      const { options, asked } = await spyWorld();
      const r = await verifyStoredCredential(await crafted(didPayload({ status })), options);
      assert.equal(r.ok, false);
      assert.equal(check(r, 'structure').code, ErrorCodes.MALFORMED);
      assert.deepEqual(asked, []);
    }
  });

  test('a malformed certnet_status_list is STATUS_UNAVAILABLE without asking the checker', async () => {
    const bad: unknown[] = [
      { id: 'a/b', idx: 7 }, { id: '', idx: 7 }, { id: 'a'.repeat(129), idx: 7 }, { id: 7, idx: 7 }, { idx: 7 }, { id: LIST_ID },
      { id: LIST_ID, idx: -1 }, { id: LIST_ID, idx: 1.5 }, { id: LIST_ID, idx: '7' }, { id: LIST_ID, idx: 2 ** 53 }, { id: LIST_ID, idx: null }, { statusListId: LIST_ID, idx: 7 },
    ];
    for (const certnet of bad) {
      const { options, asked } = await spyWorld();
      expectStatus(await verifyStoredCredential(await crafted(didPayload({ status: { certnet_status_list: certnet } })), options), ErrorCodes.STATUS_UNAVAILABLE);
      assert.deepEqual(asked, [], JSON.stringify(certnet));
    }
    const { options, asked } = await spyWorld();
    assert.equal((await verifyStoredCredential(await crafted(didPayload({ status: { certnet_status_list: { id: 'a.b_c-D9'.padEnd(128, 'x'), idx: 0 } } })), options)).ok, true);
    assert.equal(asked.length, 1, 'the limits themselves are fine');
  });

  test('a credential on the X.509 path carrying certnet_status_list is STATUS_UNAVAILABLE, and neither checker nor gateway is asked', async () => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const asked: unknown[] = [];
    const statusChecker: StatusChecker = { check: async (...a) => (asked.push(a), 'valid') };
    const compact = await craft({ payload: { ...visiblePayload(), status: { certnet_status_list: { id: LIST_ID, idx: 7 } } } });
    for (const options of [verifyOptions({ statusChecker }), { ...w.options, statusChecker }]) {
      const r = await verifyStoredCredential(compact, options);
      expectStatus(r, ErrorCodes.STATUS_UNAVAILABLE);
      assert.equal(check(r, 'issuer_trust').ok, true, 'the rest of the credential is fine');
      assert.equal(r.credential?.trustPath === undefined || r.credential.trustPath === 'x509', true);
    }
    assert.deepEqual(asked, []);
    assert.equal(w.calls.length, 0);
  });

  test('the legacy form on the DID path still verifies (status_list { idx, uri } served by the issuer)', async () => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const legacy = await certnetCredential(DID_STATUS as StatusReference);
    const r = await verifyStoredCredential(legacy, w.options);
    assert.equal(r.ok, true, JSON.stringify(codes(r)));
    assert.deepEqual(r.credential?.status, DID_STATUS);
    assert.equal(isDidStatusListUri(DID_STATUS.uri), true);
  });
});

describe('issuance of status.certnet_status_list', () => {
  const statusOf = (compact: string) => decodeCredentialUnverified(compact).payload['status'];
  const diploma = (signer: Awaited<ReturnType<typeof didSigner>>, status: unknown) =>
    issueDiploma({ ...didIssuerContext(signer), iss: DID, cnfJwk: holder.publicJwk, status: status as StatusReference, claims: DIPLOMA });

  test('a DID signer and { statusListId, idx } write exactly status: { certnet_status_list: { idx, id } } and no status_list', async () => {
    const compact = await diploma(issuerSigner, { statusListId: LIST_ID, idx: 7 });
    assert.deepEqual(statusOf(compact), { certnet_status_list: { idx: 7, id: LIST_ID } });
    assert.deepEqual(Object.keys(statusOf(compact) as object), ['certnet_status_list']);
    assert.equal(JSON.stringify(statusOf(compact)).includes('uri'), false);
    const generic = await issueCredential({ ...didIssuerContext(), iss: DID, vct: VCT.diploma, cnfJwk: holder.publicJwk, status: { statusListId: 'a.b_c-9', idx: 0 }, claims: { x: 1 }, disclosable: ['x'] });
    assert.deepEqual(statusOf(generic), { certnet_status_list: { idx: 0, id: 'a.b_c-9' } });
    const event = await issueProductEvent({
      ...didIssuerContext(), iss: DID, status: { statusListId: LIST_ID, idx: 3 },
      claims: { ma_san_pham: '(01)09520123456788(21)A1', cong_doan: 'san_xuat', thoi_diem: '2026-05-30T00:00:00Z', dia_diem: 'HN', mo_ta: 'lô 1' },
    });
    assert.deepEqual(statusOf(event), { certnet_status_list: { idx: 3, id: LIST_ID } });
  });

  test('the legacy { idx, uri } still writes status_list on a DID signer', async () => {
    assert.deepEqual(statusOf(await diploma(issuerSigner, DID_STATUS)), { status_list: { idx: DID_STATUS.idx, uri: DID_STATUS.uri } });
  });

  test('an X.509 signer refuses a list on CertNet', async () => {
    const x509 = await issuerContext();
    await assert.rejects(issueDiploma({ ...x509, iss: 'https://api-identra.awncorp.vn/issuers/truong-mau', cnfJwk: holder.publicJwk, status: { statusListId: LIST_ID, idx: 7 }, claims: DIPLOMA }), TypeError);
    await assert.rejects(issueCredential({ ...x509, iss: 'https://api-identra.awncorp.vn/issuers/truong-mau', vct: VCT.diploma, status: { statusListId: LIST_ID, idx: 7 }, claims: { x: 1 }, disclosable: [] }), TypeError);
  });

  test('a bad statusListId, a bad idx, or uri together with statusListId is refused', async () => {
    for (const statusListId of ['', 'a/b', 'a'.repeat(129), 'a b', 'a?x=1', 'a#b', '../x', 'ứ', 'a\n', 42, undefined, null]) {
      await assert.rejects(diploma(issuerSigner, { statusListId, idx: 7 }), TypeError, String(statusListId));
    }
    for (const idx of [-1, 1.5, Number.NaN, 2 ** 53, '7', undefined]) await assert.rejects(diploma(issuerSigner, { statusListId: LIST_ID, idx }), TypeError, String(idx));
    await assert.rejects(diploma(issuerSigner, { statusListId: LIST_ID, uri: DID_STATUS.uri, idx: 7 }), TypeError);
    assert.equal(statusOf(await diploma(issuerSigner, { statusListId: 'a'.repeat(128), idx: 0 })) !== undefined, true, 'the limits themselves are fine');
  });

  test('what is issued verifies against the checker that reads CertNet (round trip)', async () => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: controllerDid() } });
    const g = gateway(() => served(listBody({ entries: { '7': 'valid' } })));
    const statusChecker = createStatusListChecker({
      fetch: w.fetch, verifier: webCryptoVerifier, chainValidator: validator, trustRegistry: w.x509Trust, clock: w.clock, didResolver: w.resolver, certnetStatusLists: listsOver(g),
    });
    const compact = await diploma(issuerSigner, { statusListId: LIST_ID, idx: 7 });
    assert.equal((await verifyStoredCredential(compact, { ...w.options, statusChecker })).ok, true);
  });
});

describe('did:certnet resolver: controllerAddress', () => {
  const resolveWith = async (controllerAddress: unknown) => {
    const w = await dpkiWorld({ routes: { [didUrl(DID)]: json(didBody({ metadata: { deactivated: false, versionId: 2, ...(controllerAddress === undefined ? {} : { controllerAddress }) } })) } });
    return (await w.resolver.resolve(DID)).didDocumentMetadata;
  };
  test('kept when it is a non-empty string', async () => {
    assert.deepEqual(await resolveWith(OWNER), { deactivated: false, versionId: 2, controllerAddress: OWNER });
    assert.equal((await resolveWith(' '))['controllerAddress'], ' ');
  });
  test('absent when empty, not a string, or not given; the other metadata is untouched', async () => {
    for (const bad of ['', 42, null, true, {}, [OWNER], [], undefined]) {
      const metadata = await resolveWith(bad);
      assert.equal('controllerAddress' in metadata, false, JSON.stringify(bad));
      assert.deepEqual(metadata, { deactivated: false, versionId: 2 }, JSON.stringify(bad));
    }
  });
  test('the resolver of a gateway answer without metadata has none either', async () => {
    const resolver = createCertNetDidResolver({
      gatewayUrl: GATEWAY, network: 'local', clock: fakeClock(), fetch: scriptedFetch({ [didUrl(DID)]: ok(JSON.stringify(didBody())) }).fetch,
    });
    assert.equal('controllerAddress' in (await resolver.resolve(DID)).didDocumentMetadata, false);
  });
});

describe('resolveDidVerificationKey: the relationship', () => {
  const method = (kid: string, jwk: object) => ({ id: kid, type: 'JsonWebKey2020', controller: DID, publicKeyJwk: jwk });
  const resolverFor = async (document: Record<string, unknown>) => (await dpkiWorld({ routes: { [didUrl(DID)]: json(didBody({ document })) } })).resolver;
  const ok1 = { ok: true, publicJwk: issuerSigner.publicJwk };

  test('a key only in assertionMethod is KEY_NOT_FOUND for authentication, and found for assertionMethod and by default', async () => {
    const resolver = await resolverFor({ authentication: [], assertionMethod: [KID] });
    assert.deepEqual(await resolveDidVerificationKey(KID, await resolverFor({ authentication: [], assertionMethod: [KID] }), 'authentication'), { ok: false, code: ErrorCodes.KEY_NOT_FOUND, detail: 'no authentication verification method of this DID for kid' });
    assert.deepEqual(await resolveDidVerificationKey(KID, resolver, 'assertionMethod'), ok1);
    assert.deepEqual(await resolveDidVerificationKey(KID, resolver), ok1);
  });

  test('a key in authentication is found for authentication; it is not for assertionMethod (the default stays assertionMethod)', async () => {
    const resolver = await resolverFor({ authentication: [KID], assertionMethod: [] });
    assert.deepEqual(await resolveDidVerificationKey(KID, resolver, 'authentication'), ok1);
    assert.equal((await resolveDidVerificationKey(KID, await resolverFor({ authentication: [KID], assertionMethod: [] }), 'assertionMethod')).ok, false);
    const byDefault = await resolveDidVerificationKey(KID, await resolverFor({ authentication: [KID], assertionMethod: [] }));
    assert.deepEqual([byDefault.ok, !byDefault.ok && byDefault.code], [false, ErrorCodes.KEY_NOT_FOUND]);
  });

  test('both relationships listing the key: found either way; a relationship that is missing or not a list finds nothing', async () => {
    const both = await resolverFor({ authentication: [KID], assertionMethod: [KID] });
    assert.deepEqual(await resolveDidVerificationKey(KID, both, 'authentication'), ok1);
    assert.deepEqual(await resolveDidVerificationKey(KID, await resolverFor({ authentication: [KID], assertionMethod: [KID] }), 'assertionMethod'), ok1);
    for (const authentication of [undefined, []]) {
      const r = await resolveDidVerificationKey(KID, await resolverFor({ authentication, assertionMethod: [KID] }), 'authentication');
      assert.deepEqual([r.ok, !r.ok && r.code], [false, ErrorCodes.KEY_NOT_FOUND], String(authentication));
    }
  });

  test('another key of the document, a key of another DID and a bad kid are not found, whatever the relationship', async () => {
    const other = await didSigner(`${DID}#key-2`);
    const resolver = () => resolverFor({ verificationMethod: [method(KID, issuerSigner.publicJwk), method(`${DID}#key-2`, other.publicJwk)], authentication: [KID], assertionMethod: [KID] });
    assert.equal((await resolveDidVerificationKey(`${DID}#key-2`, await resolver(), 'authentication')).ok, false);
    assert.equal((await resolveDidVerificationKey(`${OTHER_DID}#key-1`, await resolver(), 'authentication')).ok, false);
    assert.equal((await resolveDidVerificationKey(DID, await resolver(), 'authentication')).ok, false);
    assert.equal((await resolveDidVerificationKey(KID, await resolver(), 'authentication')).ok, true);
  });
});
