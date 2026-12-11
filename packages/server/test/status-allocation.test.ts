// StatusListService.allocate(issuer, { entries }): bounded allocation for issuers whose lists are mirrored on
// CertNet (ADR-0020 addendum 2026-12-12, DESIGN A2): only indexes below `entries` are handed out, a list counts
// as full sooner and the next one opens, and a source of randomness that never gives an index in range ends in
// StatusListFullError instead of looping.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { STATUS_LIST_ENTRIES, type RandomSource } from '@identra/sdk-core';
import { webCryptoRandom } from '@identra/sdk-core/webcrypto';
import { createMemoryStatusListStorage, createStatusListService, StatusListFullError } from '@identra/sdk-server';
import { fakeClock, issuerUri } from './helpers.js';

const URI = (n = 1) => `${issuerUri('truong-mau')}/status/${n}`;
const unused = async (): Promise<never> => { throw new Error('unused'); };
const setup = (random: RandomSource = webCryptoRandom, storage = createMemoryStatusListStorage()) => ({
  storage,
  service: createStatusListService({ issuerUri, keyStore: { signer: unused, didSigner: unused, trustListSigner: unused, trustedRoots: () => [] }, storage, random, clock: fakeClock() }),
});
const bytesOf = (v: number) => new Uint8Array([v >> 16, (v >> 8) & 255, v & 255]);
/** The draws of `next(k)`, k = 0, 1, ...; counts the calls. */
const scripted = (next: (k: number) => number) => {
  const source = { calls: 0, bytes: () => bytesOf(next(source.calls++)) };
  return source;
};

describe('allocate(issuer, { entries: 1000 })', () => {
  test('every index is below 1000, over many allocations, and never the same index twice in a list', async () => {
    const { service, storage } = setup();
    const got = await Promise.all(Array.from({ length: 1500 }, () => service.allocate('truong-mau', { entries: 1000 })));
    assert.ok(got.every((g) => Number.isSafeInteger(g.idx) && g.idx >= 0 && g.idx < 1000), `max ${Math.max(...got.map((g) => g.idx))}`);
    assert.equal(new Set(got.map((g) => `${g.uri} ${g.idx}`)).size, 1500);
    assert.ok(got.some((g) => g.uri === URI(2)), '1500 do not fit in a list of 1000: the next one opened');
    assert.ok(storage.reservedCount('truong-mau', 1) <= 1000);
    assert.ok(got.some((g) => g.idx > 800) && got.some((g) => g.idx < 200), 'spread over the whole range');
  });

  test('a source giving an index of 1000 or more most of the time: it still ends, and never hands out 1000 or more', async () => {
    // Three draws in four land in 1000..1023 (the low 10 bits of the mask), one in four is a usable index.
    const random = scripted((k) => (k % 4 === 3 ? (k >> 2) % 1000 : 1000 + (k % 24)));
    const { service } = setup(random);
    const got = [];
    for (let i = 0; i < 200; i++) got.push(await service.allocate('truong-mau', { entries: 1000 }));
    assert.ok(got.every((g) => g.idx < 1000), JSON.stringify(got.filter((g) => g.idx >= 1000)));
    assert.equal(new Set(got.map((g) => `${g.uri} ${g.idx}`)).size, 200);
    assert.ok(random.calls >= 800, 'the out-of-range draws were drawn again');
    // Seven in eight out of range, with the high bits set as well (the 17-bit value is masked to 10 bits, then compared).
    const sparse = scripted((k) => (k % 8 === 7 ? 3 + (k >> 3) : 0x1ffff - (k % 20)));
    const second = setup(sparse);
    for (let i = 0; i < 100; i++) assert.ok((await second.service.allocate('truong-mau', { entries: 1000 })).idx < 1000);
  });

  test('the boundary: 999 is handed out, 1000 never is', async () => {
    const edge = setup(scripted((k) => [999, 1000, 1000, 998][k % 4]!));
    const got = [];
    for (let i = 0; i < 2; i++) got.push((await edge.service.allocate('truong-mau', { entries: 1000 })).idx);
    assert.deepEqual(got, [999, 998]);
    const exact = setup(scripted((k) => [1000, 1000, 0][k % 3]!));
    assert.equal((await exact.service.allocate('truong-mau', { entries: 1000 })).idx, 0);
  });

  test('a list whose first 1000 indexes are used is full for it: the next list opens, and its indexes are below 1000 too', async () => {
    const storage = createMemoryStatusListStorage();
    for (let idx = 0; idx < 1000; idx++) assert.equal(await storage.reserve('truong-mau', 1, idx), true);
    const { service } = setup(webCryptoRandom, storage);
    const got = await Promise.all(Array.from({ length: 20 }, () => service.allocate('truong-mau', { entries: 1000 })));
    assert.ok(got.every((g) => g.uri === URI(2) && g.n === 2 && g.idx < 1000), JSON.stringify(got));
    assert.equal(storage.reservedCount('truong-mau', 1), 1000, 'list 1 got nothing more');
    // Without the bound the same list is not full: the index lands above 1000 in list 1.
    const again = createMemoryStatusListStorage();
    for (let idx = 0; idx < 1000; idx++) await again.reserve('truong-mau', 1, idx);
    const unbounded = await setup(webCryptoRandom, again).service.allocate('truong-mau');
    assert.deepEqual([unbounded.uri, unbounded.idx >= 1000], [URI(1), true]);
  });

  test('a source that ALWAYS gives an index at or above entries is StatusListFullError, after a bounded number of draws, with nothing reserved', async () => {
    const random = scripted((k) => 1000 + (k % 24));
    const { service, storage } = setup(random);
    await assert.rejects(service.allocate('truong-mau', { entries: 1000 }), StatusListFullError);
    assert.ok(random.calls > 0 && random.calls <= 2 * 64 * 8, `${random.calls} draws: bounded (two lists, 512 draws each at most)`);
    assert.equal(storage.reservedCount('truong-mau', 1) + storage.reservedCount('truong-mau', 2), 0);
    // With the bound as large as the index the same source is served: the bound is the only thing refusing it.
    assert.equal((await setup(scripted((k) => 1000 + (k % 24))).service.allocate('truong-mau', { entries: 1024 })).idx >= 1000, true);
  });

  test('entries: 1 gives index 0 of each list in turn', async () => {
    const { service } = setup();
    assert.deepEqual(await service.allocate('truong-mau', { entries: 1 }), { uri: URI(1), n: 1, idx: 0 });
    assert.deepEqual(await service.allocate('truong-mau', { entries: 1 }), { uri: URI(2), n: 2, idx: 0 });
    assert.deepEqual(await service.allocate('truong-mau', { entries: 1 }), { uri: URI(3), n: 3, idx: 0 });
  });
});

describe('allocate: the entries option', () => {
  test('0, 131073, 1.5, negative, NaN, Infinity, a string: RangeError, and nothing is reserved', async () => {
    const { service, storage } = setup();
    for (const entries of [0, 131_073, STATUS_LIST_ENTRIES + 1, 1.5, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, '1000']) {
      await assert.rejects(service.allocate('truong-mau', { entries } as never), RangeError, String(entries));
    }
    assert.equal(storage.reservedCount('truong-mau', 1), 0);
  });

  test('1 and the whole list (131072) are allowed; without the option the whole list is used, as before', async () => {
    const whole = setup(scripted((k) => [131_071, 100_000, 65_536][k % 3]!));
    assert.deepEqual((await whole.service.allocate('truong-mau', { entries: STATUS_LIST_ENTRIES })).idx, 131_071);
    assert.equal((await whole.service.allocate('truong-mau')).idx, 100_000);
    assert.equal((await whole.service.allocate('truong-mau', {})).idx, 65_536);
    const { service } = setup();
    const got = await Promise.all(Array.from({ length: 300 }, () => service.allocate('truong-mau')));
    assert.ok(got.some((g) => g.idx >= 1000), 'the default range is the whole list');
  });
});
