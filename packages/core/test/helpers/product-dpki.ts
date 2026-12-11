// The product-chain world (helpers/product.ts) plus three DID product organisations on the same
// scripted fetch (ADR-0020 addendum): each DID resolvable through a CertNet-shaped gateway, recognised
// in its trust registry for exactly its own stage's type, its status list signed by its DID key.
import {
  createCertNetDidResolver, createCertNetTrustRegistry, createStatusList, createStatusListChecker, createStatusListToken, issueProductEvent,
  productEventHash, productStageVct, type Signer, type StatusList, type VerifyProductChainOptions,
} from '@identra/sdk-core';
import { webCryptoHasher, webCryptoRandom, webCryptoVerifier } from '@identra/sdk-core/webcrypto';
import { ok, type Route } from './lists.js';
import { CODE, productWorld, TIMES } from './product.js';
import { didBody, didSigner, didUrl, GATEWAY, json, tirBody, tirUrl } from './dpki.js';

export const STAGES = ['san_xuat', 'kiem_dinh', 'phan_phoi'] as const;
export const DID_ORGS = ['nha-san-xuat-certnet', 'kiem-dinh-certnet', 'phan-phoi-certnet'] as const;
export const DIDS = ['did:certnet:local:00000000000000000000000000000a01', 'did:certnet:local:00000000000000000000000000000a02', 'did:certnet:local:00000000000000000000000000000a03'];
export const NAMES = ['Công ty Sản xuất Mẫu CertNet (DEMO)', 'Trung tâm Kiểm định Mẫu CertNet (DEMO)', 'Công ty Phân phối Mẫu CertNet (DEMO)'];
export const didStatusUri = (i: number) => `https://api-identra.awncorp.vn/issuers/${DID_ORGS[i]}/status/1`;
export const didSigners: Signer[] = await Promise.all(DIDS.map((did) => didSigner(`${did}#key-1`)));

/**
 * The X.509 product world plus three DID organisations on one scripted fetch: each DID resolvable,
 * recognised for exactly its own stage's type (`vcTypes` overrides), its status list signed by its DID key.
 */
export async function didProductWorld(o: { vcTypes?: (i: number) => string[] } = {}) {
  const w = await productWorld();
  const lists = DIDS.map(() => createStatusList());
  const routes = w.served.routes as Record<string, Route | (() => Route | Promise<Route>)>;
  for (const [i, did] of DIDS.entries()) {
    routes[didUrl(did)] = json(didBody({ did, jwk: didSigners[i]!.publicJwk }));
    for (const stage of STAGES) {
      routes[tirUrl(did, productStageVct(stage)!)] = json(tirBody({ issuerDid: did, displayName: NAMES[i], scopes: ['supply-chain'], vcTypes: o.vcTypes?.(i) ?? [productStageVct(STAGES[i])] }));
    }
  }
  async function publishDid(list: StatusList[] = lists) {
    for (const i of DIDS.keys()) routes[didStatusUri(i)] = ok(await createStatusListToken({ list: list[i]!, uri: didStatusUri(i), signer: didSigners[i]!, now: w.now }));
  }
  await publishDid();
  const clock = { now: () => w.now };
  function options(dpki = true): VerifyProductChainOptions {
    const base = w.options();
    const resolver = createCertNetDidResolver({ gatewayUrl: GATEWAY, network: 'local', fetch: w.served.fetch, clock });
    const trustRegistry = createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: 'local', fetch: w.served.fetch });
    const statusChecker = createStatusListChecker({ fetch: w.served.fetch, verifier: webCryptoVerifier, chainValidator: base.chainValidator, trustRegistry: base.trustRegistry, clock, didResolver: resolver });
    return dpki ? { ...base, statusChecker, dpki: { resolver, trustRegistry } } : base;
  }
  /** The DID-signed event of stage `index` by DID organisation `by` (default its own), linked to `previous`. */
  async function issueDid(index: number, previous: string | undefined, by = index, claims: Record<string, string> = {}) {
    const prev = previous === undefined ? {} : { prev: await productEventHash(previous, webCryptoHasher) };
    return issueProductEvent({
      signer: didSigners[by]!, hasher: webCryptoHasher, random: webCryptoRandom, clock: { now: () => new Date(w.now.getTime() - 600_000) },
      iss: DIDS[by]!, status: { idx: 20 + index, uri: didStatusUri(by) },
      claims: { ma_san_pham: CODE, cong_doan: STAGES[index]!, thoi_diem: TIMES[index]!, dia_diem: `Kho ${index + 1}`, mo_ta: `Công đoạn ${index + 1}`, ...prev, ...claims },
    });
  }
  async function didChain(n = 3) {
    const events: string[] = [];
    for (let i = 0; i < n; i++) events.push(await issueDid(i, events[i - 1]));
    return events;
  }
  const gatewayCalls = () => w.urls().filter((u) => u.startsWith(GATEWAY));
  return { ...w, lists, publishDid, options, issueDid, didChain, routes, gatewayCalls };
}
