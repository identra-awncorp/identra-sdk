// Status lists on CertNet (`x/credstatus`) through the gateway (ADR-0020 addendum 2026-12-12; CertNet contract
// 0.2.0 of 03/12: 3-openapi-0.2.0.yaml `GET /v1/credential-statuses/{statusListId}`). Only the whole list is ever
// requested (never `?index=`: the gateway must not learn which credential is checked), with the last ETag so an
// unchanged list costs a 304. Nothing is used without asking the gateway again: a held copy only answers a 304.
// `chain` and `proof` are not read and `prove` is never sent (decision 15).
import { certNetGateway, type CertNetNetwork } from '../did-certnet.js';
import { utf8Encode } from '../encoding.js';
import type { HttpFetch } from '../interfaces.js';
import { FETCH_TIMEOUT_MS } from '../token-cache.js';

/** Size cap of one list answer in bytes: a dense list of 1000 entries is about 25 KB. */
export const CERTNET_STATUS_LIST_MAX_BYTES = 262_144;
export const CERTNET_STATUS_CACHE_MAX_LISTS = 100;
/** A `certnet_status_list.id` this SDK accepts (the contract gives only examples such as `sl-uni-2026`). */
export const CERTNET_STATUS_LIST_ID = /^[A-Za-z0-9._-]{1,128}$/;
const ANSWERS: readonly string[] = ['valid', 'suspended', 'revoked'];
const DECIMAL = /^(0|[1-9][0-9]{0,15})$/;

export type CertNetEntryStatus = 'valid' | 'suspended' | 'revoked';

/** A whole status list as the gateway answered it, checked against the contract's shape. */
export interface CertNetStatusList {
  statusListId: string;
  /** The account that owns the list (the only one that can change it, enforced on chain). */
  owner: string;
  maxIndex: number;
  /** Entries the gateway listed; an index in [0, maxIndex) that is not here is `valid`. */
  entries: ReadonlyMap<number, CertNetEntryStatus>;
}

export interface CertNetStatusLists {
  /**
   * The current list `statusListId`, asked of the gateway now (If-None-Match with the last ETag; a 304 answers
   * the held copy). Null when no usable answer was obtained: any status but 200/304, no answer, oversized, not the
   * contract's FullStatusListResult for that id, or a 304 with nothing held. Never throws.
   */
  fetchList(statusListId: string): Promise<CertNetStatusList | null>;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The list of a 200 body, or null when it is not a FullStatusListResult of `id` with an owner. */
export function parseCertNetStatusList(id: string, body: unknown): CertNetStatusList | null {
  if (!isObject(body) || body['statusListId'] !== id) return null;
  const { owner, maxIndex, entries } = body;
  if (typeof owner !== 'string' || owner === '') return null;
  if (!Number.isSafeInteger(maxIndex) || (maxIndex as number) < 1) return null;
  if (!isObject(entries)) return null;
  const map = new Map<number, CertNetEntryStatus>();
  for (const [k, v] of Object.entries(entries)) {
    if (!DECIMAL.test(k) || Number(k) >= (maxIndex as number) || typeof v !== 'string' || !ANSWERS.includes(v)) return null;
    map.set(Number(k), v as CertNetEntryStatus);
  }
  return { statusListId: id, owner, maxIndex: maxIndex as number, entries: map };
}

/**
 * CertNetStatusLists over `GET <gatewayUrl>/v1/credential-statuses/<id>`. The DID network is not needed to read a
 * list (a list id is not a DID) but is checked as for the resolver, so one gateway configuration serves both.
 * Holds the last answer and ETag of at most CERTNET_STATUS_CACHE_MAX_LISTS lists (least recently used dropped).
 * TypeError for bad options.
 */
export function createCertNetStatusLists(options: { gatewayUrl: string; network: CertNetNetwork; fetch: HttpFetch }): CertNetStatusLists {
  const base = certNetGateway(options);
  const httpFetch = options.fetch;
  const held = new Map<string, { etag: string; list: CertNetStatusList }>();

  return {
    async fetchList(id) {
      try {
        if (typeof id !== 'string' || !CERTNET_STATUS_LIST_ID.test(id)) return null;
        const prior = held.get(id);
        const headers: Record<string, string> = { accept: 'application/json' };
        if (prior) headers['if-none-match'] = prior.etag;
        const res = await httpFetch(`${base}/v1/credential-statuses/${encodeURIComponent(id)}`, {
          method: 'GET', headers, timeoutMs: FETCH_TIMEOUT_MS, maxBytes: CERTNET_STATUS_LIST_MAX_BYTES,
        });
        if (res.status === 304) {
          if (!prior) return null;
          held.delete(id);
          held.set(id, prior); // most recently used
          return prior.list;
        }
        if (res.status !== 200) return null;
        const text = await res.text();
        if (typeof text !== 'string' || text.length > CERTNET_STATUS_LIST_MAX_BYTES || utf8Encode(text).length > CERTNET_STATUS_LIST_MAX_BYTES) return null;
        const list = parseCertNetStatusList(id, JSON.parse(text));
        if (!list) return null;
        const etag = res.headers.get('etag');
        held.delete(id);
        if (typeof etag === 'string' && etag !== '' && etag.length <= 256) {
          if (held.size >= CERTNET_STATUS_CACHE_MAX_LISTS) held.delete(held.keys().next().value!);
          held.set(id, { etag, list });
        }
        return list;
      } catch {
        return null;
      }
    },
  };
}
