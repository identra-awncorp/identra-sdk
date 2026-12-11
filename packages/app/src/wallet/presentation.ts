// The wallet's side of OpenID4VP 1.0, cross-device, direct_post.jwt (ADR-0011, ADR-0015 sections 5
// and 6, ADR-0008 sections 4 and 5, docs/architecture.md section 9).
// resolve: QR -> request object (GET, the QR's origin only) -> our checks of the JWS, the
// certificate chain and the client_id -> trust lookup -> DCQL match against the vault. Nothing is
// signed and no key is touched. submit: presentation of exactly the chosen claim set, KB-JWT bound
// to client_id and nonce, encrypted to the session key, POSTed to response_uri. decline: forgets the
// request and, for a trusted verifier when nothing was delivered, POSTs the OpenID4VP error response.
import {
  base64UrlDecode, claimSetsNested, createPresentation, decodeCredentialUnverified, isCertNetDid, normalizeEcPublicJwk, resolveDidVerificationKey,
  sanitizeIssuerDisplayName, splitDidUrl, UNSAFE_DISPLAY_TEXT, utf8Decode, utf8Encode, VERIFIER_ROLE_TYPE,
  type EcPublicJwk, type ErrorCode,
} from '@identra/sdk-core';
import { encryptJwe, type JweEnc } from '../jwe.js';
import type { WalletContext } from './context.js';
import { askingOnce, issuerNamesOf, trustPathOf } from './credentials.js';
import { CredentialVaultError } from '../credential-vault.js';
import { Fail, keyFailureCode, vaultFailureCode, WalletErrorCodes as C, type WalletErrorCode, type WalletFailure } from './errors.js';
import { guardFetch, httpsOrigin, PROTOCOL_MAX_BYTES, PROTOCOL_TIMEOUT_MS, WalletFetchError } from './fetch.js';
import { failureOf, matchDcql, resolvePresentationRequest, type JarToCheck } from './library.js';

const QR_PREFIX = 'openid4vp://?';
const CLIENT_ID = /^x509_hash:[A-Za-z0-9_-]{43}$/;
/** OpenID4VP 1.0 section 5.9.3, for a did:certnet DID only (ADR-0020 addendum 2026-12-12). */
const DID_CLIENT_ID_PREFIX = 'decentralized_identifier:';
const didOfClientId = (clientId: string): string | null => {
  const did = clientId.startsWith(DID_CLIENT_ID_PREFIX) ? clientId.slice(DID_CLIENT_ID_PREFIX.length) : null;
  return isCertNetDid(did) ? did : null;
};
const SKEW_SECONDS = 60;
const MAX_REQUEST_SECONDS = 600;
const SIOP_AUDIENCE = 'https://self-issued.me/v2';
/**
 * A request is sent to the verifier at most this many times: the first submit plus at most two
 * retries after the verifier's 503 `issuer_registry_unavailable`. Each send hands the verifier a
 * readable, freshly signed presentation of the same claims; a real outage of its CertNet gateway is
 * either over within the request's minutes or not worth more prompts, and a verifier that keeps
 * answering 503 must not be able to collect fresh signatures at will.
 */
export const MAX_PRESENTATION_SENDS = 3;
/**
 * How long a wallet remembers a request it delivered (any answer but 200, or a POST that failed in
 * the network, which the verifier may have read): MAX_REQUEST_SECONDS from the
 * first delivery, the longest any request object resolved before that delivery can still be used
 * (exp is at most 600 s after its fetch), so none of them outlives the pin; a request resolved while
 * pinned expires with the pin at the latest.
 */
const PIN_MS = MAX_REQUEST_SECONDS * 1000;
/** Requests a wallet remembers at once; when that many are live, a new delivery is not pinned (and a 503 of that kind is VERIFIER_ERROR). */
export const MAX_PRESENTATION_PINS = 32;

/**
 * Who asks. X.509 path: the trust-list entry (`ten`, `maToChuc`). DID path (client_id `decentralized_identifier:<did>`):
 * `did`, and `ten` the name the CertNet trust registry holds for it (sanitised), else the DID itself; show the DID with it.
 */
export type VerifierIdentity =
  | { trusted: true; ten: string; maToChuc: string; did?: undefined }
  | { trusted: true; ten: string; did: string; maToChuc?: undefined }
  | { trusted: false };

export interface PresentationMatch {
  credentialId: string;
  vct: string;
  /** From the trust list; null while it cannot be read, and always on the DID path. */
  issuerName: string | null;
  /** As in CredentialSummary: `did` with the issuer's DID for a credential of the DID trust path (ADR-0020). */
  trustPath: 'x509' | 'did';
  issuerDid: string | null;
  /**
   * DID path only, as in CredentialDetails: the CertNet trust registry name from this credential's
   * own check made at this resolve, or null. Always with the DID. The lookups of one resolve run
   * together and ask CertNet once per DID and per (DID, type).
   */
  issuerDisplayName?: string | null;
  /** The claim sets this credential can satisfy, in the verifier's order of preference. */
  claimSets: { index: number; claims: string[] }[];
}

export interface ResolvedPresentation {
  clientId: string;
  verifier: VerifierIdentity;
  /** VERIFIER_NOT_TRUSTED when the verifier is not in the trust list: show a red warning (ADR-0011 point 3). */
  warning?: typeof C.VERIFIER_NOT_TRUSTED;
  /** The trusted verifier's stated purpose (DCQL credential set `purpose`), sanitised; never for an untrusted verifier. */
  purpose?: string | { vi?: string; en?: string };
  matches: PresentationMatch[];
  expiresAt: string;
  /**
   * Non-null when this wallet already sent a presentation for this request (same verifier
   * `clientId`, same QR `request_uri`) and did not get a 200 back: the verifier answered that it
   * could not check it (DID_RESOLUTION_UNAVAILABLE), answered anything else (VERIFIER_ERROR), or
   * the connection failed after the POST started (NETWORK_ERROR); it may hold the presentation. Only `credentialId` with `claimSetIndex` (the same claims) can
   * be sent; `sends` is how many times it was sent. Show the locked "try again" screen. As of the
   * resolve: `submit` enforces the pin as it is at the time it is called.
   */
  pinned: { credentialId: string; claimSetIndex: number; sends: number } | null;
}

/**
 * The answer of `submit`. With NETWORK_ERROR, `notSent: true` when the response certainly never left
 * the phone (offline, name not resolved, connection refused: WalletFetchError.notSent): nothing is
 * pinned or counted and the same object may be submitted again with any offered choice. Every other
 * failure after the POST started pins the request (M1); after a 5xx or a network failure (the
 * verifier may have accepted it and the answer was lost) the object is kept for a resend of the same
 * response while sends are left (LG-16); after a 4xx (REQUEST_ANSWERED among them) it is not.
 */
export type SubmitResult = { ok: true } | (WalletFailure & { delivered?: true; notSent?: true });

/**
 * What the verifier received for a request: the only thing the wallet will send it again, at most
 * MAX_PRESENTATION_SENDS times in all. `jwe` is the very response sent (LG-16): sent again unchanged
 * while the request's nonce, state, response_uri and key are those it was made for (`jweFor`), so a
 * verifier that already accepted it answers 200 again; otherwise the same claims are signed anew.
 */
interface Pin { credentialId: string; claimSetIndex: number; claims: string[]; sends: number; until: number; jwe: string; jweFor: string }
/** The request parameters a response is made for. */
const responseFor = (s: RequestState) => JSON.stringify([s.nonce, s.state ?? null, s.responseUri, s.encryptionJwk]);

interface RequestState {
  /** The request as the user met it: the verifier (client_id, which the request object's certificate must match) and the QR's request_uri. */
  key: string;
  origin: string;
  clientId: string;
  trusted: boolean;
  nonce: string;
  state: string | undefined;
  responseUri: string;
  encryptionJwk: EcPublicJwk & { kid?: string };
  enc: JweEnc;
  queryId: string;
  claimSets: string[][];
  expiresAt: number;
  offered: Map<string, number[]>;
}
const requests = new WeakMap<ResolvedPresentation, RequestState>();
/** Requests whose response is being POSTed; submit or decline meanwhile removes the entry, so the request is not kept for a retry. */
const sending = new WeakMap<ResolvedPresentation, RequestState>();

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const fail = (code: WalletErrorCode): WalletFailure => ({ ok: false, code });
/** The OAuth `error` of a JSON error body, or null. */
function oauthErrorOf(body: string): unknown {
  try {
    return (JSON.parse(body) as { error?: unknown } | null)?.error ?? null;
  } catch {
    return null;
  }
}

/** `client_id` and `request_uri` of a QR text that carries exactly those two parameters. */
function parseQr(qrText: unknown): { clientId: string; requestUri: string; origin: string } {
  if (typeof qrText !== 'string' || !qrText.startsWith(QR_PREFIX) || qrText.length > 2048) throw new Fail(C.REQUEST_INVALID);
  const params = new URLSearchParams(qrText.slice(QR_PREFIX.length));
  const names: string[] = [];
  params.forEach((_v, k) => names.push(k));
  const clientId = params.get('client_id');
  const requestUri = params.get('request_uri');
  // No request by value, no request_uri_method (GET only), no other client identifier prefix, nothing else.
  if (names.length !== 2 || clientId === null || requestUri === null || !(CLIENT_ID.test(clientId) || didOfClientId(clientId) !== null)) throw new Fail(C.REQUEST_INVALID);
  const origin = httpsOrigin(requestUri);
  if (origin === null) throw new Fail(C.URL_NOT_ALLOWED);
  return { clientId, requestUri, origin };
}

const MAX_PURPOSE_LENGTH = 300;
const safeText = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_PURPOSE_LENGTH && !UNSAFE_DISPLAY_TEXT.test(v);

/**
 * The verifier's stated purpose (`credential_sets[0].purpose`) when it is a safe string or
 * `{ vi?, en? }` of safe strings (at most 300 characters, none of UNSAFE_DISPLAY_TEXT); anything
 * else is dropped, not an error.
 */
function purposeOf(q: Record<string, unknown>): string | { vi?: string; en?: string } | undefined {
  const raw = Array.isArray(q['credential_sets']) && isObject(q['credential_sets'][0]) ? q['credential_sets'][0]['purpose'] : undefined;
  if (safeText(raw)) return raw;
  if (!isObject(raw) || Object.keys(raw).some((k) => k !== 'vi' && k !== 'en') || Object.keys(raw).length === 0) return undefined;
  if (!Object.values(raw).every(safeText)) return undefined;
  return { ...(raw['vi'] !== undefined ? { vi: raw['vi'] as string } : {}), ...(raw['en'] !== undefined ? { en: raw['en'] as string } : {}) };
}

/** The one `credential_sets` form accepted: absent, or exactly one set with exactly one option naming `id` (it carries the purpose). */
function plainCredentialSets(q: Record<string, unknown>, id: string): boolean {
  const sets = q['credential_sets'];
  if (sets === undefined) return true;
  if (!Array.isArray(sets) || sets.length !== 1 || !isObject(sets[0])) return false;
  const { options, required, purpose, ...rest } = sets[0];
  void purpose;
  return Object.keys(rest).length === 0 && (required === undefined || required === true) && Array.isArray(options) && options.length === 1 &&
    Array.isArray(options[0]) && options[0].length === 1 && options[0][0] === id;
}

const sameClaims = (a: string[], b: string[]) => a.length === b.length && a.every((n) => b.includes(n));

export function createPresentations(ctx: WalletContext) {
  // Per wallet instance, in memory: nonce, state and response_uri are the verifier's to change on
  // every fetch of the request URI, so they are not part of the key.
  const pins = new Map<string, Pin>();
  /** Keys whose response is being POSTed, from any resolved object: one send at a time per request. */
  const inFlight = new Set<string>();
  const livePin = (key: string): Pin | undefined => {
    const pin = pins.get(key);
    if (pin && ctx.clock.now().getTime() >= pin.until) pins.delete(key);
    return pins.get(key);
  };
  /** The pin of the request refuses this choice: used up, another credential, or other claims (more or fewer) than were sent. */
  const pinRefuses = (s: RequestState, choice: { credentialId: string; claimSetIndex: number }): boolean => {
    const pin = livePin(s.key);
    return pin !== undefined && (pin.sends >= MAX_PRESENTATION_SENDS || pin.credentialId !== choice.credentialId || !sameClaims(s.claimSets[choice.claimSetIndex]!, pin.claims));
  };
  /** A new pin for what was just delivered; null when MAX_PRESENTATION_PINS live pins are held. */
  const newPin = (s: RequestState, choice: { credentialId: string; claimSetIndex: number }, jwe: string): Pin | null => {
    const now = ctx.clock.now().getTime();
    for (const [k, p] of pins) if (now >= p.until) pins.delete(k);
    if (pins.size >= MAX_PRESENTATION_PINS) return null;
    const pin = { credentialId: choice.credentialId, claimSetIndex: choice.claimSetIndex, claims: [...s.claimSets[choice.claimSetIndex]!], sends: 1, until: now + PIN_MS, jwe, jweFor: responseFor(s) };
    pins.set(s.key, pin);
    return pin;
  };

  const depsFor = (origin: string) => ({
    fetch: guardFetch(ctx.fetch, { allow: (_u: string, o: string) => o === origin, maxBytes: PROTOCOL_MAX_BYTES, timeoutMs: PROTOCOL_TIMEOUT_MS }),
    hasher: ctx.hasher,
    random: ctx.random,
  });

  /**
   * The request object's signer, before its signature is checked. X.509 (`x509_hash:`): the x5c chain validates for
   * profile `request`; the client_id it gives is `x509_hash:<fingerprint>`. DID (`decentralized_identifier:<did>`, only
   * with the DID trust path configured): no x5c, the header kid is `<did>#<fragment>` of the client_id's DID (checked
   * before any request), and that key is an `authentication` P-256 key of the DID's current document. CertNet not
   * answering is DID_RESOLUTION_UNAVAILABLE ("could not be checked"); any other failure refuses the request.
   */
  async function requestSigner(jar: JarToCheck, clientId: string): Promise<
    { jwk: EcPublicJwk; clientId: string; fingerprint: string; organisation: string | undefined; did?: undefined } | { jwk: EcPublicJwk; clientId: string; did: string }
  > {
    const did = didOfClientId(clientId);
    if (did === null) {
      if (!Array.isArray(jar.x5c) || !jar.x5c.every((c) => typeof c === 'string')) throw new Fail(C.REQUEST_INVALID);
      const chain = await ctx.chainValidator.validate({ x5c: jar.x5c as string[], profile: 'request', now: ctx.clock.now() });
      if (!chain.ok || !chain.leaf?.publicJwk || !chain.fingerprint) throw new Fail((chain.code ?? C.CERT_CHAIN_UNTRUSTED) as WalletErrorCode);
      return { jwk: chain.leaf.publicJwk, clientId: `x509_hash:${chain.fingerprint}`, fingerprint: chain.fingerprint, organisation: chain.leaf.subject.organizationIdentifier };
    }
    if (!ctx.dpki) throw new Fail(C.REQUEST_INVALID);
    const kid = jar.header['kid'];
    if (jar.x5c !== undefined || 'x5c' in jar.header || typeof kid !== 'string' || jar.didUrl !== kid || splitDidUrl(kid)?.did !== did) throw new Fail(C.CLIENT_ID_MISMATCH);
    if (ctx.didNetwork !== null && !isCertNetDid(did, ctx.didNetwork)) throw new Fail(C.REQUEST_INVALID);
    const key = await resolveDidVerificationKey(kid, ctx.dpki.resolver, 'authentication');
    if (!key.ok) throw new Fail(key.code === 'DID_RESOLUTION_UNAVAILABLE' ? C.DID_RESOLUTION_UNAVAILABLE : key.code === 'ALG_NOT_ALLOWED' ? C.ALG_NOT_ALLOWED : C.KEY_NOT_FOUND);
    return { jwk: key.publicJwk, clientId, did };
  }

  /** Every rule on the request object (architecture section 9); the code of the first broken one, or the parts the wallet uses. */
  async function checkJar(jar: JarToCheck, qr: { clientId: string; origin: string }) {
    const now = ctx.clock.now();
    if (jar.alg !== 'ES256' || jar.header['alg'] !== 'ES256') throw new Fail(C.ALG_NOT_ALLOWED);
    if (jar.header['typ'] !== 'oauth-authz-req+jwt') throw new Fail(C.REQUEST_INVALID);
    const signer = await requestSigner(jar, qr.clientId);
    let signature: Uint8Array;
    try {
      signature = base64UrlDecode(jar.signature);
    } catch {
      throw new Fail(C.SIGNATURE_INVALID);
    }
    if (signature.length !== 64 || !(await ctx.verifier.verify(signer.jwk, utf8Encode(jar.signingInput), signature))) throw new Fail(C.SIGNATURE_INVALID);
    let p: Record<string, unknown>;
    try {
      p = JSON.parse(utf8Decode(base64UrlDecode(jar.signingInput.split('.')[1] ?? ''))) as Record<string, unknown>;
    } catch {
      throw new Fail(C.REQUEST_INVALID);
    }
    if (signer.clientId !== qr.clientId || p['client_id'] !== qr.clientId) throw new Fail(C.CLIENT_ID_MISMATCH);
    if (p['response_mode'] !== 'direct_post.jwt' || p['response_type'] !== 'vp_token' || p['aud'] !== SIOP_AUDIENCE) throw new Fail(C.REQUEST_INVALID);
    if (httpsOrigin(p['response_uri']) !== qr.origin) throw new Fail(C.URL_NOT_ALLOWED);
    if (typeof p['nonce'] !== 'string' || p['nonce'].length < 16 || (p['state'] !== undefined && typeof p['state'] !== 'string')) throw new Fail(C.REQUEST_INVALID);
    const t = now.getTime() / 1000;
    if (typeof p['exp'] !== 'number' || !Number.isFinite(p['exp'])) throw new Fail(C.REQUEST_INVALID);
    if (p['iat'] !== undefined && (typeof p['iat'] !== 'number' || p['iat'] > t + SKEW_SECONDS)) throw new Fail(C.REQUEST_INVALID);
    // A request lives minutes, not years: exp at most 600 s after min(iat, now).
    if (p['exp'] > Math.min((p['iat'] as number | undefined) ?? t, t) + MAX_REQUEST_SECONDS) throw new Fail(C.REQUEST_INVALID);
    // No skew here: the library refuses an exp in the past with a generic error, and submit refuses an
    // expired request anyway, so an exp that is not in the future is REQUEST_EXPIRED, decided by us first.
    if (p['exp'] <= t) throw new Fail(C.REQUEST_EXPIRED);
    const meta = isObject(p['client_metadata']) ? p['client_metadata'] : {};
    const keys = isObject(meta['jwks']) && Array.isArray(meta['jwks']['keys']) ? (meta['jwks']['keys'] as unknown[]).filter((k) => isObject(k) && k['alg'] === 'ECDH-ES' && (k['use'] ?? 'enc') === 'enc') : [];
    const key = keys.length === 1 ? (keys[0] as Record<string, unknown>) : null;
    const publicJwk = normalizeEcPublicJwk(key);
    if (!key || !publicJwk) throw new Fail(C.REQUEST_INVALID);
    const encValues = Array.isArray(meta['encrypted_response_enc_values_supported']) ? meta['encrypted_response_enc_values_supported'] : ['A128GCM'];
    const enc: JweEnc | null = encValues.includes('A256GCM') ? 'A256GCM' : encValues.includes('A128GCM') ? 'A128GCM' : null;
    const query = isObject(p['dcql_query']) ? p['dcql_query'] : null;
    const credentialQueries = query && Array.isArray(query['credentials']) ? query['credentials'] : [];
    const cq = credentialQueries.length === 1 && isObject(credentialQueries[0]) ? credentialQueries[0] : null;
    if (!enc || !query || !cq || cq['format'] !== 'dc+sd-jwt' || typeof cq['id'] !== 'string') throw new Fail(C.REQUEST_INVALID);
    // One credential, no `multiple`, no value matching, credential_sets only in the form that carries the purpose.
    if (cq['multiple'] === true || !plainCredentialSets(query, cq['id'])) throw new Fail(C.REQUEST_INVALID);
    // Claim set entries are claim ids; each claim must be one top-level name, which is what gets disclosed.
    const claimNames = new Map<string, string>();
    for (const c of Array.isArray(cq['claims']) ? cq['claims'] : []) {
      const path = isObject(c) ? c['path'] : undefined;
      if (!isObject(c) || typeof c['id'] !== 'string' || !Array.isArray(path) || path.length !== 1 || typeof path[0] !== 'string' || 'values' in c) throw new Fail(C.REQUEST_INVALID);
      claimNames.set(c['id'], path[0]);
    }
    const sets = Array.isArray(cq['claim_sets']) ? (cq['claim_sets'] as unknown[]) : [[...claimNames.keys()]];
    const claimSets = sets.map((set) => (Array.isArray(set) ? set.map((id) => claimNames.get(id as string)) : []));
    if (claimSets.some((set) => set.length === 0 || set.some((n) => n === undefined))) throw new Fail(C.REQUEST_INVALID);
    // ADR-0008 section 5: each later option only shrinks the first, so "share less" never adds a field.
    if (!claimSetsNested(claimSets as string[][])) throw new Fail(C.REQUEST_INVALID);
    return {
      ...signer,
      state: {
        nonce: p['nonce'], state: p['state'] as string | undefined, responseUri: p['response_uri'] as string,
        encryptionJwk: { ...publicJwk, ...(typeof key['kid'] === 'string' ? { kid: key['kid'] } : {}) }, enc,
        queryId: cq['id'], claimSets: claimSets as string[][], expiresAt: (p['exp'] as number) * 1000, query, purpose: purposeOf(query),
      },
    };
  }

  /** The vault's credentials the query can use, with the claim sets each satisfies. */
  async function match(query: Record<string, unknown>, queryId: string, claimSets: string[][]): Promise<PresentationMatch[]> {
    const vcts = (((query['credentials'] as Record<string, unknown>[])[0]!['meta'] as Record<string, unknown> | undefined)?.['vct_values'] as unknown[] | undefined) ?? [];
    let rows;
    try {
      rows = (await ctx.vault.list()).filter((r) => vcts.includes(r.vct));
    } catch (e) {
      throw new Fail(vaultFailureCode(e));
    }
    const held: { id: string; vct: string; compact: string; claims: Record<string, unknown>; path: ReturnType<typeof trustPathOf> }[] = [];
    for (const row of rows) {
      let compact: string;
      try {
        compact = await ctx.vault.open(row.id);
      } catch (e) {
        // A row that does not decrypt is not offered (purgeUndecryptable reports it); a data key that
        // cannot be read (cancelled, locked, invalidated) or a failing vault ends the resolve.
        if (e instanceof CredentialVaultError && e.code === 'UNDECRYPTABLE') continue;
        throw new Fail(vaultFailureCode(e));
      }
      try {
        const d = decodeCredentialUnverified(compact);
        held.push({ id: row.id, vct: d.payload['vct'] as string, compact, claims: Object.fromEntries(d.disclosures.map((x) => [x.name, x.value])), path: trustPathOf(row) });
      } catch {
        // not a compact this wallet stored: skipped
      }
    }
    const satisfied = matchDcql(query, queryId, held);
    if (!satisfied) throw new Fail(C.REQUEST_INVALID);
    const offered = held.flatMap((h, i) => (satisfied[i]!.length === 0 ? [] : [{ h, sets: satisfied[i]! }]));
    // Names looked up together, CertNet asked once per DID and per (DID, type): a hanging gateway costs
    // one timeout for the whole request, not one per credential (issuerNamesOf never rejects).
    const shared = ctx.dpki ? { ...ctx, dpki: askingOnce(ctx.dpki) } : ctx;
    const names = await Promise.all(offered.map(({ h }) => issuerNamesOf(shared, h.compact, h.path.trustPath)));
    return offered.map(({ h, sets }, i) => ({
      credentialId: h.id, vct: h.vct, ...names[i]!, ...h.path,
      claimSets: sets.map((index) => ({ index, claims: [...claimSets[index]!] })),
    }));
  }

  async function resolve(qrText: string): Promise<{ ok: true; request: ResolvedPresentation } | WalletFailure> {
    try {
      const qr = parseQr(qrText);
      if (ctx.allowedOrigins && !ctx.allowedOrigins.includes(qr.origin)) throw new Fail(C.URL_NOT_ALLOWED);
      const key = `${qr.clientId} ${qr.requestUri}`;
      // Sent as often as allowed: not even fetched again.
      if ((livePin(key)?.sends ?? 0) >= MAX_PRESENTATION_SENDS) throw new Fail(C.REQUEST_INVALID);
      const deps = depsFor(qr.origin);
      let checked: Awaited<ReturnType<typeof checkJar>> | undefined;
      let refused: unknown;
      let fetchFailure: WalletErrorCode | undefined;
      let answered: number | undefined;
      const recording = async (url: string, init?: Parameters<typeof deps.fetch>[1]) =>
        deps.fetch(url, init).then((r) => ((answered = r.status), r), (e: unknown) => {
          if (e instanceof WalletFetchError) fetchFailure = e.code === 'ISSUER_ERROR' ? C.VERIFIER_ERROR : e.code;
          throw e;
        });
      try {
        await resolvePresentationRequest(qrText, { ...deps, fetch: recording, now: ctx.clock.now() }, async (jar) => {
          try {
            checked = await checkJar(jar, qr);
            return checked.jwk;
          } catch (e) {
            refused = e;
            return null;
          }
        });
      } catch (e) {
        // The library swallows fetch errors and our own refusal; report what we recorded.
        if (refused) throw refused;
        // 404: the verifier no longer serves it (answered, cancelled or expired), not a bad request (LG-30).
        const f = failureOf(e);
        throw new Fail(fetchFailure ?? (answered === 404 ? C.REQUEST_EXPIRED : f.code === 'ISSUER_ERROR' ? C.REQUEST_INVALID : f.code));
      }
      if (!checked) throw new Fail(C.REQUEST_INVALID);
      let identity: VerifierIdentity;
      try {
        if (checked.did !== undefined) {
          // DID path: recognised as a verifier in the CertNet trust registry (TEMPORARY: CertNet 0.2 has no verifier registry).
          const trust = await ctx.dpki!.trustRegistry.lookupIssuer(checked.did, VERIFIER_ROLE_TYPE, ctx.clock.now());
          identity = trust.trusted ? { trusted: true, ten: sanitizeIssuerDisplayName(trust.displayName) ?? checked.did, did: checked.did } : { trusted: false };
        } else {
          const entry = await ctx.trustRegistry.lookup(checked.fingerprint, ctx.clock.now());
          identity = entry !== null && entry.mucDich === 'request' && entry.maToChuc === checked.organisation ? { trusted: true, ten: entry.ten, maToChuc: entry.maToChuc } : { trusted: false };
        }
      } catch {
        // Fail closed (TrustListUnavailableError or any other failure): the wallet cannot tell the user who is asking.
        throw new Fail(C.TRUST_LIST_UNAVAILABLE);
      }
      const trusted = identity.trusted;
      const s = checked.state;
      const matches = await match(s.query, s.queryId, s.claimSets);
      const state: RequestState = {
        key, origin: qr.origin, clientId: qr.clientId, trusted, nonce: s.nonce, state: s.state, responseUri: s.responseUri,
        encryptionJwk: s.encryptionJwk, enc: s.enc, queryId: s.queryId, claimSets: s.claimSets, expiresAt: s.expiresAt,
        offered: new Map(matches.map((m) => [m.credentialId, m.claimSets.map((c) => c.index)])),
      };
      // Delivered before: answerable only with what was sent, and not after the pin is forgotten.
      const pin = livePin(key);
      if (pin) {
        if (!state.offered.get(pin.credentialId)?.includes(pin.claimSetIndex) || pinRefuses(state, pin)) throw new Fail(C.REQUEST_INVALID);
        state.expiresAt = Math.min(state.expiresAt, pin.until);
      }
      const resolved: ResolvedPresentation = {
        clientId: qr.clientId,
        verifier: identity,
        ...(trusted ? {} : { warning: C.VERIFIER_NOT_TRUSTED }),
        // Free text from an unverified party under a warning would be an impersonation tool.
        ...(trusted && s.purpose !== undefined ? { purpose: s.purpose } : {}),
        matches,
        expiresAt: new Date(state.expiresAt).toISOString(),
        pinned: pin ? { credentialId: pin.credentialId, claimSetIndex: pin.claimSetIndex, sends: pin.sends } : null,
      };
      requests.set(resolved, state);
      return { ok: true, request: resolved };
    } catch (e) {
      return e instanceof Fail ? fail(e.code) : fail(failureOf(e).code);
    }
  }

  /**
   * A resolved request is answered at most once: it is forgotten right before the response is sent,
   * so a second submit (or a decline afterwards) is REQUEST_INVALID. A failure before sending
   * (biometric prompt cancelled, untrusted verifier refused, storage) leaves it usable, and so does
   * DID_RESOLUTION_UNAVAILABLE with `delivered: true`: the verifier received the presentation but
   * could not check a DID-path credential now and kept the session open. The request is pinned to
   * what was sent after that answer and after any other failure once the POST started (any status
   * but 200, NETWORK_ERROR: the verifier may have it), in this wallet instance, for every object
   * `resolve` returns for it (same client_id and request_uri) for PIN_MS: a retry sends the same
   * response again (Pin.jwe) or, when the verifier changed the request's parameters, a fresh
   * presentation of the same credential and claims; any other choice is REQUEST_INVALID, forgets
   * that object and sends nothing. At most MAX_PRESENTATION_SENDS sends per request in all, one at a
   * time. After such a failure the object itself stays usable for that retry (SubmitResult). A
   * failure that certainly never left the phone (`notSent`) pins and counts nothing.
   */
  async function submit(
    resolved: ResolvedPresentation,
    choice: { credentialId: string; claimSetIndex: number; allowUntrusted?: boolean },
  ): Promise<SubmitResult> {
    const s = requests.get(resolved);
    if (!s) {
      sending.delete(resolved); // touched while in flight: not kept for a retry
      return fail(C.REQUEST_INVALID);
    }
    if (!s.offered.get(choice.credentialId)?.includes(choice.claimSetIndex)) throw new TypeError('credentialId and claimSetIndex must be one of the offered matches');
    if (pinRefuses(s, choice)) {
      requests.delete(resolved);
      return fail(C.REQUEST_INVALID);
    }
    if (!s.trusted && choice.allowUntrusted !== true) return fail(C.VERIFIER_NOT_TRUSTED);
    if (ctx.clock.now().getTime() >= s.expiresAt) return fail(C.REQUEST_EXPIRED);
    // A response the verifier may hold already is sent again as it was, not signed anew (LG-16); the
    // pin admitted this choice above, so that response carries exactly these claims of this credential.
    const earlier = livePin(s.key);
    const again = earlier?.jweFor === responseFor(s) ? earlier.jwe : null;
    let row;
    let compact = '';
    try {
      row = await ctx.vault.getMeta(choice.credentialId);
      if (row === null) return fail(C.CREDENTIAL_NOT_FOUND);
      if (again === null) compact = await ctx.vault.open(row.id);
    } catch (e) {
      return fail(vaultFailureCode(e));
    }
    const jwe = again ?? (await signedResponse(s, choice, row, compact));
    if (typeof jwe !== 'string') return jwe;
    if (!requests.delete(resolved)) return fail(C.REQUEST_INVALID); // a concurrent submit got here first
    // Another object of the same request is being sent, or was delivered while this one was signed.
    if (inFlight.has(s.key) || pinRefuses(s, choice)) return fail(C.REQUEST_INVALID);
    const pin = livePin(s.key);
    if (pin) {
      pin.sends++; // counted whatever the answer: the verifier may have it
      // The latest response sent is the one a resend repeats (LG-16).
      pin.jwe = jwe;
      pin.jweFor = responseFor(s);
    }
    inFlight.add(s.key);
    sending.set(resolved, s);
    /** Kept for a resend of the same response, when nothing touched the object meanwhile and sends are left. */
    const keepFor = (held: Pin | null) => {
      if (held && held.sends < MAX_PRESENTATION_SENDS && sending.get(resolved) === s) requests.set(resolved, s);
    };
    try {
      const r = await depsFor(s.origin).fetch(s.responseUri, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `response=${encodeURIComponent(jwe)}`, maxBytes: 16_384,
      });
      if (r.status === 200) return { ok: true };
      // Any other answer: the verifier has the presentation, whatever it says. The request is pinned
      // to what it received (even when the object is not kept), so a reopened QR cannot ask for more.
      const held = pin ?? newPin(s, choice, jwe);
      // A refusal (4xx) would be repeated for the same bytes: a later send signs anew (same claims).
      if (r.status < 500 && held) held.jweFor = '';
      const error = oauthErrorOf(await r.text());
      // Another response made the session final first (sdk-server ALREADY_ANSWERED): ours was not used.
      if (error === 'already_answered') return fail(C.REQUEST_ANSWERED);
      // The verifier could not look the issuer up now (sdk-server ISSUER_REGISTRY_UNAVAILABLE): it
      // checked nothing and kept the session open. Only a DID-path credential in a wallet with the
      // DID path can be "not checked because of CertNet"; for anything else this answer is the
      // verifier's error like any other 503. A server error may come after the response was accepted
      // (or before it was read): the same response may be sent again; a 4xx refusal would be repeated.
      if (r.status >= 500) keepFor(held);
      if (r.status === 503 && error === 'issuer_registry_unavailable' && ctx.dpki && trustPathOf(row).trustPath === 'did' && requests.get(resolved) === s) {
        return { ok: false, code: C.DID_RESOLUTION_UNAVAILABLE, delivered: true };
      }
      return fail(C.VERIFIER_ERROR);
    } catch (e) {
      // Certainly not sent (LG-07): not delivered, so neither pinned nor counted; the object stays usable.
      if (e instanceof WalletFetchError && e.notSent) {
        if (pin) pin.sends--;
        if (sending.get(resolved) === s) requests.set(resolved, s);
        return { ok: false, code: C.NETWORK_ERROR, notSent: true };
      }
      // Refused before the request left (URL_NOT_ALLOWED) or not: a dropped connection or a timeout
      // may come after the verifier read the body, so it is pinned like an answer.
      const held = pin ?? (e instanceof WalletFetchError && e.code === 'URL_NOT_ALLOWED' ? null : newPin(s, choice, jwe));
      if (!(e instanceof WalletFetchError && e.code === 'URL_NOT_ALLOWED')) keepFor(held);
      const code: ErrorCode = e instanceof WalletFetchError && e.code !== 'ISSUER_ERROR' ? e.code : C.VERIFIER_ERROR;
      return fail(code as WalletErrorCode);
    } finally {
      sending.delete(resolved);
      inFlight.delete(s.key);
    }
  }

  /** The presentation of `choice` signed now and encrypted to the request's key, or the failure that stopped it (nothing sent). */
  async function signedResponse(s: RequestState, choice: { credentialId: string; claimSetIndex: number }, row: { key_id: string }, compact: string): Promise<string | WalletFailure> {
    // The platform asks for biometrics when the key is read (software store) or used (hardware store,
    // ADR-0009 point 4): both rejections are kept to report their code.
    let keyError: unknown;
    let presentation: string;
    try {
      const signer = await ctx.keyStore.signer(row.key_id);
      const holderSigner = { ...signer, sign: (data: Uint8Array) => signer.sign(data).catch((e: unknown) => Promise.reject((keyError = e))) };
      presentation = await createPresentation({
        compact, disclose: s.claimSets[choice.claimSetIndex]!, holderSigner, audience: s.clientId, nonce: s.nonce, now: ctx.clock.now(), hasher: ctx.hasher,
      });
    } catch (e) {
      return fail(keyFailureCode(keyError ?? e));
    }
    const payload = { vp_token: { [s.queryId]: [presentation] }, ...(s.state !== undefined ? { state: s.state } : {}) };
    return encrypted(s, payload);
  }

  /** `payload` as a compact JWE to the request's session key. */
  function encrypted(s: RequestState, payload: Record<string, unknown>): string {
    const header = s.encryptionJwk.kid !== undefined ? { kid: s.encryptionJwk.kid } : {};
    return encryptJwe({ recipientPublicJwk: s.encryptionJwk, enc: s.enc, plaintext: utf8Encode(JSON.stringify(payload)), random: ctx.random, header });
  }

  /**
   * Forgets the request; REQUEST_INVALID when it was already answered or declined, or is being sent
   * (it is then not kept for a retry, whatever the verifier answers). Then tells the verifier (LG-14):
   * the OpenID4VP error response `access_denied` with the request's `state`, encrypted to its session
   * key like a response, POSTed once to response_uri, only when the verifier is trusted, the request
   * has not expired and nothing was delivered for it (no pin: the verifier may hold a presentation,
   * and "declined" would then be wrong). Best effort: `notified` is whether the verifier answered 200.
   */
  async function decline(resolved: ResolvedPresentation): Promise<{ ok: true; notified: boolean } | WalletFailure> {
    const s = requests.get(resolved);
    if (!s || !requests.delete(resolved)) {
      sending.delete(resolved);
      return fail(C.REQUEST_INVALID);
    }
    if (!s.trusted || livePin(s.key) || inFlight.has(s.key) || ctx.clock.now().getTime() >= s.expiresAt) return { ok: true, notified: false };
    const jwe = encrypted(s, { error: 'access_denied', ...(s.state !== undefined ? { state: s.state } : {}) });
    inFlight.add(s.key);
    try {
      const r = await depsFor(s.origin).fetch(s.responseUri, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `response=${encodeURIComponent(jwe)}`, maxBytes: 16_384,
      });
      return { ok: true, notified: r.status === 200 };
    } catch {
      return { ok: true, notified: false };
    } finally {
      inFlight.delete(s.key);
    }
  }

  return { resolve, submit, decline };
}
