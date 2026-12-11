// The verification policy (docs/architecture.md section 3, ADR-0007, ADR-0015 section 7) with its two
// trust paths, X.509 and DID (ADR-0020). Never throws for bad input; throws TypeError only for
// missing or wrong options.
import { isCertNetDid } from '../did-certnet.js';
import { resolveDidVerificationKey, splitDidUrl } from '../did-jwk.js';
import type {
  CertificateChainValidator, DidResolver, DidTrustRegistry, EcPublicJwk, Hasher, StatusChecker, StatusReference, TrustEntry, TrustRegistry, Verifier,
} from '../interfaces.js';
import { normalizeEcPublicJwk } from '../jwk.js';
import { checkJwsAlgorithm, verifyJws } from '../jws.js';
import { ErrorCodes, TrustListUnavailableError, type Check, type CheckId, type ErrorCode, type VerificationResult } from '../results.js';
import { sanitizeIssuerDisplayName } from '../text.js';
import type { ParsedCertificate } from '../x509/parse.js';
import { disclosureSegments, jsonDepthExceeds, MAX_JSON_DEPTH, parseSdJwt, sdShapeProblem, type ParsedSdJwt } from './compact.js';
import { CERTNET_STATUS_LIST_ID } from '../status/certnet.js';
import { isDidStatusListUri, isStatusListUri, METADATA_CLAIMS, PRODUCT_STAGE_VCT_PREFIX, productStageVct, SD_JWT_LIMITS, VCT } from './credential-types.js';
import { checkHolderBinding } from './holder-binding.js';

export interface VerifyCredentialOptions {
  verifier: Verifier;
  hasher: Hasher;
  /** Pinned to the Identra root(s); used with profile `vc` and expectedIssuerUri = `iss`. */
  chainValidator: CertificateChainValidator;
  trustRegistry: TrustRegistry;
  statusChecker: StatusChecker;
  supportedVcts: readonly string[];
  now: Date;
  /**
   * The DID trust path (ADR-0020 sections 3-5): without it a credential whose header `kid` is a DID
   * fails `did_resolution` with DID_RESOLUTION_FAILED. Both members are required together.
   */
  dpki?: { resolver: DidResolver; trustRegistry: DidTrustRegistry };
}

export interface VerifyPresentationOptions extends VerifyCredentialOptions {
  /** The KB-JWT must carry this nonce and audience. */
  presentation: { nonce: string; audience: string };
}

interface VerifiedCredentialFields {
  vct: string;
  iss: string;
  iat: number;
  nbf?: number;
  exp?: number;
  status?: StatusReference;
  cnfJwk?: EcPublicJwk;
  /** Subject claims (visible plus verified disclosures); only when the whole result is ok. */
  claims?: Record<string, unknown>;
}

export type VerifiedCredential = VerifiedCredentialFields &
  (
    | {
        trustPath: 'x509';
        /** base64url SHA-256 of the issuer leaf certificate. */
        fingerprint: string;
        /** From the trust list; null unless the issuer_trust check passed. */
        issuer: { maToChuc: string; ten: string } | null;
      }
    | {
        trustPath: 'did';
        /** The issuer's DID (= `iss`). */
        issuerDid: string;
        /**
         * The name the recognising body wrote for this DID in the CertNet trust registry
         * (sanitizeIssuerDisplayName, ADR-0020 decision 13): only when the issuer_trust check passed
         * for this credential's type and the answer had a usable name; else null. Show it with the
         * DID, never instead of it. Never taken from the credential or the issuer's metadata.
         */
        issuerDisplayName: string | null;
        /** The X.509 trust-list entry, which a DID issuer never has. */
        issuer: null;
      }
  );

export interface CredentialVerificationResult extends VerificationResult {
  /** The steps of certificate chain validation, without detail strings (X.509 path only). */
  chainChecks?: Check[];
  /** Only when the checks structure, algorithm, certificate_chain (or did_resolution) and signature passed. */
  credential?: VerifiedCredential;
}

class Failure {
  constructor(
    readonly code: ErrorCode,
    readonly detail: string,
  ) {}
}
const GATED: CheckId[] = ['structure', 'algorithm', 'certificate_chain', 'signature'];
const GATED_DID: CheckId[] = ['structure', 'algorithm', 'did_resolution', 'signature'];
const isDidKid = (kid: unknown): boolean => typeof kid === 'string' && kid.startsWith('did:');
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isTime = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

function checkOptions(o: VerifyCredentialOptions, presentation: { nonce: string; audience: string } | undefined): void {
  const fns: [unknown, string][] = [
    [o?.verifier?.verify, 'verifier'],
    [o?.hasher?.sha256, 'hasher'],
    [o?.chainValidator?.validate, 'chainValidator'],
    [o?.trustRegistry?.lookup, 'trustRegistry'],
    [o?.statusChecker?.check, 'statusChecker'],
  ];
  for (const [fn, name] of fns) if (typeof fn !== 'function') throw new TypeError(`${name} is required`);
  if (o.dpki !== undefined && (typeof o.dpki?.resolver?.resolve !== 'function' || typeof o.dpki.trustRegistry?.lookupIssuer !== 'function')) {
    throw new TypeError('dpki needs a resolver and a trustRegistry');
  }
  if (!Array.isArray(o.supportedVcts)) throw new TypeError('supportedVcts must be an array');
  if (!(o.now instanceof Date) || Number.isNaN(o.now.getTime())) throw new TypeError('now must be a valid Date');
  const p = presentation;
  if (p !== undefined && (typeof p?.nonce !== 'string' || p.nonce === '' || typeof p.audience !== 'string' || p.audience === '')) {
    throw new TypeError('presentation needs a non-empty nonce and audience');
  }
}

// Step 1: compact form, typ, sizes, and the shape (not the truth) of the metadata claims.
function checkStructure(compact: unknown, presentation: boolean): ParsedSdJwt {
  const parsed = parseSdJwt(compact);
  if (!parsed.ok) throw new Failure(parsed.code, parsed.detail);
  const { jws, payload, kbJwt } = parsed.sdJwt;
  if (jws.header['typ'] !== 'dc+sd-jwt') throw new Failure(ErrorCodes.TYP_INVALID, 'typ is not dc+sd-jwt');
  // ADR-0020 section 2: one trust path per credential.
  if (jws.header['x5c'] !== undefined && isDidKid(jws.header['kid'])) throw new Failure(ErrorCodes.MALFORMED, 'the header carries both x5c and a DID kid');
  if (kbJwt !== null && !presentation) throw new Failure(ErrorCodes.MALFORMED, 'a stored credential carries no KB-JWT');
  const p = payload;
  const shapeOk =
    typeof p['iss'] === 'string' && typeof p['vct'] === 'string' && isTime(p['iat']) &&
    (p['nbf'] === undefined || isTime(p['nbf'])) && (p['exp'] === undefined || isTime(p['exp'])) &&
    (p['cnf'] === undefined || isObject(p['cnf'])) && (p['status'] === undefined || isObject(p['status']));
  if (!shapeOk) throw new Failure(ErrorCodes.MALFORMED, 'payload lacks string iss / vct, numeric iat, or has mistyped metadata');
  const sdProblem = sdShapeProblem(p);
  if (sdProblem) throw new Failure(ErrorCodes.MALFORMED, sdProblem);
  if (jsonDepthExceeds(p, MAX_JSON_DEPTH)) throw new Failure(ErrorCodes.MALFORMED, `payload nests deeper than ${MAX_JSON_DEPTH} levels`);
  return parsed.sdJwt;
}

function checkValidityTime(p: Record<string, unknown>, now: Date): void {
  const t = now.getTime() / 1000;
  const skew = SD_JWT_LIMITS.clockSkewSeconds;
  if ((p['iat'] as number) > t + skew) throw new Failure(ErrorCodes.NOT_YET_VALID, 'iat is in the future');
  if (isTime(p['nbf']) && p['nbf'] > t + skew) throw new Failure(ErrorCodes.NOT_YET_VALID, 'nbf is in the future');
  if (isTime(p['exp']) && p['exp'] <= t - skew) throw new Failure(ErrorCodes.EXPIRED, 'exp has passed');
}

/**
 * Step 3 on the DID path (ADR-0020 section 4), in this order: the path is configured, `kid` is
 * `<did>#<fragment>`, `iss` is that DID, the DID is did:certnet (all without a network call), then
 * resolution and the assertionMethod EC P-256 key.
 */
async function resolveIssuerKey(o: VerifyCredentialOptions, kid: unknown, iss: string): Promise<{ did: string; publicJwk: EcPublicJwk }> {
  if (!o.dpki) throw new Failure(ErrorCodes.DID_RESOLUTION_FAILED, 'the DID trust path is not configured');
  const parts = splitDidUrl(kid);
  if (!parts) throw new Failure(ErrorCodes.KEY_NOT_FOUND, 'kid is not <did>#<fragment>');
  if (iss !== parts.did) throw new Failure(ErrorCodes.ISSUER_MISMATCH, 'iss is not the DID of kid');
  if (!isCertNetDid(parts.did)) throw new Failure(ErrorCodes.DID_RESOLUTION_FAILED, 'not a did:certnet DID');
  const key = await resolveDidVerificationKey(kid, o.dpki.resolver);
  if (!key.ok) throw new Failure(key.code, key.detail);
  return { did: parts.did, publicJwk: key.publicJwk };
}

/** Step 7 on the DID path (ADR-0020 decisions 5 and 11); the trusted answer's display name (decision 13), or null. */
async function checkDidIssuerTrust(o: VerifyCredentialOptions, did: string, p: Record<string, unknown>): Promise<string | null> {
  const untrusted = (detail: string) => new Failure(ErrorCodes.ISSUER_NOT_TRUSTED, detail);
  let vct = p['vct'] as string;
  // The per-stage types are only registry lookup keys, never a credential's own vct (defence in depth).
  if (vct.startsWith(PRODUCT_STAGE_VCT_PREFIX)) throw untrusted('a stage type is a registry key, not a credential type');
  // A product event: the registry is asked about its stage, the DID path's counterpart of the
  // trust list's cong_doan (an issuer recognised for another stage, or only for VCT.productEvent, is not trusted).
  if (vct === VCT.productEvent) {
    const stageVct = productStageVct(p['cong_doan']);
    if (stageVct === null) throw untrusted('a product event without a known cong_doan has no DID trust path');
    vct = stageVct;
  }
  let answer: Awaited<ReturnType<DidTrustRegistry['lookupIssuer']>>;
  try {
    answer = await o.dpki!.trustRegistry.lookupIssuer(did, vct, o.now);
  } catch (e) {
    if (e instanceof TrustListUnavailableError) throw new Failure(ErrorCodes.TRUST_LIST_UNAVAILABLE, 'no usable answer from the DID trust registry');
    throw untrusted('DID trust registry failed');
  }
  if (answer?.trusted !== true) throw untrusted(`not trusted by the DID trust registry: ${String((answer as { detail?: unknown } | null)?.detail)}`);
  return sanitizeIssuerDisplayName(answer.displayName);
}

async function checkIssuerTrust(o: VerifyCredentialOptions, fingerprint: string, leaf: ParsedCertificate, p: Record<string, unknown>): Promise<TrustEntry> {
  const untrusted = (detail: string) => new Failure(ErrorCodes.ISSUER_NOT_TRUSTED, detail);
  let entry: TrustEntry | null;
  try {
    entry = await o.trustRegistry.lookup(fingerprint, o.now);
  } catch (e) {
    if (e instanceof TrustListUnavailableError) throw new Failure(ErrorCodes.TRUST_LIST_UNAVAILABLE, 'no valid trust list');
    throw untrusted('trust registry failed');
  }
  if (!entry) throw untrusted('certificate is not in the trust list');
  if (entry.mucDich !== 'vc') throw untrusted('certificate purpose is not vc');
  if (entry.maToChuc !== leaf.subject.organizationIdentifier) throw untrusted('organizationIdentifier differs from the trust list entry');
  if (!Array.isArray(entry.vct) || !entry.vct.includes(p['vct'] as string)) throw untrusted('trust list entry does not cover this vct');
  if (p['vct'] === VCT.productEvent && !(typeof p['cong_doan'] === 'string' && Array.isArray(entry.congDoan) && entry.congDoan.includes(p['cong_doan']))) {
    throw untrusted('trust list entry does not cover this cong_doan');
  }
  return entry;
}

/**
 * The one status reference of a credential: `status.status_list` `{ idx, uri }` or, ADR-0020 addendum 2026-12-12,
 * `status.certnet_status_list` `{ idx, id }`. Null when neither or both are there, or the one there is malformed.
 */
function statusRef(p: Record<string, unknown>): StatusReference | null {
  const status = isObject(p['status']) ? p['status'] : {};
  const list = status['status_list'];
  const certnet = status['certnet_status_list'];
  if ((list === undefined) === (certnet === undefined)) return null;
  const ref = isObject(list) ? list : isObject(certnet) ? certnet : null;
  if (!ref || !Number.isSafeInteger(ref['idx']) || (ref['idx'] as number) < 0) return null;
  if (list !== undefined) return typeof ref['uri'] === 'string' ? { idx: ref['idx'] as number, uri: ref['uri'] } : null;
  return typeof ref['id'] === 'string' && CERTNET_STATUS_LIST_ID.test(ref['id']) ? { idx: ref['idx'] as number, statusListId: ref['id'] } : null;
}

/** `issuer`: the organisation of an X.509 issuer, or the DID of a DID issuer. */
async function checkStatus(o: VerifyCredentialOptions, p: Record<string, unknown>, issuer: { maToChuc: string } | { did: string }): Promise<void> {
  const unavailable = (detail: string) => new Failure(ErrorCodes.STATUS_UNAVAILABLE, detail);
  const ref = statusRef(p);
  if (!ref) throw unavailable('exactly one of status.status_list { idx, uri } and status.certnet_status_list { idx, id } is required');
  if ('statusListId' in ref) {
    // A list on CertNet is bound to a DID issuer (its DID's controller owns it); never to an X.509 issuer.
    if (!('did' in issuer)) throw unavailable('a status list on CertNet is only for a DID issuer');
  } else if ('did' in issuer) {
    if (!isDidStatusListUri(ref.uri)) throw unavailable('status uri is not https://<host>/<path>/status/<n>');
  } else if (!isStatusListUri(ref.uri, p['iss'] as string)) throw unavailable('status uri is not <iss>/status/<n>');
  let answer: unknown;
  try {
    answer = await o.statusChecker.check(ref, issuer);
  } catch {
    throw unavailable('status checker failed');
  }
  if (answer === 'revoked') throw new Failure(ErrorCodes.REVOKED, 'credential is revoked');
  if (answer === 'suspended') throw new Failure(ErrorCodes.SUSPENDED, 'credential is suspended');
  if (answer !== 'valid') throw unavailable('status could not be established');
}

/**
 * Verifies a credential PRESENTED BY ANOTHER PARTY: steps 1-9, including the KB-JWT that proves
 * possession of `cnf.jwk` for `options.presentation` (nonce, audience). Use this for anything
 * received from a holder.
 */
export async function verifyPresentation(compact: unknown, options: VerifyPresentationOptions): Promise<CredentialVerificationResult> {
  if (options?.presentation === undefined) throw new TypeError('verifyPresentation needs options.presentation');
  return verify(compact, options, options.presentation);
}

/**
 * MUST NOT be used to accept a credential presented by someone else: it never proves possession.
 * Verifies a credential the caller already holds (a wallet on receipt or display, a public
 * product event): steps 1-8 and the disclosures; a compact carrying a KB-JWT is MALFORMED.
 */
export async function verifyStoredCredential(compact: unknown, options: VerifyCredentialOptions): Promise<CredentialVerificationResult> {
  if ((options as { presentation?: unknown })?.presentation !== undefined) throw new TypeError('use verifyPresentation for a presentation');
  return verify(compact, options, undefined);
}

async function verify(
  compact: unknown,
  options: VerifyCredentialOptions,
  presentation: { nonce: string; audience: string } | undefined,
): Promise<CredentialVerificationResult> {
  checkOptions(options, presentation);
  const checks: Check[] = [];
  const pass = (id: CheckId) => void checks.push({ id, ok: true, code: null });
  const fail = (id: CheckId, f: Failure) => void checks.push({ id, ok: false, code: f.code, detail: f.detail });
  const skip = (ids: CheckId[]) => ids.forEach((id) => checks.push({ id, ok: false, code: ErrorCodes.SKIPPED, skipped: true }));
  const done = (extra: Partial<CredentialVerificationResult> = {}): CredentialVerificationResult => ({ ok: checks.every((c) => c.ok), checks, ...extra });

  // Steps 1-4 gate the rest: payload data is not trusted before the issuer signature verified.
  let parsed: ParsedSdJwt | undefined;
  let chainChecks: Check[] | undefined;
  let gated = GATED;
  // The X.509 path sets leaf and fingerprint, the DID path issuerDid.
  let leaf: ParsedCertificate | undefined;
  let fingerprint: string | undefined;
  let issuerDid: string | undefined;
  try {
    parsed = checkStructure(compact, presentation !== undefined);
    // ADR-0020 section 2: no x5c and a DID kid is the DID path; everything else the X.509 path as before.
    // Known once the header is read, so a failure from step 2 on names the step 3 of this path.
    const didPath = parsed.jws.header['x5c'] === undefined && isDidKid(parsed.jws.header['kid']);
    if (didPath) gated = GATED_DID;
    pass('structure');
    if (checkJwsAlgorithm(parsed.jws.header) !== null) throw new Failure(ErrorCodes.ALG_NOT_ALLOWED, 'alg is not ES256');
    pass('algorithm');
    let issuerKey: EcPublicJwk;
    if (didPath) {
      const key = await resolveIssuerKey(options, parsed.jws.header['kid'], parsed.payload['iss'] as string);
      issuerDid = key.did;
      issuerKey = key.publicJwk;
      pass('did_resolution');
    } else {
      const chain = await options.chainValidator.validate({
        x5c: parsed.jws.header['x5c'] as string[],
        profile: 'vc',
        now: options.now,
        expectedIssuerUri: parsed.payload['iss'] as string,
      });
      chainChecks = chain.checks.map(({ id, ok, code, skipped }) => ({ id, ok, code, ...(skipped ? { skipped } : {}) }));
      if (!chain.ok) throw new Failure(chain.code!, chain.checks.find((c) => !c.ok)?.detail ?? 'certificate chain is not valid');
      leaf = chain.leaf!;
      fingerprint = chain.fingerprint!;
      issuerKey = leaf.publicJwk!;
      pass('certificate_chain');
    }
    const signature = await verifyJws(parsed.jws, issuerKey, options.verifier);
    if (signature !== null) throw new Failure(signature, 'issuer signature does not verify');
    pass('signature');
  } catch (e) {
    if (!(e instanceof Failure)) throw e;
    const failed = checks.length;
    fail(gated[failed]!, e);
    // Decided from what is knowable without parsing, so every step 1-4 failure lists the same checks.
    const holderListed = presentation !== undefined || disclosureSegments(compact) > 0;
    skip([...gated.slice(failed + 1), 'validity_time', 'credential_type', 'issuer_trust', 'status', ...(holderListed ? ['holder_binding' as const] : [])]);
    return done(chainChecks ? { chainChecks } : {});
  }

  // Steps 5-9 all run and all report.
  const p = parsed.payload;
  const run = async (id: CheckId, fn: () => unknown): Promise<boolean> => {
    try {
      await fn();
      pass(id);
      return true;
    } catch (e) {
      if (!(e instanceof Failure)) throw e;
      fail(id, e);
      return false;
    }
  };
  await run('validity_time', () => checkValidityTime(p, options.now));
  const typeOk = await run('credential_type', () => {
    if (!options.supportedVcts.includes(p['vct'] as string)) throw new Failure(ErrorCodes.VCT_UNSUPPORTED, 'vct is not supported');
  });
  let entry: TrustEntry | undefined;
  // Set only by a passing issuer_trust check on the DID path.
  let issuerDisplayName: string | null = null;
  const trusted = await run('issuer_trust', async () => {
    if (issuerDid !== undefined) issuerDisplayName = await checkDidIssuerTrust(options, issuerDid, p);
    else entry = await checkIssuerTrust(options, fingerprint!, leaf!, p);
  });
  // No status request on behalf of an untrusted issuer, nor for a credential of an unsupported type.
  if (trusted && typeOk) await run('status', () => checkStatus(options, p, issuerDid !== undefined ? { did: issuerDid } : { maToChuc: entry!.maToChuc }));
  else skip(['status']);
  let claims: Record<string, unknown> | undefined = Object.fromEntries(
    Object.entries(p).filter(([k]) => !METADATA_CLAIMS.includes(k) && k !== '_sd' && k !== '_sd_alg'),
  );
  if (presentation !== undefined || disclosureSegments(compact) > 0) {
    const r = await checkHolderBinding(parsed, { ...options, ...(presentation ? { presentation } : {}) });
    if (r.ok) {
      pass('holder_binding');
      claims = { ...claims, ...r.disclosed };
    } else {
      fail('holder_binding', new Failure(r.code, r.detail));
      claims = undefined;
    }
  }
  // Step 10 (product_chain, CHAIN_BROKEN) is added here in GĐ6b; it needs the previous event.

  const fields = { vct: p['vct'] as string, iss: p['iss'] as string, iat: p['iat'] as number };
  const credential: VerifiedCredential = issuerDid !== undefined
    ? { trustPath: 'did', ...fields, issuerDid, issuerDisplayName, issuer: null }
    : { trustPath: 'x509', ...fields, fingerprint: fingerprint!, issuer: entry ? { maToChuc: entry.maToChuc, ten: entry.ten } : null };
  if (isTime(p['nbf'])) credential.nbf = p['nbf'];
  if (isTime(p['exp'])) credential.exp = p['exp'];
  const ref = statusRef(p);
  if (ref) credential.status = ref;
  const cnfJwk = normalizeEcPublicJwk(isObject(p['cnf']) ? p['cnf']['jwk'] : undefined);
  if (cnfJwk) credential.cnfJwk = cnfJwk;
  // Claim values are handed out only for a credential that passed every check.
  if (claims && checks.every((c) => c.ok)) credential.claims = claims;
  return done({ ...(chainChecks ? { chainChecks } : {}), credential });
}
