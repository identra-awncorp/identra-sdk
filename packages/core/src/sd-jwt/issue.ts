// SD-JWT VC issuance (ADR-0001, ADR-0008, ADR-0015 section 4). Input mistakes are programmer
// errors and throw TypeError; nothing is signed unless the whole input is valid.
import { isCertNetDid } from '../did-certnet.js';
import { splitDidUrl } from '../did-jwk.js';
import { base64Decode } from '../encoding.js';
import type { Clock, EcPublicJwk, Hasher, RandomSource, Signer, StatusReference } from '../interfaces.js';
import { CERTNET_STATUS_LIST_ID } from '../status/certnet.js';
import { normalizeEcPublicJwk } from '../jwk.js';
import { parseCertificate } from '../x509/parse.js';
import {
  CONG_DOAN,
  DIPLOMA_CLAIMS,
  DIPLOMA_SD_DIGESTS,
  METADATA_CLAIMS,
  PRODUCT_EVENT_CLAIMS,
  RESERVED_CLAIM_NAMES,
  SD_JWT_LIMITS,
  parseUtcInstant,
  VCT,
  isDidStatusListUri,
  isStatusListUri,
  type DiplomaClaims,
  type ProductEventClaims,
} from './credential-types.js';
import { jsonDepthExceeds, MAX_JSON_DEPTH, PROTOTYPE_NAMES } from './compact.js';
import { libIssue } from './library.js';
import { parseProductCode } from '../product/gs1.js';

export interface IssuerContext {
  /**
   * ES256 signer whose `x5c` is [leaf, issuing CA] and whose leaf has `iss` as a SAN URI; or (DID
   * trust path, ADR-0020) one without `x5c` whose `kid` is `<iss>#<fragment>`, `iss` a did:certnet DID.
   */
  signer: Signer;
  hasher: Hasher;
  random: RandomSource;
  clock: Clock;
}

export interface IssueCredentialInput extends IssuerContext {
  /** HTTPS issuer URL; the issuer's DID with a DID signer. */
  iss: string;
  vct: string;
  /** NumericDate seconds. */
  nbf?: number;
  exp?: number;
  cnfJwk?: EcPublicJwk;
  /**
   * `uri` must be `<iss>/status/<n>` (ADR-0015 section 11); with a DID signer
   * `https://<host>[:port]/<path>/status/<n>` (isDidStatusListUri, ADR-0020 section 6). With a DID signer it may
   * instead be `{ idx, statusListId }`: a status list on CertNet (`status.certnet_status_list`, ADR-0020 addendum 2026-12-12).
   */
  status: StatusReference;
  /** Subject claims. */
  claims: Record<string, unknown>;
  /** Names of subject claims made selectively disclosable, each as its own top-level disclosure. */
  disclosable: string[];
  /** Total number of `_sd` digests (real plus decoys); only with disclosable claims. */
  sdDigests?: number;
}

function fail(message: string): never {
  throw new TypeError(message);
}
const has = (o: object, name: string): boolean => Object.keys(o).includes(name);

/**
 * A claim value must survive JSON unchanged: null, boolean, string, finite number, arrays and
 * plain objects only (no undefined, function, symbol, bigint, NaN, Infinity, Date, class
 * instance, cycle), and no nested key from PROTOTYPE_NAMES or `_sd` / `_sd_alg` / `...`.
 * Iterative; the message names the claim, never its value.
 */
function checkJsonValue(name: string, value: unknown): void {
  const seen = new Set<object>();
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const v = stack.pop();
    if (v === null || typeof v === 'string' || typeof v === 'boolean') continue;
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) fail(`claim ${name} holds a non-finite number`);
      continue;
    }
    if (typeof v !== 'object') fail(`claim ${name} holds a value JSON cannot carry (${typeof v})`);
    const o = v as object;
    if (seen.has(o)) fail(`claim ${name} holds a cycle or a shared object`);
    seen.add(o);
    if (Array.isArray(o)) {
      for (let i = 0; i < o.length; i++) stack.push(o[i]);
      continue;
    }
    const proto = Object.getPrototypeOf(o);
    if (proto !== Object.prototype && proto !== null) fail(`claim ${name} holds an object that is not a plain object`);
    for (const key of Object.keys(o)) {
      if (PROTOTYPE_NAMES.includes(key) || RESERVED_CLAIM_NAMES.includes(key)) fail(`claim ${name} holds the reserved key ${key}`);
      stack.push((o as Record<string, unknown>)[key]);
    }
  }
  // One level less than a verifier allows, for the payload object or disclosure array around it.
  if (jsonDepthExceeds(value, MAX_JSON_DEPTH - 1)) fail(`claim ${name} nests deeper than ${MAX_JSON_DEPTH - 1} levels`);
}
const isNumericDate = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

const hasDidKid = (signer: Signer | undefined): boolean => typeof signer?.kid === 'string' && signer.kid.startsWith('did:');

function checkSigner(signer: Signer, iss: string): Signer {
  if (signer?.alg !== 'ES256' || typeof signer.sign !== 'function') fail('signer must be an ES256 Signer');
  if (hasDidKid(signer)) {
    if (signer.x5c !== undefined) fail('an issuer signer carries x5c or a DID kid, never both');
    const did = splitDidUrl(signer.kid)?.did;
    if (!isCertNetDid(did)) fail('a DID kid must be did:certnet:<network>:<id>#<fragment>');
    if (iss !== did) fail('iss must be the DID of the signer kid');
    return signer;
  }
  const x5c = signer.x5c;
  if (!Array.isArray(x5c) || x5c.length !== 2 || !x5c.every((c) => typeof c === 'string')) {
    fail('issuer signer must carry x5c [leaf, issuing CA]');
  }
  const leaf = parseCertificate(base64Decode(x5c![0]!));
  if (!leaf.sanUris.includes(iss)) fail('iss is not a SAN URI of the signer certificate');
  return signer;
}

/** Generic issuance; prefer issueDiploma / issueProductEvent. Returns the compact, ending with "~". */
export async function issueCredential(input: IssueCredentialInput): Promise<string> {
  const { hasher, random, clock, iss, vct, nbf, exp, cnfJwk, status, claims, disclosable, sdDigests } = input;
  if (!hasDidKid(input.signer) && (typeof iss !== 'string' || !iss.startsWith('https://'))) fail('iss must be an https URL');
  const signer = checkSigner(input.signer, iss);
  if (typeof vct !== 'string' || vct === '') fail('vct must be a non-empty string');
  if (nbf !== undefined && !isNumericDate(nbf)) fail('nbf must be a NumericDate');
  if (exp !== undefined && !isNumericDate(exp)) fail('exp must be a NumericDate');
  if (!Number.isSafeInteger(status?.idx) || status.idx < 0) fail('status.idx must be a non-negative integer');
  if ('statusListId' in status) {
    if (!hasDidKid(signer)) fail('a status list on CertNet is only for a DID signer');
    if ('uri' in status || typeof status.statusListId !== 'string' || !CERTNET_STATUS_LIST_ID.test(status.statusListId)) fail('status.statusListId must match [A-Za-z0-9._-]{1,128}');
  } else if (hasDidKid(signer) ? !isDidStatusListUri(status.uri) : !isStatusListUri(status.uri, iss)) {
    fail(hasDidKid(signer) ? 'status.uri must be https://<host>[:port]/<path>/status/<n>, n in 1..999999999' : 'status.uri must be exactly <iss>/status/<n>, n in 1..999999999');
  }
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) fail('claims must be an object');
  const claimProto = Object.getPrototypeOf(claims);
  if (claimProto !== Object.prototype && claimProto !== null) fail('claims must be a plain object');
  if (!Array.isArray(disclosable) || new Set(disclosable).size !== disclosable.length) fail('disclosable must be a list of distinct names');
  for (const name of disclosable) if (METADATA_CLAIMS.includes(name)) fail(`metadata claim ${name} can never be disclosable`);
  for (const name of Object.keys(claims)) {
    if (METADATA_CLAIMS.includes(name) || RESERVED_CLAIM_NAMES.includes(name) || PROTOTYPE_NAMES.includes(name)) fail(`${name} is not a subject claim name`);
    checkJsonValue(name, (claims as Record<string, unknown>)[name]);
  }
  for (const name of disclosable) if (!has(claims, name)) fail(`disclosable claim ${name} is not among the subject claims`);
  if (disclosable.length > SD_JWT_LIMITS.maxDisclosures) fail(`more than ${SD_JWT_LIMITS.maxDisclosures} disclosable claims`);
  let decoys = 0;
  if (sdDigests !== undefined) {
    if (disclosable.length === 0 || !Number.isSafeInteger(sdDigests) || sdDigests < disclosable.length) {
      fail('sdDigests must be an integer at least the number of disclosable claims');
    }
    decoys = sdDigests - disclosable.length;
  }
  let jwk: EcPublicJwk | null = null;
  if (cnfJwk !== undefined && !(jwk = normalizeEcPublicJwk(cnfJwk))) fail('cnfJwk must be an EC P-256 public JWK');
  const now = clock.now();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) fail('clock.now() must return a valid Date');

  // Built from entries (data properties only, no setters run).
  const payload: Record<string, unknown> = Object.fromEntries([
    ['iss', iss],
    ['vct', vct],
    ['iat', Math.floor(now.getTime() / 1000)],
    ...(nbf !== undefined ? [['nbf', nbf]] : []),
    ...(exp !== undefined ? [['exp', exp]] : []),
    ...(jwk ? [['cnf', { jwk }]] : []),
    ['status', 'statusListId' in status ? { certnet_status_list: { idx: status.idx, id: status.statusListId } } : { status_list: { idx: status.idx, uri: status.uri } }],
    ...Object.entries(claims),
  ]);
  let compact: string;
  try {
    compact = await libIssue({ signer, hasher, random, payload, disclosable, decoys });
  } catch {
    fail('the SD-JWT library refused to issue the credential'); // its message may quote claim values
  }
  // Never hand out a credential that every verifier would reject (ADR-0007 limits).
  if (compact!.length > SD_JWT_LIMITS.maxCompactBytes) fail(`the credential would exceed ${SD_JWT_LIMITS.maxCompactBytes} bytes`);
  return compact!;
}

function exactKeys(claims: object, required: readonly string[], optional: readonly string[] = []): void {
  if (typeof claims !== 'object' || claims === null) fail('claims must be an object');
  for (const name of required) if (!has(claims, name)) fail(`missing claim ${name}`);
  for (const name of Object.keys(claims)) if (!required.includes(name) && !optional.includes(name)) fail(`unexpected claim ${name}`);
}

/** Diploma: seven disclosable subject claims, `_sd` padded to 10 digests, holder binding, no `exp`. */
export async function issueDiploma(
  input: IssuerContext & { iss: string; cnfJwk: EcPublicJwk; status: StatusReference; claims: DiplomaClaims },
): Promise<string> {
  exactKeys(input.claims, DIPLOMA_CLAIMS);
  for (const name of DIPLOMA_CLAIMS) {
    const v = input.claims[name];
    if (typeof v !== 'string' || v === '') fail(`${name} must be a non-empty string`);
  }
  if (input.cnfJwk === undefined) fail('a diploma requires cnfJwk');
  const { signer, hasher, random, clock, iss, cnfJwk, status, claims } = input;
  return issueCredential({
    signer, hasher, random, clock, iss, cnfJwk, status,
    vct: VCT.diploma,
    claims: { ...claims },
    disclosable: [...DIPLOMA_CLAIMS],
    sdDigests: DIPLOMA_SD_DIGESTS,
  });
}

const SHA256_BASE64URL = /^[A-Za-z0-9_-]{43}$/;

/** Product lifecycle event: every claim visible, no disclosures, no `cnf`, no `exp`. */
export async function issueProductEvent(
  input: IssuerContext & { iss: string; status: StatusReference; claims: ProductEventClaims },
): Promise<string> {
  if ('cnfJwk' in input) fail('a product event has no holder binding (cnfJwk)');
  const claims = input.claims;
  exactKeys(claims, PRODUCT_EVENT_CLAIMS, ['prev']);
  for (const name of [...PRODUCT_EVENT_CLAIMS, 'prev'] as const) {
    const v = claims[name];
    if (v === undefined && name === 'prev') continue;
    if (typeof v !== 'string' || v === '' || v.length > SD_JWT_LIMITS.maxProductStringLength) {
      fail(`${name} must be a non-empty string of at most ${SD_JWT_LIMITS.maxProductStringLength} characters`);
    }
  }
  if (!parseProductCode(claims.ma_san_pham)) fail('ma_san_pham must be a GS1 element string (01)<GTIN-14 with a valid check digit>(21)<serial of set 82>');
  if (!CONG_DOAN.includes(claims.cong_doan)) fail(`cong_doan must be one of ${CONG_DOAN.join(', ')}`);
  // Verifiers refuse a thoi_diem later than iat + 60 s (docs/architecture.md section 10).
  const time = parseUtcInstant(claims.thoi_diem);
  if (time === null) fail('thoi_diem must be an ISO 8601 UTC instant YYYY-MM-DDTHH:MM:SS[.sss]Z');
  const now = input.clock?.now?.();
  if (now instanceof Date && time > Math.floor(now.getTime() / 1000) * 1000 + SD_JWT_LIMITS.clockSkewSeconds * 1000) {
    fail('thoi_diem must not be later than the time of issuance');
  }
  if (claims.prev !== undefined && !SHA256_BASE64URL.test(claims.prev)) fail('prev must be base64url of a SHA-256 digest');
  const { signer, hasher, random, clock, iss, status } = input;
  return issueCredential({ signer, hasher, random, clock, iss, status, vct: VCT.productEvent, claims: { ...claims }, disclosable: [] });
}
