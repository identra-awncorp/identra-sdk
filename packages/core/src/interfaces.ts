// Interfaces injected into sdk-core (docs/architecture.md section 2). Crypto, HTTP,
// randomness and the clock always come from the caller; sdk-core never reaches for globals.
import type { Check, ErrorCode } from './results.js';
import type { ParsedCertificate } from './x509/parse.js';

export interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

export interface Signer {
  alg: 'ES256';
  publicJwk: EcPublicJwk;
  /** [leaf, issuing CA], standard base64 DER; wallets have none. */
  x5c?: string[];
  /**
   * A value starting with `did:` is the DID URL `did:certnet:<network>:<id>#<fragment>` of the key
   * (DID trust path, ADR-0020): `signJws` then writes it as the header `kid`, and `x5c` must be absent.
   * Any other value is not written by `signJws` (callers put such a `kid` in the header themselves).
   */
  kid?: string;
  /** Returns the 64-byte r||s (JOSE) form, never DER. */
  sign(data: Uint8Array): Promise<Uint8Array>;
}

export interface Verifier {
  /**
   * ECDSA P-256 / SHA-256 over `data`. The algorithm is derived from the JWK, never from a JWS header.
   * Must accept both low-S and high-S signatures. Returns false, never throws, on bad input.
   */
  verify(publicJwk: EcPublicJwk, data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

export interface Hasher {
  sha256(data: Uint8Array): Promise<Uint8Array>;
}

export interface RandomSource {
  bytes(n: number): Uint8Array;
}

export interface Clock {
  now(): Date;
}

/**
 * Implementations MUST enforce `timeoutMs` (rejecting AND aborting the underlying request when it
 * passes, the body read included) and `maxBytes` (rejecting a larger response body, default
 * 262 144 bytes when absent, by stopping the read once the limit is passed rather than after
 * reading it all) and MUST NOT follow redirects (a 3xx is returned as it is): sdk-core has no
 * timer and reads `text()` whole (ADR-0019, review F6). A caller that races its own timer cannot
 * stop the transfer; only the implementation can.
 */
export type HttpFetch = (
  url: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number; maxBytes?: number },
) => Promise<{ status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

export type CertificateProfile = 'vc' | 'status' | 'request' | 'trust-list';

export interface ChainValidationResult {
  ok: boolean;
  code: ErrorCode | null;
  checks: Check[];
  /** Present when ok. */
  leaf?: ParsedCertificate;
  /** base64url (no padding) SHA-256 of the leaf DER, the same value as an OpenID4VP x509_hash. Present when ok. */
  fingerprint?: string;
}

export interface CertificateChainValidator {
  validate(input: {
    x5c: string[];
    profile: CertificateProfile;
    now: Date;
    expectedIssuerUri?: string;
  }): Promise<ChainValidationResult>;
}

/**
 * Where a credential's status lives: a Token Status List served over HTTPS (`status.status_list`), or, for a DID
 * issuer, a status list on CertNet (`status.certnet_status_list`, ADR-0020 addendum 2026-12-12).
 */
export type StatusReference = { uri: string; idx: number } | { statusListId: string; idx: number };

export interface StatusChecker {
  /**
   * 'unavailable' = no valid list could be obtained or it failed any check (fail-closed, ADR-0013).
   * The issuer is the organisation of an X.509 issuer (`maToChuc`) or the DID of a DID issuer (ADR-0020 section 6).
   */
  check(
    ref: StatusReference,
    issuer: { maToChuc: string } | { did: string },
    /** `fresh`: refetch the list now instead of using a held copy that is still fresh (the holder asked to check again). */
    options?: { fresh?: boolean },
  ): Promise<'valid' | 'revoked' | 'suspended' | 'unavailable'>;
}

export interface TrustEntry {
  maToChuc: string;
  ten: string;
  mucDich: 'vc' | 'status' | 'request';
  vct?: string[];
  congDoan?: string[];
}

export interface TrustRegistry {
  /**
   * Looks up a leaf-certificate fingerprint (base64url SHA-256 of the DER).
   * Returns null when absent or outside validFrom/validUntil at `at`.
   * Rejects with TrustListUnavailableError when no valid trust list is held (ADR-0015 section 6).
   */
  lookup(fingerprint: string, at?: Date): Promise<TrustEntry | null>;
}

/**
 * The answer of a DidTrustRegistry. `displayName`: only with `trusted: true`, the name the
 * recognising body wrote in the registry (ADR-0020 decision 13); verification passes it through
 * sanitizeIssuerDisplayName again, and absent, null or unusable means "no name" (never a failure).
 */
export type DidIssuerTrust = { trusted: true; displayName?: string | null } | { trusted: false; /** For logs only. */ detail: string };

export interface DidTrustRegistry {
  /**
   * Whether `did` is recognised for issuing credentials of type `vct` at `at` (ADR-0020 section 5).
   * Rejects with TrustListUnavailableError when no usable answer was obtained.
   */
  lookupIssuer(did: string, vct: string, at: Date): Promise<DidIssuerTrust>;
}

export interface DidVerificationMethod {
  id: string;
  type: string;
  controller: string;
  publicKeyJwk?: Record<string, unknown>;
}

export interface DidDocument {
  '@context': string | string[];
  id: string;
  verificationMethod?: DidVerificationMethod[];
  authentication?: string[];
  assertionMethod?: string[];
  capabilityInvocation?: string[];
  capabilityDelegation?: string[];
  keyAgreement?: string[];
}

export interface DidResolutionResult {
  didDocument: DidDocument | null;
  didDocumentMetadata: Record<string, unknown>;
  didResolutionMetadata: { contentType?: string; error?: string; message?: string };
}

/** did:jwk (tests) and did:certnet (the DID trust path, ADR-0020). */
export interface DidResolver {
  resolve(did: string, opts?: { versionTime?: string }): Promise<DidResolutionResult>;
}
