// The credentials the wallet holds: list (no decryption), display data, status refresh, removal.
import { decodeCredentialUnverified, verifyStoredCredential, type Check, type CredentialVerificationResult, type StatusChecker } from '@identra/sdk-core';
import type { CredentialMetadata, StoredCredentialStatus } from '../credential-vault.js';
import { verifyOptionsOf, type WalletContext } from './context.js';
import { didUnresolved, onlyListsUnavailable } from './issuance.js';
import { vaultFailureCode, WalletErrorCodes as C, type WalletFailure } from './errors.js';

/**
 * `unknown`: only the status list or the trust list could not be read (ADR-0013 section 4, "chưa
 * kiểm được trạng thái": try again when online). `invalid`: another check failed (the issuer is no
 * longer trusted, a certificate expired, …): trying again will not help.
 */
export type WalletCredentialStatus = 'valid' | 'revoked' | 'suspended' | 'unknown' | 'invalid';
const toWallet = (s: StoredCredentialStatus | null): WalletCredentialStatus | null => (s === 'unavailable' ? 'unknown' : s);
const summaryOf = (r: CredentialMetadata): CredentialSummary => ({
  id: r.id, vct: r.vct, issuerUri: r.issuer, ...trustPathOf(r), status: toWallet(r.status_cache), statusCheckedAt: r.status_checked_at, createdAt: r.created_at,
});
/** A row without an issuer DID (every row written before the DID path existed) is X.509. */
export const trustPathOf = (r: Pick<CredentialMetadata, 'issuer_did'>): { trustPath: 'x509' | 'did'; issuerDid: string | null } =>
  typeof r.issuer_did === 'string' ? { trustPath: 'did', issuerDid: r.issuer_did } : { trustPath: 'x509', issuerDid: null };

/**
 * `dpki` asking the gateway at most once per DID (resolution) and per (DID, type) (trust registry)
 * for as long as the returned object is used: one call that checks several credentials at once
 * (presentations.resolve). Every credential is still verified on its own (signature, its own
 * issuer_trust check); only the identical gateway answer is shared. The answer for (DID, type) is
 * the one asked at the first credential's `at`: the calls it serves run together, milliseconds apart.
 */
export function askingOnce(dpki: NonNullable<WalletContext['dpki']>): NonNullable<WalletContext['dpki']> {
  const once = <T>(m: Map<string, T>, key: string, ask: () => T): T => {
    if (!m.has(key)) m.set(key, ask());
    return m.get(key)!;
  };
  const resolutions = new Map<string, ReturnType<typeof dpki.resolver.resolve>>();
  const answers = new Map<string, ReturnType<typeof dpki.trustRegistry.lookupIssuer>>();
  return {
    resolver: { resolve: (did, opts) => once(resolutions, JSON.stringify([did, opts?.versionTime ?? null]), () => dpki.resolver.resolve(did, opts)) },
    trustRegistry: { lookupIssuer: (did, vct, at) => once(answers, JSON.stringify([did, vct]), () => dpki.trustRegistry.lookupIssuer(did, vct, at)) },
  };
}

// Asked nothing: a display name needs the issuer_trust check, not the credential's status.
const noStatusRequest: StatusChecker = { check: async () => 'unavailable' };

const trustPassed = (r: Pick<CredentialVerificationResult, 'checks'>) => r.checks.some((c) => c.id === 'issuer_trust' && c.ok);

/** The CertNet trust registry name of a DID credential's verification, only when its issuer_trust check passed; else null. */
export const didIssuerNameOf = (r: CredentialVerificationResult): string | null =>
  r.credential?.trustPath === 'did' && trustPassed(r) ? r.credential.issuerDisplayName : null;

/** What a view of a credential says about its issuer's name: `issuerDisplayName` only for a DID row. */
export type IssuerNames = { issuerName: string | null; issuerDisplayName?: string | null };

/**
 * The names of a stored credential's issuer, each only from an issuer_trust check that passes NOW;
 * never stored, never taken from the credential or the issuer's metadata, and no status list is
 * requested. X.509 row: `{ issuerName }` from the trust list (chain, signature, purpose `vc`,
 * organisation and `vct` of the entry), null e.g. while the trust list cannot be read; no gateway
 * request. DID row (ADR-0020 decision 13): `{ issuerName: null, issuerDisplayName }`, the name the
 * recognising body wrote in the CertNet trust registry, asked of the gateway now (the DID resolution
 * may come from the resolver's cache, the registry answer never does). Null when the wallet has no
 * `dpki`, when CertNet cannot be reached now, when the issuer is not (or no longer) recognised for
 * this type, or when the registry has no usable name: the UI then shows the DID alone.
 */
export async function issuerNamesOf(ctx: WalletContext, compact: string, trustPath: 'x509' | 'did'): Promise<IssuerNames> {
  if (trustPath === 'did') {
    if (!ctx.dpki) return { issuerName: null, issuerDisplayName: null };
    try {
      return { issuerName: null, issuerDisplayName: didIssuerNameOf(await verifyStoredCredential(compact, verifyOptionsOf(ctx, noStatusRequest))) };
    } catch {
      return { issuerName: null, issuerDisplayName: null };
    }
  }
  try {
    // The DID path is off here: an X.509 row asks no gateway.
    const { dpki, ...options } = verifyOptionsOf(ctx, noStatusRequest);
    void dpki;
    const r = await verifyStoredCredential(compact, options);
    return { issuerName: trustPassed(r) ? (r.credential?.issuer?.ten ?? null) : null };
  } catch {
    return { issuerName: null };
  }
}

export interface CredentialSummary {
  id: string;
  vct: string;
  /** The credential issuer URL the credential came from (and can be asked for again). */
  issuerUri: string;
  /** How the issuer is recognised: `x509` through its certificate and the trust list, `did` through CertNet (ADR-0020). */
  trustPath: 'x509' | 'did';
  /** The issuer's did:certnet DID on the DID path, always shown (CredentialDetails adds its CertNet name when there is one); else null. */
  issuerDid: string | null;
  /** Cached by refreshStatus (and set to valid on receipt). */
  status: WalletCredentialStatus | null;
  statusCheckedAt: string | null;
  createdAt: string;
}

export interface CredentialDetails extends CredentialSummary {
  /** From the trust list; null while it cannot be read, and always on the DID path. */
  issuerName: string | null;
  /**
   * DID path only (absent on X.509): the name of `issuerDid` in the CertNet trust registry, from a
   * recognition check made for this call (issuerNamesOf); null when CertNet cannot be reached now,
   * the issuer is not recognised, or there is no usable name. Show it WITH the DID and a note that
   * the recognising body wrote it on CertNet; with null show the DID alone. Also absent on the DID
   * path when `get` was called with `skipIssuerDisplayName: true`: CertNet was not asked, which is not
   * "no name" (null); the UI must not show that as the DID alone after a check.
   */
  issuerDisplayName?: string | null;
  iat: number;
  /** The disclosed subject claims, as stored. Display only: decoded, not re-verified. */
  claims: Record<string, unknown>;
}

export function createCredentials(ctx: WalletContext) {

  /** The stored compact, or a failure: CREDENTIAL_NOT_FOUND, or STORAGE_ERROR when the vault cannot open it. */
  async function open(id: string): Promise<{ ok: true; compact: string } | WalletFailure> {
    try {
      return { ok: true, compact: await ctx.vault.open(id) };
    } catch (e) {
      return { ok: false, code: vaultFailureCode(e) };
    }
  }

  return {
    async list(): Promise<CredentialSummary[]> {
      return (await ctx.vault.list()).map(summaryOf);
    },

    /**
     * The stored credential with its claims. By default a DID credential's `issuerDisplayName` is
     * asked of CertNet now (one trust registry request, the DID resolution maybe from cache, each with
     * its timeout). `skipIssuerDisplayName: true` asks nothing: no gateway request of any kind, and
     * `issuerDisplayName` is absent (not null) on the DID path; for reading claims. X.509 rows are
     * the same either way (no gateway request).
     */
    async get(id: string, options?: { skipIssuerDisplayName?: boolean }): Promise<{ ok: true; credential: CredentialDetails } | WalletFailure> {
      const opened = await open(id);
      if (!opened.ok) return opened;
      const row = await ctx.vault.getMeta(id);
      if (!row) return { ok: false, code: C.CREDENTIAL_NOT_FOUND };
      const { payload, disclosures } = decodeCredentialUnverified(opened.compact);
      const { trustPath } = trustPathOf(row);
      return {
        ok: true,
        credential: {
          ...summaryOf(row),
          ...(trustPath === 'did' && options?.skipIssuerDisplayName === true ? { issuerName: null } : await issuerNamesOf(ctx, opened.compact, trustPath)),
          iat: payload['iat'] as number,
          claims: Object.fromEntries(disclosures.map((d) => [d.name, d.value])),
        },
      };
    },

    /**
     * Re-runs verifyStoredCredential and caches the answer in the row. The checks come with it so the
     * app can say why. `lastValidAt` is when the credential was last known valid: now when it is,
     * else the previous check when that one said valid, else null (the row keeps one check time only).
     * `issuerDisplayName`, for a DID credential only: the CertNet trust registry name from this
     * re-check, null unless its issuer_trust check passed (no name is kept from an earlier check).
     * `fresh: true` (the holder pressed "check again", LG-10): the status list is fetched now instead of
     * using a copy held for up to 15 minutes (ADR-0019 section 1); when it cannot be fetched the held
     * copy answers as on any check, until its exp.
     */
    async refreshStatus(id: string, options?: { fresh?: boolean }): Promise<
      | { ok: true; status: WalletCredentialStatus; checks: Check[]; checkedAt: string; lastValidAt: string | null; issuerDisplayName?: string | null }
      | WalletFailure
    > {
      const opened = await open(id);
      if (!opened.ok) return opened;
      const before = await ctx.vault.getMeta(id).catch(() => null);
      const checker: StatusChecker = options?.fresh === true ? { check: (ref, issuer) => ctx.statusChecker.check(ref, issuer, { fresh: true }) } : ctx.statusChecker;
      const r = await verifyStoredCredential(opened.compact, verifyOptionsOf(ctx, checker));
      const statusCode = r.checks.find((c) => c.id === 'status')?.code;
      // The gateway not answering (DID_RESOLUTION_UNAVAILABLE) is "not checked yet", like a list that could not be read;
      // so is a DID credential in a wallet without dpki (core's DID_RESOLUTION_FAILED "not configured"): nothing was checked.
      const noDidPath = !ctx.dpki && r.checks.some((c) => c.id === 'did_resolution' && c.code === 'DID_RESOLUTION_FAILED');
      const status: StoredCredentialStatus = r.ok
        ? 'valid'
        : statusCode === 'REVOKED' ? 'revoked' : statusCode === 'SUSPENDED' ? 'suspended' : onlyListsUnavailable(r) || didUnresolved(r) || noDidPath ? 'unavailable' : 'invalid';
      const checkedAt = ctx.clock.now();
      try {
        await ctx.vault.setStatus(id, status, checkedAt);
      } catch (e) {
        return { ok: false, code: vaultFailureCode(e) };
      }
      const lastValidAt = status === 'valid' ? checkedAt.toISOString() : before?.status_cache === 'valid' ? before.status_checked_at : null;
      const didRow = typeof before?.issuer_did === 'string' || r.credential?.trustPath === 'did';
      return { ok: true, status: toWallet(status)!, checks: r.checks, checkedAt: checkedAt.toISOString(), lastValidAt, ...(didRow ? { issuerDisplayName: didIssuerNameOf(r) } : {}) };
    },

    /** Deletes the row and its wallet key; removing an unknown id succeeds. */
    async remove(id: string): Promise<{ ok: true } | WalletFailure> {
      try {
        await ctx.vault.removeWithKey(id, ctx.keyStore);
        return { ok: true };
      } catch {
        return { ok: false, code: C.STORAGE_ERROR };
      }
    },
  };
}
