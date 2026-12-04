// The closed list of codes a wallet operation fails with (docs/architecture.md section 8). They are
// entries of the SDK catalogue ErrorCodes; ISSUER_MISMATCH and DID_RESOLUTION_UNAVAILABLE are existing verification codes.
import { ErrorCodes, type Check } from '@identra/sdk-core';
import { CredentialVaultError } from '../credential-vault.js';
import { isSecretStorageError, WalletKeyError } from '../key-store.js';

export const WalletErrorCodes = Object.freeze({
  /** The QR code, the offer or the issuer metadata is not one this wallet accepts. */
  OFFER_INVALID: ErrorCodes.OFFER_INVALID,
  /** A non-https URL, or a URL outside the origin of the QR code. */
  URL_NOT_ALLOWED: ErrorCodes.URL_NOT_ALLOWED,
  /** Wrong PIN; the same resolved offer can be accepted again. */
  TX_CODE_WRONG: ErrorCodes.TX_CODE_WRONG,
  /** The offer needs a PIN, the code is not redeemed yet, and accept got none: nothing was sent. */
  TX_CODE_REQUIRED: ErrorCodes.TX_CODE_REQUIRED,
  /** The offer expired, was used or was cancelled. */
  OFFER_EXPIRED: ErrorCodes.OFFER_EXPIRED,
  /** The offer was ended by five wrong PINs (maybe someone else holding a picture of the QR): a new offer is needed (LG-13). */
  OFFER_LOCKED: ErrorCodes.OFFER_LOCKED,
  /** resolve, DID path: CertNet says the issuer's DID is not recognised for this type; nothing was sent, the PIN is not spent (LG-02). */
  ISSUER_NOT_TRUSTED: ErrorCodes.ISSUER_NOT_TRUSTED,
  /** Unreachable or too slow. From submit with `notSent: true`: nothing left the phone (LG-07). */
  NETWORK_ERROR: ErrorCodes.NETWORK_ERROR,
  /** The issuer answered something the protocol does not allow (error, redirect, oversized, malformed, wrong count). */
  ISSUER_ERROR: ErrorCodes.ISSUER_ERROR,
  /** The received credential failed verifyStoredCredential; `checks` says which step. */
  CREDENTIAL_INVALID: ErrorCodes.CREDENTIAL_INVALID,
  /** The credential's `iss` is not the issuer the offer came from. */
  ISSUER_MISMATCH: ErrorCodes.ISSUER_MISMATCH,
  /** The credential is not bound to the key the wallet created for it. */
  CNF_MISMATCH: ErrorCodes.CNF_MISMATCH,
  /** A claim the credential type requires is not among its disclosures. */
  CLAIMS_INCOMPLETE: ErrorCodes.CLAIMS_INCOMPLETE,
  /** The key store or the vault failed. */
  STORAGE_ERROR: ErrorCodes.STORAGE_ERROR,
  CREDENTIAL_NOT_FOUND: ErrorCodes.CREDENTIAL_NOT_FOUND,
  /** resolve: the metadata declares `identra_issuer_did` (a well-formed DID) and the wallet was created without `dpki`, or the DID is of another network than `dpki.network`. */
  TRUST_PATH_UNSUPPORTED: ErrorCodes.TRUST_PATH_UNSUPPORTED,
  // presentation (architecture section 9)
  /** The request object or the QR code is not one this wallet accepts. */
  REQUEST_INVALID: ErrorCodes.REQUEST_INVALID,
  /** The request expired (on the wallet's clock) before it was answered. */
  REQUEST_EXPIRED: ErrorCodes.REQUEST_EXPIRED,
  /** The request's `client_id` is not the QR's, or not `x509_hash` of its certificate. */
  CLIENT_ID_MISMATCH: ErrorCodes.CLIENT_ID_MISMATCH,
  /** resolve: a warning (the verifier is not in the trust list); submit: refused without allowUntrusted. */
  VERIFIER_NOT_TRUSTED: ErrorCodes.VERIFIER_NOT_TRUSTED,
  TRUST_LIST_UNAVAILABLE: ErrorCodes.TRUST_LIST_UNAVAILABLE,
  ALG_NOT_ALLOWED: ErrorCodes.ALG_NOT_ALLOWED,
  SIGNATURE_INVALID: ErrorCodes.SIGNATURE_INVALID,
  CERT_CHAIN_MALFORMED: ErrorCodes.CERT_CHAIN_MALFORMED,
  CERT_CHAIN_UNTRUSTED: ErrorCodes.CERT_CHAIN_UNTRUSTED,
  CERT_NOT_YET_VALID: ErrorCodes.CERT_NOT_YET_VALID,
  CERT_EXPIRED: ErrorCodes.CERT_EXPIRED,
  CERT_CONSTRAINT_INVALID: ErrorCodes.CERT_CONSTRAINT_INVALID,
  CERT_KEY_NOT_ALLOWED: ErrorCodes.CERT_KEY_NOT_ALLOWED,
  /**
   * The verifier answered the response with something other than 200. Like NETWORK_ERROR from
   * submit, the verifier may hold the presentation: a new resolve of the same QR is pinned to it
   * (ResolvedPresentation.pinned).
   */
  VERIFIER_ERROR: ErrorCodes.VERIFIER_ERROR,
  /**
   * submit: the verifier answered that another response already answered this request (LG-17): what
   * this wallet sent was not used. Pinned like VERIFIER_ERROR (the verifier received it).
   */
  REQUEST_ANSWERED: ErrorCodes.REQUEST_ANSWERED,
  /**
   * submit, with `delivered: true`: the verifier received the presentation of a DID-path credential
   * but could not reach its issuer registry to check it (its 503 `issuer_registry_unavailable`); it
   * checked nothing and the same request may be submitted again, with the same choice, while it is
   * valid (presentation.ts MAX_PRESENTATION_SENDS).
   */
  DID_RESOLUTION_UNAVAILABLE: ErrorCodes.DID_RESOLUTION_UNAVAILABLE,
  // the credential's wallet key (key store, SecretStorageError)
  KEY_NOT_FOUND: ErrorCodes.KEY_NOT_FOUND,
  /** The platform invalidated the key (Android after a biometric change): the credential must be issued again. */
  KEY_INVALIDATED: ErrorCodes.KEY_INVALIDATED,
  /** The user dismissed the biometric prompt. */
  USER_CANCELLED: ErrorCodes.USER_CANCELLED,
  DEVICE_LOCKED: ErrorCodes.DEVICE_LOCKED,
});

export type WalletErrorCode = (typeof WalletErrorCodes)[keyof typeof WalletErrorCodes];

export interface WalletFailure {
  ok: false;
  code: WalletErrorCode;
  /** With CREDENTIAL_INVALID: every check of the verification. */
  checks?: Check[];
}

/** The wallet code of a key failure: the code of a WalletKeyError or SecretStorageError, else STORAGE_ERROR. */
export function keyFailureCode(e: unknown): WalletErrorCode {
  const code = e instanceof WalletKeyError || isSecretStorageError(e) ? e.code : null;
  if (code === 'KEY_NOT_FOUND' || code === 'KEY_INVALIDATED') return code;
  if (code === 'CANCELLED') return WalletErrorCodes.USER_CANCELLED;
  if (code === 'LOCKED') return WalletErrorCodes.DEVICE_LOCKED;
  return WalletErrorCodes.STORAGE_ERROR;
}

/**
 * The wallet code of a vault failure: CREDENTIAL_NOT_FOUND, the key code of a data-key read the
 * platform refused (SecretStorageError: cancelled, locked, invalidated), else STORAGE_ERROR.
 */
export function vaultFailureCode(e: unknown): WalletErrorCode {
  if (e instanceof CredentialVaultError && e.code === 'NOT_FOUND') return WalletErrorCodes.CREDENTIAL_NOT_FOUND;
  return isSecretStorageError(e) ? keyFailureCode(e) : WalletErrorCodes.STORAGE_ERROR;
}

/** Thrown inside an operation to end it with a code; never leaves the wallet. */
export class Fail extends Error {
  constructor(
    readonly code: WalletErrorCode,
    readonly checks?: Check[],
  ) {
    super(code);
  }
}
