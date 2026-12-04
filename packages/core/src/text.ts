// The one rule for text the SDK hands to a UI to show a person (a verifier's purpose, names and
// claims of a verification result). Its own entry point, `@identra/sdk-core/text`, so a browser
// bundle can use it without the rest of sdk-core.

/**
 * Characters that are invisible or can reorder or disguise displayed text: C0 and C1 controls and
 * DEL, the soft hyphen, the Arabic letter mark, zero-width characters and LRM / RLM, the line and
 * paragraph separators, the bidirectional embeddings, overrides and isolates, the BOM, and the tag
 * block U+E0000-E007F. Text containing any of them is refused (or dropped), never shown.
 */
export const UNSAFE_DISPLAY_TEXT = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

/** The characters ADR-0020 decision 13 refuses in an issuer display name: controls, bidi controls, zero-width characters. */
const UNUSABLE_NAME = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\u2060\uFEFF]/u;
export const ISSUER_DISPLAY_NAME_MAX_LENGTH = 120;

/**
 * The issuer display name of a CertNet trust registry answer, made fit to show (ADR-0020 decision
 * 13), or null when there is no usable name: not a string; after NFC normalisation, containing a
 * control character (C0, DEL, C1), a bidirectional control (U+202A-202E, U+2066-2069, U+200E,
 * U+200F, U+061C) or a zero-width character (U+200B-200D, U+2060, U+FEFF) anywhere, also at an end
 * that trimming would remove; or, trimmed, not 1-120 code points long. Never throws.
 */
export function sanitizeIssuerDisplayName(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const nfc = value.normalize('NFC');
  if (UNUSABLE_NAME.test(nfc)) return null;
  const name = nfc.trim();
  const length = [...name].length;
  return length >= 1 && length <= ISSUER_DISPLAY_NAME_MAX_LENGTH ? name : null;
}

