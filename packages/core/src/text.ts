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

/**
 * What an issuer display name may not hold beyond UNSAFE_DISPLAY_TEXT (ADR-0020 decision 13, widened):
 * the word joiner; any format (Cf), control (Cc), surrogate (Cs), private-use (Co) or unassigned (Cn)
 * code point or default-ignorable one (variation selectors, U+034F, fillers); blank-rendering U+3164,
 * U+115F, U+1160, U+FFA0, U+2800; line and paragraph separators (Zl, Zp); and more than 3 combining
 * marks in a row, which draw over the lines around the name (NFC Vietnamese has none in a row).
 * Only for this name: UNSAFE_DISPLAY_TEXT is also the rule of purposes and claims, which may hold
 * e.g. an emoji with its variation selector.
 */
const UNUSABLE_NAME = /[\u2060\p{Cf}\p{Cc}\p{Cs}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}\u3164\u115F\u1160\uFFA0\u2800\p{Zl}\p{Zp}]|\p{M}{4}/u;
export const ISSUER_DISPLAY_NAME_MAX_LENGTH = 120;

/**
 * The issuer display name of a CertNet trust registry answer, made fit to show (ADR-0020 decision
 * 13), or null when there is no usable name: not a string; after NFC normalisation, containing
 * anything UNSAFE_DISPLAY_TEXT refuses (controls, bidirectional controls, zero-width characters, the
 * soft hyphen, line and paragraph separators, tag characters) or UNUSABLE_NAME (the word joiner,
 * format, private-use, unassigned and default-ignorable code points, blank-rendering fillers, more
 * than 3 combining marks in a row), anywhere, also at an end that trimming would remove; or,
 * trimmed, not 1-120 code points long. Never throws.
 */
export function sanitizeIssuerDisplayName(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const nfc = value.normalize('NFC');
  if (UNSAFE_DISPLAY_TEXT.test(nfc) || UNUSABLE_NAME.test(nfc)) return null;
  const name = nfc.trim();
  const length = [...name].length;
  return length >= 1 && length <= ISSUER_DISPLAY_NAME_MAX_LENGTH ? name : null;
}

