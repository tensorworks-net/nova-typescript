// Rules for text that people see.
const DECEPTIVE = /[\p{Cc}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;

/** Control characters and those that change the direction of text. */
export const isDeceptive = (text: string): boolean => DECEPTIVE.test(text);

const WORD_BREAK = /[^\p{Alphabetic}\p{N}]+/u;

export function words(text: string): string[] {
  return text
    .toLowerCase()
    .split(WORD_BREAK)
    .filter((word) => word !== '');
}

const IRI = /^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`\p{Cc}]*$/u;

export function isIri(value: string): boolean {
  return (
    IRI.test(value) &&
    !/%(?![0-9A-Fa-f]{2})/.test(value) &&
    !isDeceptive(value) &&
    Buffer.byteLength(value) <= 4096
  );
}
