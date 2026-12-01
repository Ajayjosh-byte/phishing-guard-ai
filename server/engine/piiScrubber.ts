export interface ScrubResult {
  scrubbedText: string;
  redactionCount: number;
}

export function scrubPii(input: string): ScrubResult {
  let count = 0;
  let text = input;

  const replaceWithCount = (pattern: RegExp, label: string) => {
    text = text.replace(pattern, (match) => {
      count += 1;
      return `[REDACTED_${label}_${count}]`;
    });
  };

  // Credit card numbers (13-16 digits with optional spaces/dashes)
  replaceWithCount(/\b(?:\d[ -]*?){13,16}\b/g, 'CARD');

  // US SSN (XXX-XX-XXXX)
  replaceWithCount(/\b\d{3}-\d{2}-\d{4}\b/g, 'SSN');

  // Nigerian BVN / NIN (contextual 11-digit identifiers)
  text = text.replace(
    /\b(BVN|NIN|bvn|nin)(\s*[:#=-]?\s*)(\d{11})\b/g,
    (_, key, sep) => {
      count += 1;
      return `${key}${sep}[REDACTED_NG_ID_${count}]`;
    }
  );

  // Explicit password or PIN disclosures in text
  text = text.replace(
    /\b(password|passcode|pin|secret)\s*[:=]\s*([^\s,;]{4,})/gi,
    (_, key) => {
      count += 1;
      return `${key}: [REDACTED_SECRET_${count}]`;
    }
  );

  return {
    scrubbedText: text,
    redactionCount: count,
  };
}
