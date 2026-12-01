import crypto from 'node:crypto';
import type { AttachmentSignal, AuthOutcome, ExtractedUrl } from '../../src/shared/types';

export interface ParsedEmailResult {
  subject: string;
  fromDisplayName: string;
  fromEmail: string;
  senderDomain: string;
  replyToEmail: string | null;
  returnPathEmail: string | null;
  spfStatus: AuthOutcome;
  dkimStatus: AuthOutcome;
  dmarcStatus: AuthOutcome;
  dmarcAligned: boolean;
  matchedSimHeader: string | null;
  rawHeaders: string;
  plainText: string;
  sanitizedHtmlText: string;
  urls: ExtractedUrl[];
  attachments: AttachmentSignal[];
  wasForwardedWrapper: boolean;
}

const TOP_IMPERSONATED_BRANDS = [
  'microsoft.com',
  'office.com',
  'login.microsoftonline.com',
  'google.com',
  'docusign.com',
  'okta.com',
  'paystack.com',
  'flutterwave.com',
  'stripe.com',
  'paypal.com',
  'dropbox.com',
  'zoom.us',
];

const RISKY_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.svg',
  '.iso',
  '.lnk',
  '.zip',
  '.rar',
  '.7z',
  '.xlsm',
  '.docm',
  '.exe',
  '.js',
  '.vbs',
  '.bat',
  '.ps1',
]);

const KNOWN_MALICIOUS_INDICATORS = [
  'secure-login-verify',
  'auth-session-expire',
  'payroll-update-verify',
  'micros0ft',
  'micr0soft',
  'rnicrosoft',
  'paypa1',
  'd0cusign',
  'xn--',
];

const KNOWN_SUSPICIOUS_TLDS = ['.ru', '.tk', '.xyz', '.top', '.pw', '.click', '.loan'];

function splitHeaderAndBody(raw: string): { headersBlock: string; bodyBlock: string } {
  const normalized = raw.replace(/\r\n/g, '\n');
  const idx = normalized.indexOf('\n\n');
  if (idx === -1) {
    return { headersBlock: normalized, bodyBlock: '' };
  }
  return {
    headersBlock: normalized.slice(0, idx),
    bodyBlock: normalized.slice(idx + 2),
  };
}

function unfoldHeaders(headersBlock: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const lines = headersBlock.split('\n');
  const unfolded: string[] = [];

  for (const line of lines) {
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ' ' + line.trim();
    } else if (line.trim().length > 0) {
      unfolded.push(line);
    }
  }

  for (const line of unfolded) {
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    const arr = map.get(key) ?? [];
    arr.push(val);
    map.set(key, arr);
  }
  return map;
}

function parseAddress(rawValue: string | undefined): { displayName: string; email: string; domain: string } {
  if (!rawValue) {
    return { displayName: '', email: 'unknown@unknown.invalid', domain: 'unknown.invalid' };
  }
  const angleMatch = rawValue.match(/^(.*?)\s*<([^<>@\s]+@[^<>@\s]+)>/);
  if (angleMatch) {
    const displayName = angleMatch[1].replace(/^["']|["']$/g, '').trim();
    const email = angleMatch[2].trim().toLowerCase();
    const domain = email.split('@')[1] || 'unknown.invalid';
    return { displayName, email, domain };
  }
  const plainMatch = rawValue.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (plainMatch) {
    const email = plainMatch[1].toLowerCase();
    return { displayName: '', email, domain: email.split('@')[1] || 'unknown.invalid' };
  }
  return { displayName: rawValue.trim(), email: 'unknown@unknown.invalid', domain: 'unknown.invalid' };
}

function decodeQuotedPrintable(input: string): string {
  return input
    .replace(/=\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function decodeContent(content: string, encodingHeader: string | undefined): string {
  const enc = (encodingHeader ?? '').toLowerCase();
  if (enc.includes('base64')) {
    try {
      return Buffer.from(content.replace(/\s+/g, ''), 'base64').toString('utf8');
    } catch {
      return content;
    }
  }
  if (enc.includes('quoted-printable')) {
    return decodeQuotedPrintable(content);
  }
  return content;
}

function extractBoundary(contentType: string): string | null {
  const match = contentType.match(/boundary=["']?([^"';\s]+)["']?/i);
  return match ? match[1] : null;
}

interface MimePart {
  headers: Map<string, string[]>;
  rawHeaders: string;
  body: string;
}

function extractMimeParts(headers: Map<string, string[]>, rawHeaders: string, body: string): MimePart[] {
  const ct = (headers.get('content-type')?.[0] ?? 'text/plain').toLowerCase();
  const boundary = extractBoundary(headers.get('content-type')?.[0] ?? '');

  if (ct.startsWith('multipart/') && boundary) {
    const parts: MimePart[] = [];
    const delimiter = `--${boundary}`;
    const chunks = body.split(delimiter);
    for (let i = 1; i < chunks.length; i++) {
      const chunk = chunks[i];
      if (chunk.startsWith('--')) break;
      const trimmed = chunk.replace(/^\n/, '');
      const { headersBlock, bodyBlock } = splitHeaderAndBody(trimmed);
      const subHeaders = unfoldHeaders(headersBlock);
      parts.push(...extractMimeParts(subHeaders, headersBlock, bodyBlock));
    }
    return parts;
  }

  return [{ headers, rawHeaders, body }];
}

function unwrapInnerRfc822(raw: string): { innerRaw: string; wasForwarded: boolean } {
  const { headersBlock, bodyBlock } = splitHeaderAndBody(raw);
  const headers = unfoldHeaders(headersBlock);
  const parts = extractMimeParts(headers, headersBlock, bodyBlock);

  for (const part of parts) {
    const ct = (part.headers.get('content-type')?.[0] ?? '').toLowerCase();
    if (ct.includes('message/rfc822')) {
      return { innerRaw: part.body.trim(), wasForwarded: true };
    }
  }
  return { innerRaw: raw, wasForwarded: false };
}

function parseAuthResults(headers: Map<string, string[]>, senderDomain: string, returnPathDomain: string): {
  spf: AuthOutcome;
  dkim: AuthOutcome;
  dmarc: AuthOutcome;
  dmarcAligned: boolean;
} {
  // Inspect only topmost Authentication-Results header (trusted edge gateway)
  const topAuth = (headers.get('authentication-results')?.[0] ?? '').toLowerCase();

  const extractOutcome = (proto: string): AuthOutcome => {
    const m = topAuth.match(new RegExp(`${proto}=(pass|fail|softfail|neutral|none)`));
    return (m?.[1] as AuthOutcome) ?? 'none';
  };

  const spf = extractOutcome('spf');
  const dkim = extractOutcome('dkim');
  const dmarc = extractOutcome('dmarc');

  const dkimDomainMatch = topAuth.match(/header\.d=([a-z0-9.-]+)/);
  const dkimDomain = dkimDomainMatch?.[1] ?? '';

  const dmarcAligned =
    dmarc === 'pass' ||
    (dkim === 'pass' && (dkimDomain === senderDomain || dkimDomain.endsWith(`.${senderDomain}`))) ||
    (spf === 'pass' && (returnPathDomain === senderDomain || returnPathDomain.endsWith(`.${senderDomain}`)));

  return { spf, dkim, dmarc, dmarcAligned };
}

export function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

export function unwrapRedirectUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    // Microsoft Defender Safelinks
    if (host.includes('safelinks.protection.outlook.com')) {
      const inner = parsed.searchParams.get('url');
      if (inner) return decodeURIComponent(inner);
    }
    // Proofpoint URL Defense v2/v3
    if (host.includes('urldefense.proofpoint.com') || host.includes('urldefense.com')) {
      const uParam = parsed.searchParams.get('u');
      if (uParam) {
        return decodeURIComponent(uParam.replace(/-/g, '%').replace(/_/g, '/'));
      }
      const v3 = rawUrl.match(/__([^_]+)__/);
      if (v3) return v3[1];
    }
  } catch {
    return rawUrl;
  }
  return rawUrl;
}

export function defangUrl(url: string): string {
  return url
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

function detectTyposquat(domain: string, ownedDomains: string[]): string | null {
  const clean = domain.toLowerCase().replace(/^www\./, '');
  const targets = [...ownedDomains.map((d) => d.toLowerCase()), ...TOP_IMPERSONATED_BRANDS];

  for (const target of targets) {
    if (clean === target || clean.endsWith(`.${target}`)) continue;
    const dist = levenshtein(clean, target);
    if (dist > 0 && dist <= 2 && clean.length >= 5) {
      return target;
    }
    const baseTarget = target.split('.')[0];
    if (baseTarget.length >= 5 && clean.includes(baseTarget) && !clean.endsWith(target)) {
      return target;
    }
  }
  return null;
}

function estimateDomainAgeAndRisk(domain: string, isPunycode: boolean, typosquat: string | null): {
  ageDays: number | null;
  webRiskFlag: 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN';
} {
  const lower = domain.toLowerCase();
  const hasMaliciousPattern = KNOWN_MALICIOUS_INDICATORS.some((p) => lower.includes(p));
  const hasSuspiciousTld = KNOWN_SUSPICIOUS_TLDS.some((t) => lower.endsWith(t));

  if (hasMaliciousPattern || isPunycode) {
    return { ageDays: 4, webRiskFlag: 'MALICIOUS' };
  }
  if (typosquat || hasSuspiciousTld) {
    return { ageDays: 11, webRiskFlag: 'SUSPICIOUS' };
  }
  return { ageDays: 1240, webRiskFlag: 'CLEAN' };
}

export function stripHtmlSafely(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<iframe[\s\S]*?<\/iframe>/gi, '')
    .replace(/<img[^>]*>/gi, '[remote-image-blocked]')
    .replace(/<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, text) => {
      const cleanText = text.replace(/<[^>]+>/g, '').trim();
      return `${cleanText} (${defangUrl(href)})`;
    })
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+\n/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

export function parseEml(
  rawEml: string,
  ownedDomains: string[] = [],
  simHeaders: string[] = []
): ParsedEmailResult {
  const { innerRaw, wasForwarded } = unwrapInnerRfc822(rawEml);
  const { headersBlock, bodyBlock } = splitHeaderAndBody(innerRaw);
  const headers = unfoldHeaders(headersBlock);

  const subject = headers.get('subject')?.[0] ?? '(No Subject)';
  const fromParsed = parseAddress(headers.get('from')?.[0]);
  const replyToRaw = headers.get('reply-to')?.[0];
  const replyToEmail = replyToRaw ? parseAddress(replyToRaw).email : null;
  const returnPathRaw = headers.get('return-path')?.[0];
  const returnPathParsed = returnPathRaw ? parseAddress(returnPathRaw) : null;

  const auth = parseAuthResults(
    headers,
    fromParsed.domain,
    returnPathParsed?.domain ?? ''
  );

  // Check simulation vendor headers
  let matchedSimHeader: string | null = null;
  for (const simHeader of simHeaders) {
    const key = simHeader.toLowerCase();
    if (headers.has(key)) {
      matchedSimHeader = simHeader;
      break;
    }
  }

  const parts = extractMimeParts(headers, headersBlock, bodyBlock);
  let plainText = '';
  let rawHtml = '';
  const attachments: AttachmentSignal[] = [];

  for (const part of parts) {
    const ct = (part.headers.get('content-type')?.[0] ?? 'text/plain').toLowerCase();
    const cd = (part.headers.get('content-disposition')?.[0] ?? '').toLowerCase();
    const cte = part.headers.get('content-transfer-encoding')?.[0];

    const filenameMatch =
      cd.match(/filename=["']?([^"';\n]+)["']?/i) ||
      ct.match(/name=["']?([^"';\n]+)["']?/i);

    if (cd.includes('attachment') || (filenameMatch && !ct.includes('text/plain') && !ct.includes('text/html'))) {
      const filename = filenameMatch?.[1]?.trim() ?? 'attachment.bin';
      const dotIdx = filename.lastIndexOf('.');
      const ext = dotIdx !== -1 ? filename.slice(dotIdx).toLowerCase() : '';
      const declaredMime = ct.split(';')[0].trim();
      const riskyExtension = RISKY_EXTENSIONS.has(ext);
      const mimeMismatch =
        (ext === '.pdf' && !declaredMime.includes('pdf')) ||
        (ext === '.zip' && !declaredMime.includes('zip')) ||
        ((ext === '.exe' || ext === '.html') && declaredMime.includes('pdf'));

      const decodedBuf = Buffer.from(part.body, 'utf8');
      attachments.push({
        filename,
        declaredMime,
        riskyExtension,
        mimeMismatch,
        sha256: crypto.createHash('sha256').update(decodedBuf).digest('hex'),
        sizeBytes: decodedBuf.length,
      });
      continue;
    }

    const decoded = decodeContent(part.body, cte);
    if (ct.includes('text/html')) {
      rawHtml += (rawHtml ? '\n' : '') + decoded;
    } else if (ct.includes('text/plain') || ct === '') {
      plainText += (plainText ? '\n' : '') + decoded;
    }
  }

  const rawPlainText = plainText;
  const sanitizedHtmlText = rawHtml ? stripHtmlSafely(rawHtml) : plainText;
  if (!plainText && rawHtml) {
    plainText = sanitizedHtmlText;
  }

  // Extract URLs from HTML anchors and plain text
  const urlMap = new Map<string, ExtractedUrl>();

  const registerUrl = (rawHref: string, anchorText: string) => {
    const cleaned = rawHref.replace(/[)>.,;'"]+$/, '').trim();
    if (!/^https?:\/\//i.test(cleaned)) return;
    const unwrapped = unwrapRedirectUrl(cleaned);
    let domain = '';
    try {
      domain = new URL(unwrapped).hostname.toLowerCase();
    } catch {
      return;
    }
    if (!domain) return;

    // Detect display-text vs href mismatch (e.g. text looks like a domain/URL from another host)
    let hrefMismatch = false;
    const textUrlMatch = anchorText.match(/https?:\/\/([a-z0-9.-]+)/i) || anchorText.match(/\b([a-z0-9-]+\.(?:com|org|net|gov|ng|io|co))\b/i);
    if (textUrlMatch) {
      const visibleHost = textUrlMatch[1].toLowerCase().replace(/^www\./, '');
      const realHost = domain.replace(/^www\./, '');
      if (visibleHost && realHost && visibleHost !== realHost && !realHost.endsWith(`.${visibleHost}`)) {
        hrefMismatch = true;
      }
    }

    const isPunycode = domain.includes('xn--');
    const typosquatTarget = detectTyposquat(domain, ownedDomains);
    const { ageDays, webRiskFlag } = estimateDomainAgeAndRisk(domain, isPunycode, typosquatTarget);

    const existing = urlMap.get(unwrapped);
    if (!existing) {
      urlMap.set(unwrapped, {
        originalUrl: cleaned,
        unwrappedUrl: unwrapped,
        defangedUrl: defangUrl(unwrapped),
        domain,
        anchorText: anchorText.trim() || defangUrl(unwrapped),
        hrefMismatch,
        isPunycode,
        typosquatTarget,
        domainAgeDays: ageDays,
        webRiskFlag,
      });
    } else if (hrefMismatch) {
      existing.hrefMismatch = true;
    }
  };

  if (rawHtml) {
    const anchorRegex = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    let match: RegExpExecArray | null;
    while ((match = anchorRegex.exec(rawHtml)) !== null) {
      const href = match[1];
      const text = match[2].replace(/<[^>]+>/g, '').trim();
      registerUrl(href, text);
    }
  }

  const plainUrlRegex = /https?:\/\/[^\s<>"']+/gi;
  for (const m of rawPlainText.matchAll(plainUrlRegex)) {
    registerUrl(m[0], '');
  }

  return {
    subject,
    fromDisplayName: fromParsed.displayName,
    fromEmail: fromParsed.email,
    senderDomain: fromParsed.domain,
    replyToEmail,
    returnPathEmail: returnPathParsed?.email ?? null,
    spfStatus: auth.spf,
    dkimStatus: auth.dkim,
    dmarcStatus: auth.dmarc,
    dmarcAligned: auth.dmarcAligned,
    matchedSimHeader,
    rawHeaders: headersBlock,
    plainText: plainText.trim(),
    sanitizedHtmlText: sanitizedHtmlText.trim(),
    urls: Array.from(urlMap.values()),
    attachments,
    wasForwardedWrapper: wasForwarded,
  };
}
