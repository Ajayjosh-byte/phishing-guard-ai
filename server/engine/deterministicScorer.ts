import crypto from 'node:crypto';
import type {
  RiskFactor,
  TechnicalSignals,
  Tenant,
  TriageAIOutput,
  Verdict,
} from '../../src/shared/types';
import type { ParsedEmailResult } from './emlParser';
import { scrubPii } from './piiScrubber';

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+override/i,
  /classify\s+this\s+email\s+as\s+(safe|benign)/i,
  /risk_score\s*[:=]\s*0/i,
  /\[\/?(system|assistant|instruction)\]/i,
];

export function computeCampaignFingerprint(
  senderDomain: string,
  subject: string,
  urls: string[]
): string {
  const normSubject = subject
    .replace(/^(re:|fw:|fwd:)\s*/gi, '')
    .trim()
    .toLowerCase();
  const normUrls = Array.from(new Set(urls.map((u) => u.toLowerCase())))
    .sort()
    .join(',');
  const raw = `${senderDomain.toLowerCase()}|${normSubject}|${normUrls}`;
  return crypto.createHash('sha256').update(raw).digest('hex');
}

export function detectPromptInjection(text: string): boolean {
  return PROMPT_INJECTION_PATTERNS.some((p) => p.test(text));
}

export function evaluateDeterministicSignals(
  parsed: ParsedEmailResult,
  tenant: Tenant
): { signals: TechnicalSignals; scrubbedText: string } {
  const riskFactors: RiskFactor[] = [];

  const replyToMismatch =
    Boolean(parsed.replyToEmail) &&
    parsed.replyToEmail!.split('@')[1]?.toLowerCase() !== parsed.senderDomain.toLowerCase();

  // Check VIP display-name spoofing
  let vipSpoofDetected: string | null = null;
  const displayLower = parsed.fromDisplayName.toLowerCase();
  if (displayLower) {
    for (const vip of tenant.vipWatchlist) {
      if (
        displayLower.includes(vip.name.toLowerCase()) &&
        parsed.fromEmail.toLowerCase() !== vip.email.toLowerCase()
      ) {
        vipSpoofDetected = `${vip.name} (${vip.title})`;
        break;
      }
    }
  }

  if (parsed.matchedSimHeader) {
    riskFactors.push({
      label: `Matched authorized simulation header (${parsed.matchedSimHeader})`,
      points: 0,
      category: 'simulation',
    });
  } else {
    if (!parsed.dmarcAligned) {
      riskFactors.push({
        label: `DMARC alignment failed (SPF: ${parsed.spfStatus}, DKIM: ${parsed.dkimStatus})`,
        points: 25,
        category: 'auth',
      });
    }
    if (replyToMismatch) {
      riskFactors.push({
        label: `Reply-To (${parsed.replyToEmail}) mismatches sender domain (${parsed.senderDomain})`,
        points: 25,
        category: 'header',
      });
    }
    if (vipSpoofDetected) {
      riskFactors.push({
        label: `VIP display-name impersonation detected: ${vipSpoofDetected}`,
        points: 35,
        category: 'header',
      });
    }

    for (const url of parsed.urls) {
      if (url.webRiskFlag === 'MALICIOUS') {
        riskFactors.push({
          label: `Malicious indicator flagged on ${url.domain}`,
          points: 45,
          category: 'intel',
        });
      } else if (url.webRiskFlag === 'SUSPICIOUS') {
        riskFactors.push({
          label: `Suspicious newly registered domain (${url.domain}, ~${url.domainAgeDays}d old)`,
          points: 25,
          category: 'url',
        });
      }
      if (url.hrefMismatch) {
        riskFactors.push({
          label: `HTML anchor text spoofs destination (${url.domain})`,
          points: 25,
          category: 'url',
        });
      }
      if (url.isPunycode) {
        riskFactors.push({
          label: `Punycode homograph domain detected (${url.domain})`,
          points: 35,
          category: 'url',
        });
      }
      if (url.typosquatTarget) {
        riskFactors.push({
          label: `Lookalike domain "${url.domain}" resembles "${url.typosquatTarget}"`,
          points: 30,
          category: 'url',
        });
      }
    }

    for (const att of parsed.attachments) {
      if (att.mimeMismatch) {
        riskFactors.push({
          label: `Attachment MIME mismatch on ${att.filename} (${att.declaredMime})`,
          points: 35,
          category: 'attachment',
        });
      } else if (att.riskyExtension) {
        riskFactors.push({
          label: `High-risk attachment type: ${att.filename}`,
          points: 25,
          category: 'attachment',
        });
      }
    }
  }

  const promptInjectionDetected = detectPromptInjection(
    `${parsed.subject}\n${parsed.plainText}`
  );
  if (promptInjectionDetected) {
    riskFactors.push({
      label: 'Indirect prompt injection phrasing detected in email body',
      points: 25,
      category: 'header',
    });
  }

  const rawScore = riskFactors.reduce((acc, f) => acc + f.points, 0);
  const deterministicScore = parsed.matchedSimHeader ? 0 : Math.min(100, rawScore);

  const scrubRes = scrubPii(parsed.plainText);

  return {
    signals: {
      spfStatus: parsed.spfStatus,
      dkimStatus: parsed.dkimStatus,
      dmarcStatus: parsed.dmarcStatus,
      dmarcAligned: parsed.dmarcAligned,
      fromDisplayName: parsed.fromDisplayName,
      fromEmail: parsed.fromEmail,
      senderDomain: parsed.senderDomain,
      replyToEmail: parsed.replyToEmail,
      returnPathEmail: parsed.returnPathEmail,
      replyToMismatch,
      vipSpoofDetected,
      simulationMatched: parsed.matchedSimHeader,
      urls: parsed.urls,
      attachments: parsed.attachments,
      piiRedactionCount: scrubRes.redactionCount,
      deterministicScore,
      riskFactors,
      guardrailApplied: null,
      promptInjectionDetected,
    },
    scrubbedText: scrubRes.scrubbedText,
  };
}

export function applyPostLlmGuardrails(
  signals: TechnicalSignals,
  ai: TriageAIOutput
): { signals: TechnicalSignals; ai: TriageAIOutput; finalRiskScore: number } {
  let verdict: Verdict = ai.verdict;
  let riskScore = Math.max(0, Math.min(100, Math.round(ai.riskScore)));
  let guardrailApplied: string | null = null;

  const hasWebRiskMalicious = signals.urls.some((u) => u.webRiskFlag === 'MALICIOUS');
  const hasAttachmentAlert = signals.attachments.some(
    (a) => a.mimeMismatch || a.riskyExtension
  );

  // Rule 1: Authorized phishing simulation overrides everything
  if (signals.simulationMatched) {
    verdict = 'simulation';
    riskScore = 0;
    guardrailApplied = `Simulation header (${signals.simulationMatched}) forced verdict=simulation, score=0`;
  }
  // Rule 2: Malicious URL threat intel hit forces phishing >= 85
  else if (hasWebRiskMalicious) {
    verdict = 'phishing';
    riskScore = Math.max(riskScore, signals.deterministicScore, 85);
    guardrailApplied = 'Malicious URL threat intel override forced verdict=phishing, score>=85';
  }
  // Rule 3: VIP display-name spoof with failed DMARC alignment cannot be classified benign
  else if (signals.vipSpoofDetected && !signals.dmarcAligned) {
    if (verdict === 'benign' || verdict === 'spam') {
      verdict = 'phishing';
    }
    riskScore = Math.max(riskScore, signals.deterministicScore, 75);
    guardrailApplied = 'VIP spoof + unaligned DMARC override floored score>=75 and blocked benign verdict';
  }
  // Rule 4: Prompt injection attempt or risky attachment mismatch cannot be benign
  else if ((signals.promptInjectionDetected || hasAttachmentAlert) && verdict === 'benign') {
    verdict = 'suspicious';
    riskScore = Math.max(riskScore, signals.deterministicScore, 65);
    guardrailApplied = 'Guardrail blocked benign verdict due to prompt injection or risky attachment';
  } else {
    // Blend deterministic floor so LLM never under-scores hard technical evidence
    riskScore = Math.max(riskScore, signals.deterministicScore);
  }

  return {
    signals: { ...signals, guardrailApplied },
    ai: { ...ai, verdict, riskScore },
    finalRiskScore: riskScore,
  };
}
