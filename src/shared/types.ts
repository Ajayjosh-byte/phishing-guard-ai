export type Verdict = 'phishing' | 'suspicious' | 'spam' | 'benign' | 'simulation';

export type CampaignStatus = 'pending_ai' | 'needs_review' | 'resolved';

export type AuthOutcome = 'pass' | 'fail' | 'softfail' | 'none' | 'neutral';

export type DataRegion = 'eu' | 'us';

export type PlanTier = 'starter' | 'growth' | 'enterprise';

export interface VipContact {
  name: string;
  title: string;
  email: string;
}

export interface ReplyBranding {
  teamName: string;
  replyFromAddress: string;
  footer: string;
}

export interface ConnectorConfig {
  m365Enabled: boolean;
  m365SharedMailbox: string;
  googleEnabled: boolean;
  googleReportingAddress: string;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  planTier: PlanTier;
  monthlyReportLimit: number;
  dataRegion: DataRegion;
  retentionDays: number;
  ownedDomains: string[];
  vipWatchlist: VipContact[];
  simHeaders: string[];
  replyBranding: ReplyBranding;
  connectors: ConnectorConfig;
  createdAt: string;
}

export interface TenantMonthlyUsage {
  tenantId: string;
  billingMonth: string; // YYYY-MM-01
  reportsIngested: number;
  campaignsTriaged: number;
  aiTokensUsed: number;
}

export interface ExtractedUrl {
  originalUrl: string;
  unwrappedUrl: string;
  defangedUrl: string;
  domain: string;
  anchorText: string;
  hrefMismatch: boolean;
  isPunycode: boolean;
  typosquatTarget: string | null;
  domainAgeDays: number | null;
  webRiskFlag: 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN';
}

export interface AttachmentSignal {
  filename: string;
  declaredMime: string;
  riskyExtension: boolean;
  mimeMismatch: boolean;
  sha256: string;
  sizeBytes: number;
}

export interface RiskFactor {
  label: string;
  points: number;
  category: 'auth' | 'url' | 'header' | 'attachment' | 'intel' | 'simulation';
}

export interface TechnicalSignals {
  spfStatus: AuthOutcome;
  dkimStatus: AuthOutcome;
  dmarcStatus: AuthOutcome;
  dmarcAligned: boolean;
  fromDisplayName: string;
  fromEmail: string;
  senderDomain: string;
  replyToEmail: string | null;
  returnPathEmail: string | null;
  replyToMismatch: boolean;
  vipSpoofDetected: string | null;
  simulationMatched: string | null;
  urls: ExtractedUrl[];
  attachments: AttachmentSignal[];
  piiRedactionCount: number;
  deterministicScore: number;
  riskFactors: RiskFactor[];
  guardrailApplied: string | null;
  promptInjectionDetected: boolean;
}

export interface TriageAIOutput {
  verdict: Verdict;
  riskScore: number;
  confidence: number;
  socialEngineeringTactics: string[];
  highlightedRedFlags: string[];
  analystSummary: string;
  employeeReplySubject: string;
  employeeReplyBody: string;
}

export interface EmailPreview {
  rawHeaders: string;
  plainText: string;
  sanitizedHtmlText: string;
  scrubbedForAi: string;
}

export interface Campaign {
  id: string;
  tenantId: string;
  fingerprint: string;
  subject: string;
  senderDomain: string;
  senderEmail: string;
  status: CampaignStatus;
  aiVerdict: Verdict | null;
  finalVerdict: Verdict | null;
  riskScore: number;
  aiModelUsed: string | null;
  aiError: string | null;
  technicalSignals: TechnicalSignals;
  aiAnalysis: TriageAIOutput | null;
  emailPreview: EmailPreview;
  finalReplySubject: string | null;
  finalReplyBody: string | null;
  analystName: string | null;
  resolvedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface Report {
  id: string;
  tenantId: string;
  campaignId: string;
  reporterEmail: string;
  subject: string;
  rawPurged: boolean;
  replySent: boolean;
  replySentAt: string | null;
  reportedAt: string;
}

export interface CampaignWithReports extends Campaign {
  reporterCount: number;
  reports: Report[];
}

export interface AuditLog {
  id: string;
  tenantId: string;
  actor: string;
  action:
    | 'CAMPAIGN_APPROVED'
    | 'VERDICT_OVERRIDDEN'
    | 'SETTINGS_UPDATED'
    | 'REPORTER_PURGED'
    | 'REPORT_INGESTED';
  details: Record<string, string | number | boolean | null>;
  createdAt: string;
}

export interface AnalyticsSummary {
  totalReports: number;
  totalCampaigns: number;
  needsReviewCount: number;
  resolvedCount: number;
  deduplicationSavingsPct: number;
  meanTimeToTriageMinutes: number;
  aiOverrideRatePct: number;
  verdictBreakdown: Record<Verdict, number>;
  topReporters: { email: string; count: number }[];
}
