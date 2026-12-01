import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { CampaignWithReports, Verdict } from '../shared/types';
import { approveCampaign, retriageCampaign } from './apiClient';
import { VerdictIndicator } from './TriageQueue';

interface CampaignWorkspaceProps {
  tenantId: string;
  campaign: CampaignWithReports;
  onBack: () => void;
  onCampaignUpdated: (updated: CampaignWithReports) => void;
}

export function CampaignWorkspace({
  tenantId,
  campaign,
  onBack,
  onCampaignUpdated,
}: CampaignWorkspaceProps) {
  const [previewTab, setPreviewTab] = useState<'plain' | 'html' | 'headers'>('plain');
  const [finalVerdict, setFinalVerdict] = useState<Verdict>(
    campaign.finalVerdict ?? campaign.aiVerdict ?? 'suspicious'
  );
  const [replySubject, setReplySubject] = useState<string>(
    campaign.finalReplySubject ??
      campaign.aiAnalysis?.employeeReplySubject ??
      `Security Review: ${campaign.subject}`
  );
  const [replyBody, setReplyBody] = useState<string>(
    campaign.finalReplyBody ??
      campaign.aiAnalysis?.employeeReplyBody ??
      'Thank you for reporting this email to our security team.'
  );
  const [analystName, setAnalystName] = useState<string>('S. Adeyemi');
  const [submitting, setSubmitting] = useState(false);
  const [retriaging, setRetriaging] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  useEffect(() => {
    setFinalVerdict(campaign.finalVerdict ?? campaign.aiVerdict ?? 'suspicious');
    setReplySubject(
      campaign.finalReplySubject ??
        campaign.aiAnalysis?.employeeReplySubject ??
        `Security Review: ${campaign.subject}`
    );
    setReplyBody(
      campaign.finalReplyBody ??
        campaign.aiAnalysis?.employeeReplyBody ??
        'Thank you for reporting this email to our security team.'
    );
  }, [campaign.id, campaign.updatedAt]);

  const signals = campaign.technicalSignals;
  const ai = campaign.aiAnalysis;

  const handleApprove = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setActionSuccess(null);
    setSubmitting(true);
    try {
      const updated = await approveCampaign(tenantId, campaign.id, {
        finalVerdict,
        replySubject,
        replyBody,
        analystName,
      });
      onCampaignUpdated(updated);
      setActionSuccess(
        `Decision recorded and feedback dispatched to ${updated.reporterCount} ${
          updated.reporterCount === 1 ? 'reporter' : 'reporters'
        }.`
      );
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to approve campaign.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRetriage = async () => {
    setActionError(null);
    setRetriaging(true);
    try {
      const updated = await retriageCampaign(tenantId, campaign.id);
      onCampaignUpdated(updated);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Gemini triage failed.');
    } finally {
      setRetriaging(false);
    }
  };

  const scoreColor =
    campaign.riskScore >= 75
      ? 'text-red-700'
      : campaign.riskScore >= 35
        ? 'text-amber-700'
        : 'text-emerald-700';

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-lg px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 mb-2"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Back to Triage Queue</span>
          </button>
          <h2 className="font-display text-lg font-semibold text-slate-900 truncate">
            {campaign.subject}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-600">
            <span className="font-mono">{campaign.senderEmail}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {campaign.reporterCount} {campaign.reporterCount === 1 ? 'reporter' : 'reporters'}
            </span>
            <span aria-hidden="true">·</span>
            <span>Status: {campaign.status === 'resolved' ? 'Resolved' : 'Needs Analyst Review'}</span>
          </div>
        </div>

        <div className="flex items-center gap-6 shrink-0">
          <div className="text-right">
            <div className="text-xs text-slate-500">Current Verdict</div>
            <div className="mt-0.5">
              <VerdictIndicator verdict={campaign.finalVerdict ?? campaign.aiVerdict} />
            </div>
          </div>
          <div className="text-right border-l border-slate-200 pl-6">
            <div className="text-xs text-slate-500">Risk Score</div>
            <div className={`font-mono text-2xl font-bold tabular-nums ${scoreColor}`}>
              {campaign.riskScore}
              <span className="text-xs font-normal text-slate-400">/100</span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* LEFT COLUMN: Deterministic Technical Evidence */}
        <section
          aria-label="Deterministic Technical Evidence"
          className="xl:col-span-4 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200"
        >
          <div className="p-4">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Technical Evidence & Auth Alignment
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Verified deterministically prior to AI evaluation
            </p>
          </div>

          <div className="p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-600">SPF / DKIM / DMARC</span>
              <span className="font-mono font-medium text-slate-900">
                {signals.spfStatus} / {signals.dkimStatus} / {signals.dmarcStatus}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-600">DMARC Domain Alignment</span>
              <span
                className={`inline-flex items-center gap-1 font-medium ${
                  signals.dmarcAligned ? 'text-emerald-700' : 'text-red-700'
                }`}
              >
                {signals.dmarcAligned ? (
                  <>
                    <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Aligned</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Not Aligned</span>
                  </>
                )}
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-600 shrink-0">Reply-To Check</span>
              <span
                className={`font-mono truncate ${
                  signals.replyToMismatch ? 'text-red-700 font-semibold' : 'text-slate-700'
                }`}
              >
                {signals.replyToEmail
                  ? `${signals.replyToEmail}${signals.replyToMismatch ? ' (Mismatch)' : ''}`
                  : 'Matches From'}
              </span>
            </div>
            {signals.vipSpoofDetected && (
              <div className="flex items-start justify-between gap-3 text-red-700 font-medium">
                <span className="shrink-0">VIP Watchlist Match</span>
                <span className="text-right">{signals.vipSpoofDetected}</span>
              </div>
            )}
            {signals.simulationMatched && (
              <div className="flex items-center justify-between gap-3 text-blue-700 font-medium">
                <span>Simulation Header</span>
                <span className="font-mono">{signals.simulationMatched}</span>
              </div>
            )}
            <div className="flex items-center justify-between">
              <span className="text-slate-600">Pre-LLM PII Scrubbing</span>
              <span className="font-mono tabular-nums text-slate-800">
                {signals.piiRedactionCount} tokens masked
              </span>
            </div>
          </div>

          <div className="p-4">
            <h4 className="text-xs font-semibold text-slate-700 mb-2.5">
              Deterministic Risk Factors
            </h4>
            {signals.riskFactors.length === 0 ? (
              <p className="text-xs text-slate-500">No deterministic risk flags triggered.</p>
            ) : (
              <ul className="space-y-2">
                {signals.riskFactors.map((rf, idx) => (
                  <li key={idx} className="text-xs flex items-start justify-between gap-3">
                    <span className="text-slate-700 leading-relaxed">{rf.label}</span>
                    <span className="font-mono font-semibold tabular-nums text-slate-900 shrink-0">
                      +{rf.points}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {signals.guardrailApplied && (
              <div className="mt-3 pt-3 border-t border-slate-100 text-xs text-amber-800 flex items-start gap-2">
                <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" aria-hidden="true" />
                <span>{signals.guardrailApplied}</span>
              </div>
            )}
          </div>

          <div className="p-4">
            <h4 className="text-xs font-semibold text-slate-700 mb-2.5">
              Extracted Defanged URLs ({signals.urls.length})
            </h4>
            {signals.urls.length === 0 ? (
              <p className="text-xs text-slate-500">No URLs extracted from message body.</p>
            ) : (
              <ul className="space-y-3">
                {signals.urls.map((u, idx) => (
                  <li key={idx} className="text-xs space-y-1">
                    <div className="font-mono text-slate-900 break-all flex items-start gap-1.5">
                      <ExternalLink className="w-3.5 h-3.5 shrink-0 mt-0.5 text-slate-400" aria-hidden="true" />
                      <span>{u.defangedUrl}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-slate-500 pl-5">
                      <span
                        className={
                          u.webRiskFlag === 'MALICIOUS'
                            ? 'text-red-700 font-semibold'
                            : u.webRiskFlag === 'SUSPICIOUS'
                              ? 'text-amber-700 font-semibold'
                              : 'text-emerald-700 font-medium'
                        }
                      >
                        Web Risk: {u.webRiskFlag}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        Age: {u.domainAgeDays ?? '?'}d
                      </span>
                      {u.hrefMismatch && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-red-700 font-medium">Href Spoof</span>
                        </>
                      )}
                      {u.isPunycode && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-red-700 font-medium">Punycode</span>
                        </>
                      )}
                      {u.typosquatTarget && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-amber-700 font-medium">
                            Imitates {u.typosquatTarget}
                          </span>
                        </>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {signals.attachments.length > 0 && (
            <div className="p-4">
              <h4 className="text-xs font-semibold text-slate-700 mb-2">
                Static Attachment Checks ({signals.attachments.length})
              </h4>
              <ul className="space-y-2 text-xs">
                {signals.attachments.map((att, idx) => (
                  <li key={idx} className="space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900 truncate">
                        {att.filename}
                      </span>
                      <span
                        className={
                          att.mimeMismatch || att.riskyExtension
                            ? 'text-red-700 font-semibold shrink-0'
                            : 'text-slate-600 shrink-0'
                        }
                      >
                        {att.mimeMismatch
                          ? 'MIME Mismatch'
                          : att.riskyExtension
                            ? 'Risky Type'
                            : 'Clean'}
                      </span>
                    </div>
                    <div className="font-mono text-slate-500">
                      {att.declaredMime} · SHA256: {att.sha256.slice(0, 12)}...
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* CENTER COLUMN: Safe Email Preview */}
        <section
          aria-label="Safe Email Preview"
          className="xl:col-span-4 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200"
        >
          <div className="p-4 flex items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Safe Sandboxed Preview
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Remote images, scripts, and tracking pixels stripped
              </p>
            </div>
          </div>

          <div className="px-4 py-2.5 bg-slate-50 flex items-center gap-1">
            {(
              [
                { id: 'plain', label: 'Plain Text' },
                { id: 'html', label: 'Sanitized HTML' },
                { id: 'headers', label: 'Raw Headers' },
              ] as const
            ).map((tab) => {
              const active = previewTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setPreviewTab(tab.id)}
                  className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs border border-slate-200'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {ai && ai.highlightedRedFlags.length > 0 && (
            <div className="p-4 bg-amber-50/60">
              <h4 className="text-xs font-semibold text-amber-900 mb-2">
                Highlighted Red Flags
              </h4>
              <ul className="space-y-1.5 text-xs text-amber-900 list-disc pl-4">
                {ai.highlightedRedFlags.map((flag, idx) => (
                  <li key={idx}>{flag}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="p-4">
            <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-slate-800 max-h-[460px] overflow-y-auto">
              {previewTab === 'plain'
                ? campaign.emailPreview.plainText
                : previewTab === 'html'
                  ? campaign.emailPreview.sanitizedHtmlText
                  : campaign.emailPreview.rawHeaders}
            </pre>
          </div>
        </section>

        {/* RIGHT COLUMN: HITL Decision & Feedback */}
        <section
          aria-label="Human in the Loop Decision and Feedback"
          className="xl:col-span-4 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200"
        >
          <div className="p-4 flex items-center justify-between gap-2">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Analyst Decision & Employee Reply
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                {campaign.aiModelUsed
                  ? `Triaged with ${campaign.aiModelUsed}`
                  : 'Awaiting Gemini triage'}
              </p>
            </div>
            <button
              type="button"
              onClick={handleRetriage}
              disabled={retriaging}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${retriaging ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{retriaging ? 'Running...' : 'Re-run AI'}</span>
            </button>
          </div>

          {campaign.aiError && (
            <div role="alert" className="p-4 bg-red-50 text-xs text-red-800 space-y-1.5">
              <div className="font-semibold flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>AI Triage Unavailable</span>
              </div>
              <p>{campaign.aiError}</p>
            </div>
          )}

          {ai && (
            <div className="p-4 space-y-2.5">
              <div className="text-xs font-semibold text-slate-700">AI Analyst Summary</div>
              <p className="text-sm text-slate-800 leading-relaxed">{ai.analystSummary}</p>
              {ai.socialEngineeringTactics.length > 0 && (
                <div className="pt-1 text-xs text-slate-600">
                  <span className="font-medium text-slate-700">Tactics: </span>
                  {ai.socialEngineeringTactics.join(' · ')}
                </div>
              )}
            </div>
          )}

          <form onSubmit={handleApprove} className="p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="final-verdict-select"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Final Verdict
                </label>
                <select
                  id="final-verdict-select"
                  value={finalVerdict}
                  onChange={(e) => setFinalVerdict(e.target.value as Verdict)}
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  <option value="phishing">Phishing</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="spam">Spam</option>
                  <option value="benign">Benign / Safe</option>
                  <option value="simulation">Phishing Simulation</option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="analyst-name-input"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Reviewer
                </label>
                <input
                  id="analyst-name-input"
                  type="text"
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  required
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="reply-subject-input"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Employee Feedback Subject
              </label>
              <input
                id="reply-subject-input"
                type="text"
                value={replySubject}
                onChange={(e) => setReplySubject(e.target.value)}
                required
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div>
              <label
                htmlFor="reply-body-textarea"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Educational Reply Draft
              </label>
              <textarea
                id="reply-body-textarea"
                rows={8}
                value={replyBody}
                onChange={(e) => setReplyBody(e.target.value)}
                required
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs leading-relaxed text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            {actionError && (
              <div role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
                {actionError}
              </div>
            )}
            {actionSuccess && (
              <div role="status" className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded px-3 py-2">
                {actionSuccess}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 transition-colors"
            >
              <Send className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                {submitting
                  ? 'Sending Feedback...'
                  : campaign.status === 'resolved'
                    ? `Update & Resend to ${campaign.reporterCount} Reporters`
                    : `Approve & Notify ${campaign.reporterCount} ${
                        campaign.reporterCount === 1 ? 'Reporter' : 'Reporters'
                      }`}
              </span>
            </button>
          </form>

          <div className="p-4">
            <h4 className="text-xs font-semibold text-slate-700 mb-2">
              Clustered Reporters ({campaign.reports.length})
            </h4>
            <ul className="space-y-1.5 max-h-40 overflow-y-auto text-xs">
              {campaign.reports.map((rep) => (
                <li key={rep.id} className="flex items-center justify-between gap-2">
                  <span className="font-mono text-slate-800 truncate">{rep.reporterEmail}</span>
                  <span
                    className={`shrink-0 font-medium ${
                      rep.replySent ? 'text-emerald-700' : 'text-slate-500'
                    }`}
                  >
                    {rep.replySent ? 'Notified' : 'Queued'}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
