import {
  AlertTriangle,
  CheckCircle2,
  MailWarning,
  Search,
  ShieldAlert,
  Target,
} from 'lucide-react';
import type { CampaignWithReports, Verdict } from '../shared/types';

interface TriageQueueProps {
  campaigns: CampaignWithReports[];
  loading: boolean;
  error: string | null;
  statusFilter: 'needs_review' | 'resolved' | 'all';
  onStatusFilterChange: (s: 'needs_review' | 'resolved' | 'all') => void;
  verdictFilter: string;
  onVerdictFilterChange: (v: string) => void;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  onSelectCampaign: (campaignId: string) => void;
  onOpenUpload: () => void;
}

export function VerdictIndicator({ verdict }: { verdict: Verdict | null }) {
  if (!verdict) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500">
        <MailWarning className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>Pending AI</span>
      </span>
    );
  }

  switch (verdict) {
    case 'phishing':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Phishing</span>
        </span>
      );
    case 'suspicious':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Suspicious</span>
        </span>
      );
    case 'spam':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
          <MailWarning className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Spam</span>
        </span>
      );
    case 'benign':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Benign</span>
        </span>
      );
    case 'simulation':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-700">
          <Target className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Simulation</span>
        </span>
      );
  }
}

function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.max(1, Math.floor(diffMs / 60000));
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export function TriageQueue({
  campaigns,
  loading,
  error,
  statusFilter,
  onStatusFilterChange,
  verdictFilter,
  onVerdictFilterChange,
  searchQuery,
  onSearchQueryChange,
  onSelectCampaign,
  onOpenUpload,
}: TriageQueueProps) {
  return (
    <div className="space-y-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Campaign queue status"
          className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-md self-start"
        >
          {(
            [
              { id: 'needs_review', label: 'Needs Review' },
              { id: 'resolved', label: 'Resolved' },
              { id: 'all', label: 'All Campaigns' },
            ] as const
          ).map((tab) => {
            const active = statusFilter === tab.id;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={active}
                onClick={() => onStatusFilterChange(tab.id)}
                className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap shrink-0 min-h-[32px] ${
                  active
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
          <div className="relative">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search campaigns by subject or domain"
              placeholder="Search subject or domain..."
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              className="w-full sm:w-64 pl-9 pr-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <select
            aria-label="Filter by verdict"
            value={verdictFilter}
            onChange={(e) => onVerdictFilterChange(e.target.value)}
            className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            <option value="all">All Verdicts</option>
            <option value="phishing">Phishing</option>
            <option value="suspicious">Suspicious</option>
            <option value="spam">Spam</option>
            <option value="benign">Benign</option>
            <option value="simulation">Simulation</option>
          </select>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 rounded-md px-4 py-3 text-sm text-red-800"
        >
          {error}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {loading ? (
          <div className="divide-y divide-slate-200">
            {[1, 2, 3, 4].map((row) => (
              <div key={row} className="px-4 py-4 flex items-center justify-between gap-4">
                <div className="h-4 w-16 bg-slate-200 rounded animate-pulse" />
                <div className="h-4 w-72 bg-slate-200 rounded animate-pulse" />
                <div className="h-4 w-24 bg-slate-200 rounded animate-pulse" />
              </div>
            ))}
          </div>
        ) : campaigns.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <h2 className="font-display text-base font-semibold text-slate-900">
              No matching phishing campaigns
            </h2>
            <p className="mt-1.5 text-sm text-slate-500 max-w-md mx-auto">
              Reported emails from Microsoft 365, Google Workspace, or manual .eml uploads will be
              clustered here for human-in-the-loop review.
            </p>
            <button
              type="button"
              onClick={onOpenUpload}
              className="mt-5 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition-colors"
            >
              Upload .eml Report
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-4 text-right w-20">Risk</th>
                  <th className="py-2.5 px-4 w-32">Verdict</th>
                  <th className="py-2.5 px-4">Campaign Subject & Sender</th>
                  <th className="py-2.5 px-4 w-44">Auth Signals</th>
                  <th className="py-2.5 px-4 text-right w-28">Reporters</th>
                  <th className="py-2.5 px-4 text-right w-24">Reported</th>
                  <th className="py-2.5 px-4 text-right w-28">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {campaigns.map((c) => {
                  const displayVerdict = c.finalVerdict ?? c.aiVerdict;
                  const scoreColor =
                    c.riskScore >= 75
                      ? 'text-red-700'
                      : c.riskScore >= 35
                        ? 'text-amber-700'
                        : 'text-emerald-700';

                  return (
                    <tr
                      key={c.id}
                      className="hover:bg-slate-50/90 transition-colors"
                    >
                      <td className={`py-3 px-4 text-right font-mono font-semibold tabular-nums ${scoreColor}`}>
                        {c.riskScore}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <VerdictIndicator verdict={displayVerdict} />
                      </td>
                      <td className="py-3 px-4 min-w-[260px]">
                        <div className="font-medium text-slate-900 line-clamp-1">
                          {c.subject}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-500 flex items-center gap-1.5 font-mono">
                          <span className="truncate max-w-[240px]">{c.senderEmail}</span>
                          {c.technicalSignals.vipSpoofDetected && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-sans font-medium text-red-700">
                                VIP Spoof
                              </span>
                            </>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                        SPF:{c.technicalSignals.spfStatus} · DKIM:{c.technicalSignals.dkimStatus} · DMARC:
                        {c.technicalSignals.dmarcAligned ? 'aligned' : 'fail'}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900 whitespace-nowrap">
                        {c.reporterCount} {c.reporterCount === 1 ? 'report' : 'reports'}
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-500 whitespace-nowrap">
                        {formatRelativeTime(c.createdAt)}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onSelectCampaign(c.id)}
                          aria-label={`Review campaign ${c.subject}`}
                          className="px-3 py-1.5 rounded border border-slate-300 bg-white text-xs font-medium text-slate-800 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 transition-colors"
                        >
                          {c.status === 'resolved' ? 'Inspect' : 'Review'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
