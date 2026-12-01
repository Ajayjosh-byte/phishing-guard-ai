import type { AnalyticsSummary, Tenant, TenantMonthlyUsage, Verdict } from '../shared/types';

interface AnalyticsViewProps {
  tenant: Tenant;
  usage: TenantMonthlyUsage | null;
  analytics: AnalyticsSummary | null;
  loading: boolean;
}

const VERDICT_META: { key: Verdict; label: string; barColor: string }[] = [
  { key: 'phishing', label: 'Confirmed Phishing', barColor: 'bg-red-600' },
  { key: 'suspicious', label: 'Suspicious', barColor: 'bg-amber-600' },
  { key: 'spam', label: 'Spam / Unwanted', barColor: 'bg-slate-500' },
  { key: 'benign', label: 'Legitimate / Safe', barColor: 'bg-emerald-600' },
  { key: 'simulation', label: 'Phishing Simulation', barColor: 'bg-blue-600' },
];

export function AnalyticsView({
  tenant,
  usage,
  analytics,
  loading,
}: AnalyticsViewProps) {
  if (loading || !analytics || !usage) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="h-5 w-48 bg-slate-200 rounded animate-pulse mb-4" />
        <div className="h-24 bg-slate-100 rounded animate-pulse" />
      </div>
    );
  }

  const limit = tenant.monthlyReportLimit;
  const softLimit = Math.round(limit * 1.2);
  const pct = Math.min(100, Math.round((usage.reportsIngested / limit) * 100));
  const maxVerdictCount = Math.max(
    1,
    ...Object.values(analytics.verdictBreakdown)
  );

  return (
    <div className="space-y-6">
      {/* 4-Column KPI Strip */}
      <section
        aria-label="Key Security Metrics"
        className="bg-white border border-slate-200 rounded-lg grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200"
      >
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Total Reports Clustered</div>
          <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {analytics.totalReports}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            Across {analytics.totalCampaigns} campaigns
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Deduplication Savings</div>
          <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-blue-700">
            {analytics.deduplicationSavingsPct}%
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Fewer manual analyst reviews
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Mean Time to Triage</div>
          <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {analytics.meanTimeToTriageMinutes}m
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Resolved cases average
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">AI Override Rate</div>
          <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {analytics.aiOverrideRatePct}%
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Human-in-the-loop corrections
          </div>
        </div>
      </section>

      {/* Monthly Volume Metering */}
      <section
        aria-label="Monthly Report Volume Quota"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-3"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Monthly Report Volume & Metering ({usage.billingMonth})
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Plan: <span className="capitalize font-medium">{tenant.planTier}</span> · Soft grace
              ceiling up to {softLimit.toLocaleString()} reports/mo so security submissions are never
              dropped
            </p>
          </div>
          <div className="font-mono text-sm font-semibold tabular-nums text-slate-900">
            {usage.reportsIngested.toLocaleString()} / {limit.toLocaleString()} reports ({pct}%)
          </div>
        </div>

        <div className="h-2.5 w-full bg-slate-100 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all ${
              pct >= 90 ? 'bg-amber-600' : 'bg-blue-700'
            }`}
            style={{ width: `${pct}%` }}
          />
        </div>

        <div className="pt-1 flex flex-wrap items-center gap-6 text-xs text-slate-600 font-mono tabular-nums">
          <span>Campaigns AI-Triaged: {usage.campaignsTriaged.toLocaleString()}</span>
          <span>Gemini Tokens Consumed: {usage.aiTokensUsed.toLocaleString()}</span>
          <span>Residency: {tenant.dataRegion.toUpperCase()}</span>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Verdict Distribution */}
        <section
          aria-label="Campaign Verdict Distribution"
          className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
        >
          <h2 className="font-display text-base font-semibold text-slate-900">
            Verdict Distribution
          </h2>
          <div className="space-y-3">
            {VERDICT_META.map((item) => {
              const count = analytics.verdictBreakdown[item.key] ?? 0;
              const widthPct = Math.round((count / maxVerdictCount) * 100);
              return (
                <div key={item.key} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-700">{item.label}</span>
                    <span className="font-mono tabular-nums text-slate-900">{count}</span>
                  </div>
                  <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
                    <div
                      className={`h-full ${item.barColor}`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Top Vigilant Reporters */}
        <section
          aria-label="Top Reporting Employees"
          className="bg-white border border-slate-200 rounded-lg overflow-hidden"
        >
          <div className="p-5 border-b border-slate-200">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Top Vigilant Reporters
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Employees actively forwarding suspicious messages
            </p>
          </div>
          {analytics.topReporters.length === 0 ? (
            <div className="p-5 text-sm text-slate-500">No active reporter records yet.</div>
          ) : (
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-5">Reporter Email</th>
                  <th className="py-2.5 px-5 text-right">Submissions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {analytics.topReporters.map((rep) => (
                  <tr key={rep.email}>
                    <td className="py-2.5 px-5 font-mono text-xs text-slate-800">
                      {rep.email}
                    </td>
                    <td className="py-2.5 px-5 text-right font-mono tabular-nums font-medium text-slate-900">
                      {rep.count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>
    </div>
  );
}
