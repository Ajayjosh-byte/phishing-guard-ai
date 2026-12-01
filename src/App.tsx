import { useCallback, useEffect, useState } from 'react';
import {
  fetchAnalytics,
  fetchAuditLogs,
  fetchCampaigns,
  fetchTenants,
  fetchUsage,
} from './components/apiClient';
import { AnalyticsView } from './components/AnalyticsView';
import { CampaignWorkspace } from './components/CampaignWorkspace';
import { SettingsComplianceView } from './components/SettingsComplianceView';
import { type ActiveNav, Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { TriageQueue } from './components/TriageQueue';
import { UploadReportModal } from './components/UploadReportModal';
import type {
  AnalyticsSummary,
  AuditLog,
  CampaignWithReports,
  Tenant,
  TenantMonthlyUsage,
} from './shared/types';

export default function App() {
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [activeTenantId, setActiveTenantId] = useState<string>('');
  const [activeNav, setActiveNav] = useState<ActiveNav>('queue');
  const [selectedCampaignId, setSelectedCampaignId] = useState<string | null>(null);

  const [campaigns, setCampaigns] = useState<CampaignWithReports[]>([]);
  const [usage, setUsage] = useState<TenantMonthlyUsage | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);

  const [statusFilter, setStatusFilter] = useState<'needs_review' | 'resolved' | 'all'>(
    'needs_review'
  );
  const [verdictFilter, setVerdictFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [uploadOpen, setUploadOpen] = useState<boolean>(false);
  const [bannerNotice, setBannerNotice] = useState<string | null>(null);

  const activeTenant = tenants.find((t) => t.id === activeTenantId) ?? null;
  const selectedCampaign =
    campaigns.find((c) => c.id === selectedCampaignId) ?? null;

  useEffect(() => {
    let mounted = true;
    fetchTenants()
      .then((list) => {
        if (!mounted) return;
        setTenants(list);
        if (list.length > 0) {
          setActiveTenantId(list[0].id);
        }
      })
      .catch((err) => {
        if (!mounted) return;
        setError(err instanceof Error ? err.message : 'Failed to load workspaces.');
        setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  const refreshTenantData = useCallback(async () => {
    if (!activeTenantId) return;
    setLoading(true);
    setError(null);
    try {
      const [campaignRows, usageRes, analyticsRes, logsRes] = await Promise.all([
        fetchCampaigns(activeTenantId, {
          status: statusFilter,
          verdict: verdictFilter,
          q: searchQuery,
        }),
        fetchUsage(activeTenantId),
        fetchAnalytics(activeTenantId),
        fetchAuditLogs(activeTenantId),
      ]);
      setCampaigns(campaignRows);
      setUsage(usageRes.usage);
      setAnalytics(analyticsRes);
      setAuditLogs(logsRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load tenant data.');
    } finally {
      setLoading(false);
    }
  }, [activeTenantId, statusFilter, verdictFilter, searchQuery]);

  useEffect(() => {
    refreshTenantData();
  }, [refreshTenantData]);

  const handleSelectTenant = (nextTenantId: string) => {
    setActiveTenantId(nextTenantId);
    setSelectedCampaignId(null);
    setBannerNotice(null);
  };

  const handleNavigate = (nav: ActiveNav) => {
    setActiveNav(nav);
    setSelectedCampaignId(null);
  };

  const handleCampaignUpdated = (updated: CampaignWithReports) => {
    setCampaigns((prev) =>
      prev.map((c) => (c.id === updated.id ? updated : c))
    );
    refreshTenantData();
  };

  const handleIngested = (result: {
    campaign: CampaignWithReports;
    clusteredIntoExisting: boolean;
    quotaWarning: string | null;
  }) => {
    setActiveNav('queue');
    setStatusFilter('needs_review');
    setSelectedCampaignId(result.campaign.id);
    const msg = result.clusteredIntoExisting
      ? `Report clustered into existing campaign (${result.campaign.reporterCount} total reporters).`
      : 'New campaign parsed and added to triage queue.';
    setBannerNotice(result.quotaWarning ? `${msg} ${result.quotaWarning}` : msg);
    refreshTenantData();
  };

  const sectionLabel = selectedCampaign
    ? `Campaign Review`
    : activeNav === 'queue'
      ? 'Triage Queue'
      : activeNav === 'analytics'
        ? 'Usage & Analytics'
        : 'Tenant & Compliance';

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-slate-50 text-slate-900">
      <Sidebar
        tenants={tenants}
        activeTenant={activeTenant}
        onSelectTenant={handleSelectTenant}
        activeNav={activeNav}
        onNavigate={handleNavigate}
        usage={usage}
        needsReviewCount={analytics?.needsReviewCount ?? 0}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          tenantName={activeTenant?.name ?? 'PhishGuard AI'}
          sectionLabel={sectionLabel}
          onOpenUpload={() => setUploadOpen(true)}
        />

        <main className="flex-1 p-5 lg:p-6 max-w-[1440px] w-full mx-auto space-y-4">
          {bannerNotice && (
            <div
              role="status"
              className="bg-blue-50 border border-blue-200 rounded-md px-4 py-2.5 flex items-center justify-between gap-4 text-xs text-blue-900"
            >
              <span>{bannerNotice}</span>
              <button
                type="button"
                onClick={() => setBannerNotice(null)}
                className="font-medium text-blue-800 hover:underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {activeNav === 'queue' && selectedCampaign ? (
            <CampaignWorkspace
              tenantId={activeTenantId}
              campaign={selectedCampaign}
              onBack={() => setSelectedCampaignId(null)}
              onCampaignUpdated={handleCampaignUpdated}
            />
          ) : activeNav === 'queue' ? (
            <TriageQueue
              campaigns={campaigns}
              loading={loading}
              error={error}
              statusFilter={statusFilter}
              onStatusFilterChange={setStatusFilter}
              verdictFilter={verdictFilter}
              onVerdictFilterChange={setVerdictFilter}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
              onSelectCampaign={(id) => setSelectedCampaignId(id)}
              onOpenUpload={() => setUploadOpen(true)}
            />
          ) : activeNav === 'analytics' && activeTenant ? (
            <AnalyticsView
              tenant={activeTenant}
              usage={usage}
              analytics={analytics}
              loading={loading}
            />
          ) : activeNav === 'settings' && activeTenant ? (
            <SettingsComplianceView
              tenant={activeTenant}
              auditLogs={auditLogs}
              onTenantUpdated={(updated) => {
                setTenants((prev) =>
                  prev.map((t) => (t.id === updated.id ? updated : t))
                );
              }}
              onAuditLogsRefresh={refreshTenantData}
            />
          ) : null}
        </main>
      </div>

      {activeTenant && (
        <UploadReportModal
          open={uploadOpen}
          tenantId={activeTenant.id}
          tenantName={activeTenant.name}
          onClose={() => setUploadOpen(false)}
          onIngested={handleIngested}
        />
      )}
    </div>
  );
}
