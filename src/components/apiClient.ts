import type {
  AnalyticsSummary,
  AuditLog,
  CampaignWithReports,
  Report,
  Tenant,
  TenantMonthlyUsage,
  Verdict,
} from '../shared/types';

async function apiFetch<T>(
  url: string,
  tenantId?: string,
  options?: RequestInit
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options?.headers as Record<string, string> | undefined),
  };
  if (tenantId) {
    headers['X-Tenant-ID'] = tenantId;
  }

  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data as T;
}

export async function fetchTenants(): Promise<Tenant[]> {
  const data = await apiFetch<{ tenants: Tenant[] }>('/api/v1/tenants');
  return data.tenants;
}

export async function updateTenantSettings(
  tenantId: string,
  patch: Partial<Tenant>
): Promise<Tenant> {
  const data = await apiFetch<{ tenant: Tenant }>('/api/v1/tenants/me', tenantId, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
  return data.tenant;
}

export async function fetchCampaigns(
  tenantId: string,
  filters?: { status?: string; verdict?: string; q?: string }
): Promise<CampaignWithReports[]> {
  const params = new URLSearchParams();
  if (filters?.status) params.set('status', filters.status);
  if (filters?.verdict) params.set('verdict', filters.verdict);
  if (filters?.q) params.set('q', filters.q);
  const qs = params.toString();
  const data = await apiFetch<{ campaigns: CampaignWithReports[] }>(
    `/api/v1/campaigns${qs ? `?${qs}` : ''}`,
    tenantId
  );
  return data.campaigns;
}

export async function fetchCampaignById(
  tenantId: string,
  campaignId: string
): Promise<CampaignWithReports> {
  const data = await apiFetch<{ campaign: CampaignWithReports }>(
    `/api/v1/campaigns/${campaignId}`,
    tenantId
  );
  return data.campaign;
}

export async function approveCampaign(
  tenantId: string,
  campaignId: string,
  payload: {
    finalVerdict: Verdict;
    replySubject: string;
    replyBody: string;
    analystName: string;
  }
): Promise<CampaignWithReports> {
  const data = await apiFetch<{ campaign: CampaignWithReports }>(
    `/api/v1/campaigns/${campaignId}/approve`,
    tenantId,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    }
  );
  return data.campaign;
}

export async function retriageCampaign(
  tenantId: string,
  campaignId: string
): Promise<CampaignWithReports> {
  const data = await apiFetch<{ campaign: CampaignWithReports }>(
    `/api/v1/campaigns/${campaignId}/retriage`,
    tenantId,
    {
      method: 'POST',
    }
  );
  return data.campaign;
}

export async function ingestReportUpload(
  tenantId: string,
  payload: { reporterEmail: string; rawEml: string }
): Promise<{
  report: Report;
  campaign: CampaignWithReports;
  clusteredIntoExisting: boolean;
  usage: TenantMonthlyUsage;
  quotaWarning: string | null;
}> {
  return apiFetch('/api/v1/ingest/upload', tenantId, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchUsage(tenantId: string): Promise<{
  usage: TenantMonthlyUsage;
  monthlyReportLimit: number;
  planTier: string;
  softGraceLimit: number;
  deduplicationSavingsPct: number;
}> {
  return apiFetch('/api/v1/usage', tenantId);
}

export async function fetchAnalytics(tenantId: string): Promise<AnalyticsSummary> {
  const data = await apiFetch<{ analytics: AnalyticsSummary }>(
    '/api/v1/analytics',
    tenantId
  );
  return data.analytics;
}

export async function fetchAuditLogs(tenantId: string): Promise<AuditLog[]> {
  const data = await apiFetch<{ logs: AuditLog[] }>('/api/v1/audit-logs', tenantId);
  return data.logs;
}

export async function purgeReporter(
  tenantId: string,
  reporterEmail: string
): Promise<{ purgedCount: number }> {
  return apiFetch('/api/v1/compliance/purge-reporter', tenantId, {
    method: 'POST',
    body: JSON.stringify({ reporterEmail }),
  });
}
