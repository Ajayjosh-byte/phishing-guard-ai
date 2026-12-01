import { useEffect, useState } from 'react';
import { Plus, Save, Trash2 } from 'lucide-react';
import type { AuditLog, DataRegion, Tenant, VipContact } from '../shared/types';
import { purgeReporter, updateTenantSettings } from './apiClient';

interface SettingsComplianceViewProps {
  tenant: Tenant;
  auditLogs: AuditLog[];
  onTenantUpdated: (updated: Tenant) => void;
  onAuditLogsRefresh: () => void;
}

export function SettingsComplianceView({
  tenant,
  auditLogs,
  onTenantUpdated,
  onAuditLogsRefresh,
}: SettingsComplianceViewProps) {
  const [dataRegion, setDataRegion] = useState<DataRegion>(tenant.dataRegion);
  const [retentionDays, setRetentionDays] = useState<number>(tenant.retentionDays);
  const [ownedDomainsText, setOwnedDomainsText] = useState<string>(
    tenant.ownedDomains.join(', ')
  );
  const [simHeadersText, setSimHeadersText] = useState<string>(
    tenant.simHeaders.join(', ')
  );
  const [vipWatchlist, setVipWatchlist] = useState<VipContact[]>(tenant.vipWatchlist);
  const [newVipName, setNewVipName] = useState('');
  const [newVipTitle, setNewVipTitle] = useState('');
  const [newVipEmail, setNewVipEmail] = useState('');

  const [teamName, setTeamName] = useState(tenant.replyBranding.teamName);
  const [replyFromAddress, setReplyFromAddress] = useState(
    tenant.replyBranding.replyFromAddress
  );
  const [footer, setFooter] = useState(tenant.replyBranding.footer);

  const [m365Enabled, setM365Enabled] = useState(tenant.connectors.m365Enabled);
  const [m365Mailbox, setM365Mailbox] = useState(tenant.connectors.m365SharedMailbox);
  const [googleEnabled, setGoogleEnabled] = useState(tenant.connectors.googleEnabled);
  const [googleAddress, setGoogleAddress] = useState(
    tenant.connectors.googleReportingAddress
  );

  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const [purgeEmail, setPurgeEmail] = useState('');
  const [purging, setPurging] = useState(false);
  const [purgeMessage, setPurgeMessage] = useState<string | null>(null);

  useEffect(() => {
    setDataRegion(tenant.dataRegion);
    setRetentionDays(tenant.retentionDays);
    setOwnedDomainsText(tenant.ownedDomains.join(', '));
    setSimHeadersText(tenant.simHeaders.join(', '));
    setVipWatchlist(tenant.vipWatchlist);
    setTeamName(tenant.replyBranding.teamName);
    setReplyFromAddress(tenant.replyBranding.replyFromAddress);
    setFooter(tenant.replyBranding.footer);
    setM365Enabled(tenant.connectors.m365Enabled);
    setM365Mailbox(tenant.connectors.m365SharedMailbox);
    setGoogleEnabled(tenant.connectors.googleEnabled);
    setGoogleAddress(tenant.connectors.googleReportingAddress);
    setSaveMessage(null);
    setSaveError(null);
    setPurgeMessage(null);
  }, [tenant.id]);

  const handleAddVip = () => {
    if (!newVipName.trim() || !newVipEmail.trim()) return;
    setVipWatchlist((prev) => [
      ...prev,
      {
        name: newVipName.trim(),
        title: newVipTitle.trim() || 'Executive',
        email: newVipEmail.trim().toLowerCase(),
      },
    ]);
    setNewVipName('');
    setNewVipTitle('');
    setNewVipEmail('');
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveMessage(null);
    setSaveError(null);
    try {
      const updated = await updateTenantSettings(tenant.id, {
        dataRegion,
        retentionDays,
        ownedDomains: ownedDomainsText
          .split(',')
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean),
        simHeaders: simHeadersText
          .split(',')
          .map((h) => h.trim())
          .filter(Boolean),
        vipWatchlist,
        replyBranding: {
          teamName,
          replyFromAddress,
          footer,
        },
        connectors: {
          m365Enabled,
          m365SharedMailbox: m365Mailbox,
          googleEnabled,
          googleReportingAddress: googleAddress,
        },
      });
      onTenantUpdated(updated);
      onAuditLogsRefresh();
      setSaveMessage('Workspace security and compliance settings saved.');
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const handlePurge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!purgeEmail.trim()) return;
    setPurging(true);
    setPurgeMessage(null);
    try {
      const res = await purgeReporter(tenant.id, purgeEmail.trim());
      setPurgeMessage(
        `Erased PII across ${res.purgedCount} report record(s) and logged GDPR/NDPA audit entry.`
      );
      setPurgeEmail('');
      onAuditLogsRefresh();
    } catch (err) {
      setPurgeMessage(err instanceof Error ? err.message : 'Failed to purge reporter data.');
    } finally {
      setPurging(false);
    }
  };

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleSave}
        className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200"
      >
        <div className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Tenant Security, Connectors & Residency Configuration
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Changes apply exclusively to {tenant.name} ({tenant.slug})
            </p>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap self-start sm:self-auto"
          >
            <Save className="w-4 h-4" aria-hidden="true" />
            <span>{saving ? 'Saving...' : 'Save Workspace Settings'}</span>
          </button>
        </div>

        {(saveMessage || saveError) && (
          <div className="px-5 py-3 bg-slate-50">
            {saveMessage && (
              <p role="status" className="text-xs font-medium text-emerald-700">
                {saveMessage}
              </p>
            )}
            {saveError && (
              <p role="alert" className="text-xs font-medium text-red-700">
                {saveError}
              </p>
            )}
          </div>
        )}

        <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <label
              htmlFor="data-region-select"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              AI & Storage Data Residency Region
            </label>
            <select
              id="data-region-select"
              value={dataRegion}
              onChange={(e) => setDataRegion(e.target.value as DataRegion)}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="eu">EU (europe-west1 · GDPR & NDPA DPA)</option>
              <option value="us">US (us-central1 · US Enterprise)</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="retention-days-input"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Raw Email Auto-Purge Retention (Days)
            </label>
            <input
              id="retention-days-input"
              type="number"
              min={7}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div>
            <label
              htmlFor="owned-domains-input"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Owned Organization Domains (Typosquatting Baseline)
            </label>
            <input
              id="owned-domains-input"
              type="text"
              value={ownedDomainsText}
              onChange={(e) => setOwnedDomainsText(e.target.value)}
              placeholder="company.com, company.ng"
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div>
            <label
              htmlFor="sim-headers-input"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Authorized Phishing Simulation Headers
            </label>
            <input
              id="sim-headers-input"
              type="text"
              value={simHeadersText}
              onChange={(e) => setSimHeadersText(e.target.value)}
              placeholder="X-PHISHTEST, X-KnowBe4-Campaign"
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
        </div>

        {/* Least-Privilege Mail Connectors */}
        <div className="p-5 space-y-4">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Least-Privilege Shared Reporting Mailbox Connectors
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div className="space-y-2">
              <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800">
                <input
                  type="checkbox"
                  checked={m365Enabled}
                  onChange={(e) => setM365Enabled(e.target.checked)}
                  className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span>Microsoft 365 (Scoped Shared Mailbox Graph API)</span>
              </label>
              <input
                type="email"
                aria-label="Microsoft 365 Shared Reporting Mailbox"
                value={m365Mailbox}
                onChange={(e) => setM365Mailbox(e.target.value)}
                placeholder="phishing@organization.com"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div className="space-y-2">
              <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800">
                <input
                  type="checkbox"
                  checked={googleEnabled}
                  onChange={(e) => setGoogleEnabled(e.target.checked)}
                  className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span>Google Workspace (Scoped Reporting Group / Mailbox)</span>
              </label>
              <input
                type="email"
                aria-label="Google Workspace Reporting Mailbox"
                value={googleAddress}
                onChange={(e) => setGoogleAddress(e.target.value)}
                placeholder="reportphish@organization.com"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
          </div>
        </div>

        {/* VIP Executive Watchlist */}
        <div className="p-5 space-y-3">
          <h3 className="font-display text-sm font-semibold text-slate-900">
            VIP Executive Watchlist (BEC Display-Name Spoof Detection)
          </h3>
          <ul className="divide-y divide-slate-200 text-sm">
            {vipWatchlist.map((vip, idx) => (
              <li key={idx} className="py-2 flex items-center justify-between gap-4">
                <div>
                  <span className="font-medium text-slate-900">{vip.name}</span>
                  <span className="text-slate-400 mx-1.5" aria-hidden="true">·</span>
                  <span className="text-slate-600">{vip.title}</span>
                  <span className="text-slate-400 mx-1.5" aria-hidden="true">·</span>
                  <span className="font-mono text-xs text-slate-500">{vip.email}</span>
                </div>
                <button
                  type="button"
                  aria-label={`Remove VIP ${vip.name}`}
                  onClick={() =>
                    setVipWatchlist((prev) => prev.filter((_, i) => i !== idx))
                  }
                  className="p-1.5 text-slate-500 hover:text-red-700 rounded"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </li>
            ))}
          </ul>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 pt-2">
            <input
              type="text"
              aria-label="VIP Full Name"
              placeholder="VIP Name"
              value={newVipName}
              onChange={(e) => setNewVipName(e.target.value)}
              className="rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
            />
            <input
              type="text"
              aria-label="VIP Title"
              placeholder="Title (e.g. CFO)"
              value={newVipTitle}
              onChange={(e) => setNewVipTitle(e.target.value)}
              className="rounded-md border border-slate-300 px-2.5 py-1.5 text-sm"
            />
            <input
              type="email"
              aria-label="VIP Official Email"
              placeholder="official@company.com"
              value={newVipEmail}
              onChange={(e) => setNewVipEmail(e.target.value)}
              className="rounded-md border border-slate-300 px-2.5 py-1.5 text-sm font-mono"
            />
            <button
              type="button"
              onClick={handleAddVip}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-slate-50 text-sm font-medium text-slate-800 hover:bg-slate-100"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              <span>Add VIP</span>
            </button>
          </div>
        </div>

        {/* Reply Branding */}
        <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label
              htmlFor="reply-team-name"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Reply Signature Team Name
            </label>
            <input
              id="reply-team-name"
              type="text"
              value={teamName}
              onChange={(e) => setTeamName(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label
              htmlFor="reply-from-address"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Reply-From Internal Mailbox
            </label>
            <input
              id="reply-from-address"
              type="email"
              value={replyFromAddress}
              onChange={(e) => setReplyFromAddress(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono"
            />
          </div>
          <div className="md:col-span-2">
            <label
              htmlFor="reply-footer"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Compliance Reply Footer
            </label>
            <input
              id="reply-footer"
              type="text"
              value={footer}
              onChange={(e) => setFooter(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        </div>
      </form>

      {/* GDPR / NDPA Data Subject Erasure */}
      <section
        aria-label="GDPR and NDPA Data Subject Erasure"
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-3"
      >
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">
            GDPR / Nigeria NDPA Data Subject Erasure
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Permanently scrub an employee's email identity from historical report logs while
            preserving anonymized threat metrics.
          </p>
        </div>

        <form onSubmit={handlePurge} className="flex flex-col sm:flex-row gap-3">
          <input
            type="email"
            required
            aria-label="Reporter Email to Purge"
            value={purgeEmail}
            onChange={(e) => setPurgeEmail(e.target.value)}
            placeholder="reporter@organization.com"
            className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
          <button
            type="submit"
            disabled={purging}
            className="px-4 py-2 rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
          >
            {purging ? 'Purging...' : 'Purge Reporter Data'}
          </button>
        </form>
        {purgeMessage && (
          <p role="status" className="text-xs font-medium text-emerald-700">
            {purgeMessage}
          </p>
        )}
      </section>

      {/* Immutable Audit Logs */}
      <section
        aria-label="Compliance Audit Logs"
        className="bg-white border border-slate-200 rounded-lg overflow-hidden"
      >
        <div className="p-5 border-b border-slate-200">
          <h2 className="font-display text-base font-semibold text-slate-900">
            Immutable Compliance Audit Trail
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600">
                <th className="py-2.5 px-5">Timestamp (UTC)</th>
                <th className="py-2.5 px-5">Actor</th>
                <th className="py-2.5 px-5">Action</th>
                <th className="py-2.5 px-5">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2.5 px-5 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                    {new Date(log.createdAt).toISOString().replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="py-2.5 px-5 text-slate-900 font-medium">{log.actor}</td>
                  <td className="py-2.5 px-5 font-mono text-slate-800">{log.action}</td>
                  <td className="py-2.5 px-5 font-mono text-slate-500">
                    {JSON.stringify(log.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
