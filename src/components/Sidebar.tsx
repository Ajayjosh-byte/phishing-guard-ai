import { BarChart3, Inbox, Shield, ShieldCheck } from 'lucide-react';
import type { Tenant, TenantMonthlyUsage } from '../shared/types';

export type ActiveNav = 'queue' | 'analytics' | 'settings';

interface SidebarProps {
  tenants: Tenant[];
  activeTenant: Tenant | null;
  onSelectTenant: (tenantId: string) => void;
  activeNav: ActiveNav;
  onNavigate: (nav: ActiveNav) => void;
  usage: TenantMonthlyUsage | null;
  needsReviewCount: number;
}

export function Sidebar({
  tenants,
  activeTenant,
  onSelectTenant,
  activeNav,
  onNavigate,
  usage,
  needsReviewCount,
}: SidebarProps) {
  const used = usage?.reportsIngested ?? 0;
  const limit = activeTenant?.monthlyReportLimit ?? 500;
  const pct = Math.min(100, Math.round((used / limit) * 100));

  const navItems: { id: ActiveNav; label: string; icon: typeof Inbox; count?: number }[] = [
    { id: 'queue', label: 'Triage Queue', icon: Inbox, count: needsReviewCount },
    { id: 'analytics', label: 'Usage & Analytics', icon: BarChart3 },
    { id: 'settings', label: 'Tenant & Compliance', icon: ShieldCheck },
  ];

  return (
    <aside className="w-full lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between overflow-y-auto">
      <div>
        <div className="px-5 py-4 border-b border-slate-200 flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-blue-700 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            PhishGuard AI
          </span>
        </div>

        <div className="p-4 border-b border-slate-200">
          <label
            htmlFor="tenant-workspace-select"
            className="block text-xs font-medium text-slate-500 mb-1.5"
          >
            Organization Workspace
          </label>
          <select
            id="tenant-workspace-select"
            value={activeTenant?.id ?? ''}
            onChange={(e) => onSelectTenant(e.target.value)}
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-sm font-medium text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            {tenants.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
          {activeTenant && (
            <div className="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
              <span>{activeTenant.dataRegion.toUpperCase()} Region</span>
              <span aria-hidden="true">·</span>
              <span className="capitalize">{activeTenant.planTier} Tier</span>
            </div>
          )}
        </div>

        <nav aria-label="Primary navigation" className="p-3 flex lg:flex-col gap-1 overflow-x-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap shrink-0 min-h-[40px] ${
                  isActive
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </span>
                {typeof item.count === 'number' && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      isActive ? 'text-slate-200' : 'text-slate-500'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="hidden lg:block p-4 border-t border-slate-200">
        <div className="flex items-center justify-between text-xs text-slate-600 mb-1.5">
          <span className="font-medium">Monthly Report Volume</span>
          <span className="font-mono tabular-nums text-slate-900">
            {used.toLocaleString()} / {limit.toLocaleString()}
          </span>
        </div>
        <div className="h-1.5 w-full bg-slate-200 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all ${
              pct >= 90 ? 'bg-amber-600' : 'bg-blue-700'
            }`}
            style={{ width: `${pct}%` }}
          />
        </div>
        <div className="mt-2 flex items-center justify-between text-xs text-slate-500">
          <span>Retention: {activeTenant?.retentionDays ?? 90}d</span>
          <span className="font-mono tabular-nums">{pct}%</span>
        </div>
      </div>
    </aside>
  );
}
