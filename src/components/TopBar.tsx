import { Upload } from 'lucide-react';

interface TopBarProps {
  tenantName: string;
  sectionLabel: string;
  onOpenUpload: () => void;
}

export function TopBar({ tenantName, sectionLabel, onOpenUpload }: TopBarProps) {
  return (
    <header className="bg-white border-b border-slate-200 px-6 py-3.5 flex items-center justify-between gap-8">
      <div className="flex items-center gap-2 text-sm min-w-0">
        <span className="text-slate-500 truncate">{tenantName}</span>
        <span className="text-slate-300" aria-hidden="true">/</span>
        <h1 className="font-display text-sm font-semibold text-slate-900 truncate">
          {sectionLabel}
        </h1>
      </div>

      <div className="flex items-center shrink-0">
        <button
          type="button"
          onClick={onOpenUpload}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 transition-colors whitespace-nowrap shrink-0 min-h-[40px]"
        >
          <Upload className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>Upload .eml Report</span>
        </button>
      </div>
    </header>
  );
}
