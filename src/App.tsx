import { useEffect, useMemo, useState } from 'react';
import {
  Shield,
  ScanSearch,
  FileText,
  Archive,
  Menu,
  X,
  Plus,
} from 'lucide-react';
import type { ScanRecord } from './types/malware';
import { ScannerWorkspace } from './components/ScannerWorkspace';
import { ReportDetail } from './components/ReportDetail';
import { QuarantineHistory } from './components/QuarantineHistory';

type ActiveView = 'scanner' | 'report' | 'quarantine';

const STORAGE_KEY = 'gardasiber_scan_history_v1';

export default function App() {
  const [records, setRecords] = useState<ScanRecord[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  });

  const [activeView, setActiveView] = useState<ActiveView>('scanner');
  const [selectedRecordId, setSelectedRecordId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(records.slice(0, 20)));
    } catch {
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(records.slice(0, 5)));
      } catch {
        // ignore storage quota overflow
      }
    }
  }, [records]);

  const activeRecord = useMemo(
    () => records.find((r) => r.id === selectedRecordId) ?? records[0] ?? null,
    [records, selectedRecordId]
  );

  const stats = useMemo(() => {
    const total = records.length;
    const threats = records.filter(
      (r) => r.verdict === 'malicious' || r.verdict === 'suspicious'
    ).length;
    const quarantined = records.filter((r) => r.quarantined).length;
    return { total, threats, quarantined };
  }, [records]);

  const handleScanComplete = (record: ScanRecord) => {
    setRecords((prev) => [record, ...prev]);
    setSelectedRecordId(record.id);
    setActiveView('report');
  };

  const handleToggleQuarantine = (id: string) => {
    setRecords((prev) =>
      prev.map((rec) =>
        rec.id === id ? { ...rec, quarantined: !rec.quarantined } : rec
      )
    );
  };

  const handleDeleteRecord = (id: string) => {
    setRecords((prev) => prev.filter((rec) => rec.id !== id));
    if (selectedRecordId === id) {
      setSelectedRecordId(null);
      setActiveView('quarantine');
    }
  };

  const handleClearAll = () => {
    setRecords([]);
    setSelectedRecordId(null);
    setActiveView('scanner');
  };

  const breadcrumbLabel =
    activeView === 'scanner'
      ? 'Konsol Keamanan / Pemindai Baru'
      : activeView === 'report'
      ? `Konsol Keamanan / Laporan / ${activeRecord?.targetName ?? 'Detail'}`
      : 'Konsol Keamanan / Karantina & Riwayat';

  const navItems: {
    id: ActiveView;
    label: string;
    icon: typeof ScanSearch;
    disabled?: boolean;
  }[] = [
    { id: 'scanner', label: 'Pemindai Ancaman', icon: ScanSearch },
    {
      id: 'report',
      label: 'Laporan Aktif',
      icon: FileText,
      disabled: !activeRecord,
    },
    { id: 'quarantine', label: 'Karantina & Riwayat', icon: Archive },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Navigation (256px) */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-200 px-5">
          <button
            type="button"
            onClick={() => {
              setActiveView('scanner');
              setMobileMenuOpen(false);
            }}
            className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0"
          >
            <Shield className="h-5 w-5 text-blue-700 shrink-0" aria-hidden="true" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900">
              GardaSiber AI
            </span>
          </button>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 lg:hidden"
            aria-label="Tutup menu"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Navigasi Utama">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                disabled={item.disabled}
                onClick={() => {
                  setActiveView(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-slate-100 font-semibold text-slate-900'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                } disabled:cursor-not-allowed disabled:opacity-40`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Real Computed Session Summary (No fake numbers) */}
        <div className="border-t border-slate-200 p-4 space-y-3">
          <p className="text-xs font-semibold text-slate-700">Ringkasan Lokal</p>
          <dl className="space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <dt className="text-slate-500">Total Pemindaian</dt>
              <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                {stats.total}
              </dd>
            </div>
            <div className="flex items-center justify-between">
              <dt className="text-slate-500">Ancaman Ditemukan</dt>
              <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                {stats.threats}
              </dd>
            </div>
            <div className="flex items-center justify-between">
              <dt className="text-slate-500">Dalam Karantina</dt>
              <dd className="font-mono font-semibold text-slate-900 tabular-nums">
                {stats.quarantined}
              </dd>
            </div>
          </dl>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-8 border-b border-slate-200 bg-white/95 px-4 backdrop-blur-xs sm:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md p-2 text-slate-600 hover:bg-slate-100 lg:hidden"
              aria-label="Buka navigasi"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <p className="truncate text-xs font-medium text-slate-500">{breadcrumbLabel}</p>
          </div>

          <button
            type="button"
            onClick={() => setActiveView('scanner')}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            Pindai Baru
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-8 sm:py-8">
          {activeView === 'scanner' && (
            <ScannerWorkspace onScanComplete={handleScanComplete} />
          )}

          {activeView === 'report' && activeRecord && (
            <ReportDetail
              record={activeRecord}
              onBackToScanner={() => setActiveView('scanner')}
              onToggleQuarantine={handleToggleQuarantine}
            />
          )}

          {activeView === 'quarantine' && (
            <QuarantineHistory
              records={records}
              onSelectRecord={(rec) => {
                setSelectedRecordId(rec.id);
                setActiveView('report');
              }}
              onToggleQuarantine={handleToggleQuarantine}
              onDeleteRecord={handleDeleteRecord}
              onClearAll={handleClearAll}
              onGoToScanner={() => setActiveView('scanner')}
            />
          )}
        </main>
      </div>
    </div>
  );
}
