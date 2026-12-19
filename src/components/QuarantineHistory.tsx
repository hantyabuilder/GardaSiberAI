import React, { useMemo, useState } from 'react';
import {
  Search,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Trash2,
  Lock,
  Unlock,
  ExternalLink,
} from 'lucide-react';
import type { ScanRecord } from '../types/malware';
import { formatBytes, formatDateID, getModeLabel, getVerdictLabel } from '../utils/formatters';

interface QuarantineHistoryProps {
  records: ScanRecord[];
  onSelectRecord: (record: ScanRecord) => void;
  onToggleQuarantine: (id: string) => void;
  onDeleteRecord: (id: string) => void;
  onClearAll: () => void;
  onGoToScanner: () => void;
}

type FilterOption = 'all' | 'malicious' | 'suspicious' | 'clean' | 'quarantined';

export const QuarantineHistory: React.FC<QuarantineHistoryProps> = ({
  records,
  onSelectRecord,
  onToggleQuarantine,
  onDeleteRecord,
  onClearAll,
  onGoToScanner,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [filter, setFilter] = useState<FilterOption>('all');

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      if (filter === 'quarantined' && !rec.quarantined) return false;
      if (filter === 'malicious' && rec.verdict !== 'malicious') return false;
      if (filter === 'suspicious' && rec.verdict !== 'suspicious') return false;
      if (filter === 'clean' && rec.verdict !== 'clean') return false;

      if (!q) return true;
      return (
        rec.targetName.toLowerCase().includes(q) ||
        rec.staticAnalysis.sha256.toLowerCase().includes(q) ||
        (rec.aiReport?.threatFamily ?? '').toLowerCase().includes(q)
      );
    });
  }, [records, searchQuery, filter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Karantina &amp; Riwayat Pemindaian
          </h1>
          <p className="text-sm text-slate-600">
            Daftar seluruh objek yang telah diperiksa, lengkap dengan status karantina dan laporan forensik tersimpan.
          </p>
        </div>

        {records.length > 0 && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Bersihkan Riwayat
          </button>
        )}
      </div>

      {/* Filter Bar & Live Search */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="relative flex-1 max-w-md">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Cari nama berkas, URL, SHA-256, atau keluarga ancaman..."
            className="w-full rounded-lg border border-slate-200 bg-white py-2 pl-9 pr-3.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1">
          {(
            [
              ['all', 'Semua'],
              ['quarantined', 'Karantina'],
              ['malicious', 'Berbahaya'],
              ['suspicious', 'Mencurigakan'],
              ['clean', 'Bersih'],
            ] as [FilterOption, string][]
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                filter === key
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {records.length === 0 ? (
        <section className="rounded-xl border border-slate-200 bg-white px-6 py-16 text-center">
          <p className="text-base font-semibold text-slate-900">
            Belum ada riwayat pemindaian
          </p>
          <p className="mx-auto mt-1.5 max-w-md text-sm text-slate-600">
            Unggah berkas, tempelkan skrip mencurigakan, atau periksa URL di Pemindai untuk menyimpan laporan forensik di sini.
          </p>
          <button
            type="button"
            onClick={onGoToScanner}
            className="mt-5 inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-800 whitespace-nowrap shrink-0"
          >
            Mulai Pemindaian Pertama
          </button>
        </section>
      ) : filteredRecords.length === 0 ? (
        <section className="rounded-xl border border-slate-200 bg-white px-6 py-12 text-center">
          <p className="text-sm font-medium text-slate-900">
            Tidak ada hasil yang sesuai dengan filter atau pencarian Anda.
          </p>
        </section>
      ) : (
        <section className="overflow-hidden rounded-xl border border-slate-200 bg-white">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="px-4 py-3 font-medium">Objek Target</th>
                  <th className="px-4 py-3 font-medium">Mode</th>
                  <th className="px-4 py-3 font-medium">Vonis</th>
                  <th className="px-4 py-3 text-right font-medium">Risiko</th>
                  <th className="px-4 py-3 text-right font-medium">Ukuran</th>
                  <th className="px-4 py-3 font-medium">Waktu</th>
                  <th className="px-4 py-3 text-right font-medium">Tindakan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredRecords.map((rec) => {
                  const VerdictIcon =
                    rec.verdict === 'malicious'
                      ? ShieldX
                      : rec.verdict === 'suspicious'
                      ? ShieldAlert
                      : ShieldCheck;
                  const verdictColor =
                    rec.verdict === 'malicious'
                      ? 'text-red-700'
                      : rec.verdict === 'suspicious'
                      ? 'text-amber-700'
                      : 'text-emerald-700';

                  return (
                    <tr
                      key={rec.id}
                      className="h-11 transition-colors hover:bg-slate-50/80"
                    >
                      <td className="px-4 py-2.5 max-w-xs">
                        <button
                          type="button"
                          onClick={() => onSelectRecord(rec)}
                          className="group flex flex-col items-start text-left"
                        >
                          <span className="truncate max-w-[260px] font-semibold text-slate-900 group-hover:text-blue-700">
                            {rec.targetName}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500">
                            {rec.staticAnalysis.sha256.slice(0, 16)}…
                            {rec.quarantined ? ' · Karantina' : ''}
                          </span>
                        </button>
                      </td>
                      <td className="px-4 py-2.5 text-slate-600 whitespace-nowrap">
                        {getModeLabel(rec.mode)}
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 font-semibold ${verdictColor}`}>
                          <VerdictIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          {getVerdictLabel(rec.verdict)}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                        {rec.riskScore}/100
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-slate-600 tabular-nums whitespace-nowrap">
                        {formatBytes(rec.staticAnalysis.sizeBytes)}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                        {formatDateID(rec.scannedAt)}
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectRecord(rec)}
                            title="Buka laporan"
                            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
                          >
                            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onToggleQuarantine(rec.id)}
                            title={rec.quarantined ? 'Pulihkan dari karantina' : 'Karantina'}
                            className={`rounded-md p-1.5 hover:bg-slate-100 ${
                              rec.quarantined
                                ? 'text-amber-700 hover:text-amber-800'
                                : 'text-slate-500 hover:text-slate-900'
                            }`}
                          >
                            {rec.quarantined ? (
                              <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                            ) : (
                              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteRecord(rec.id)}
                            title="Hapus entri"
                            className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
