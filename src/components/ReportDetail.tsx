import React, { useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  ArrowLeft,
  Download,
  Lock,
  Unlock,
  Copy,
  Check,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Search,
} from 'lucide-react';
import type { DirectoryFileEntry, ScanRecord, ThreatVerdict } from '../types/malware';
import {
  buildMarkdownReport,
  formatBytes,
  formatDateID,
  getModeLabel,
  getSeverityLabel,
  getVerdictLabel,
} from '../utils/formatters';
import { ThreatAnalystChat } from './ThreatAnalystChat';

interface ReportDetailProps {
  record: ScanRecord;
  onBackToScanner: () => void;
  onToggleQuarantine: (id: string) => void;
}

function getVerdictVisual(verdict: ThreatVerdict) {
  switch (verdict) {
    case 'malicious':
      return {
        icon: ShieldX,
        textClass: 'text-red-700',
        barClass: 'bg-red-600',
      };
    case 'suspicious':
      return {
        icon: ShieldAlert,
        textClass: 'text-amber-700',
        barClass: 'bg-amber-600',
      };
    case 'clean':
      return {
        icon: ShieldCheck,
        textClass: 'text-emerald-700',
        barClass: 'bg-emerald-600',
      };
  }
}

export const ReportDetail: React.FC<ReportDetailProps> = ({
  record,
  onBackToScanner,
  onToggleQuarantine,
}) => {
  const [copiedSha, setCopiedSha] = useState(false);
  const [copiedYara, setCopiedYara] = useState(false);
  const [dirFilter, setDirFilter] = useState<'all' | 'flagged' | 'clean'>('all');
  const [dirSearch, setDirSearch] = useState('');
  const [expandedFile, setExpandedFile] = useState<string | null>(() => {
    const firstFlagged = record.directorySummary?.files.find((f) => f.verdict !== 'clean');
    return firstFlagged?.relativePath ?? null;
  });

  const visual = getVerdictVisual(record.verdict);
  const VerdictIcon = visual.icon;

  const totalIocs =
    record.staticAnalysis.iocs.urls.length +
    record.staticAnalysis.iocs.ips.length +
    record.staticAnalysis.iocs.domains.length +
    record.staticAnalysis.iocs.emails.length +
    record.staticAnalysis.iocs.pathsOrKeys.length;

  const filteredDirectoryFiles = useMemo(() => {
    if (!record.directorySummary) return [];
    const q = dirSearch.trim().toLowerCase();
    return record.directorySummary.files.filter((f) => {
      if (dirFilter === 'flagged' && f.verdict === 'clean') return false;
      if (dirFilter === 'clean' && f.verdict !== 'clean') return false;
      if (!q) return true;
      return (
        f.relativePath.toLowerCase().includes(q) ||
        f.detectedType.toLowerCase().includes(q) ||
        f.sha256.toLowerCase().includes(q)
      );
    });
  }, [record.directorySummary, dirFilter, dirSearch]);

  const handleCopySha = async () => {
    await navigator.clipboard.writeText(record.staticAnalysis.sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 1800);
  };

  const handleCopyYara = async () => {
    if (!record.aiReport?.yaraRule) return;
    await navigator.clipboard.writeText(record.aiReport.yaraRule);
    setCopiedYara(true);
    setTimeout(() => setCopiedYara(false), 1800);
  };

  const handleDownloadReport = () => {
    const markdown = buildMarkdownReport(record);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `laporan-${record.targetName.replace(/[^a-z0-9._-]/gi, '_')}.md`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <button
          type="button"
          onClick={onBackToScanner}
          className="inline-flex items-center gap-2 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap shrink-0 self-start"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Kembali ke Pemindai
        </button>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={handleDownloadReport}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Ekspor Laporan
          </button>
          <button
            type="button"
            onClick={() => onToggleQuarantine(record.id)}
            className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
              record.quarantined
                ? 'border border-slate-200 bg-white text-slate-800 hover:bg-slate-50'
                : 'bg-red-600 text-white hover:bg-red-700'
            }`}
          >
            {record.quarantined ? (
              <>
                <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                Pulihkan dari Karantina
              </>
            ) : (
              <>
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                Karantina Target
              </>
            )}
          </button>
        </div>
      </div>

      {/* Ringkasan Vonis Utama */}
      <section className="rounded-xl border border-slate-200 bg-white">
        <div className="p-6 space-y-5">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="space-y-2 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <VerdictIcon className={`h-5 w-5 shrink-0 ${visual.textClass}`} aria-hidden="true" />
                <span className={`text-sm font-semibold ${visual.textClass}`}>
                  {getVerdictLabel(record.verdict)}
                </span>
                {record.aiReport?.threatFamily && (
                  <>
                    <span aria-hidden="true" className="text-slate-300">
                      ·
                    </span>
                    <span className="text-sm font-medium text-slate-700">
                      {record.aiReport.threatFamily}
                    </span>
                  </>
                )}
                {record.quarantined && (
                  <>
                    <span aria-hidden="true" className="text-slate-300">
                      ·
                    </span>
                    <span className="text-xs font-semibold text-red-700">
                      Status: Dikuarantina
                    </span>
                  </>
                )}
              </div>

              <h1 className="break-all text-xl font-bold tracking-tight text-slate-900 sm:text-2xl">
                {record.targetName}
              </h1>

              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <span>{getModeLabel(record.mode)}</span>
                <span aria-hidden="true">·</span>
                <span>{record.staticAnalysis.detectedType}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {formatBytes(record.staticAnalysis.sizeBytes)}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{formatDateID(record.scannedAt)}</span>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-3 self-start">
              <div className="text-right">
                <p className="text-xs text-slate-500">Indeks Risiko</p>
                <p className={`font-mono text-2xl font-bold tabular-nums ${visual.textClass}`}>
                  {record.riskScore}
                  <span className="text-sm font-normal text-slate-400">/100</span>
                </p>
              </div>
            </div>
          </div>

          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full transition-all ${visual.barClass}`}
              style={{ width: `${Math.max(4, record.riskScore)}%` }}
            />
          </div>

          {/* 4-Column Flat KPI Strip */}
          {record.directorySummary ? (
            <div className="grid grid-cols-2 divide-y divide-slate-200 border-t border-slate-200 pt-5 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
              <div className="pb-3 sm:pb-0 sm:pr-4">
                <p className="text-xs text-slate-500">Berkas Dipindai</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {record.directorySummary.totalFilesScanned} berkas
                </p>
              </div>
              <div className="pb-3 sm:px-4 sm:pb-0">
                <p className="text-xs text-slate-500">Berkas Terindikasi</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {record.directorySummary.maliciousCount + record.directorySummary.suspiciousCount}{' '}
                  berkas
                </p>
              </div>
              <div className="pt-3 sm:px-4 sm:pt-0">
                <p className="text-xs text-slate-500">Entropi Tertinggi</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {record.directorySummary.maxEntropy.toFixed(2)} / 8.00
                </p>
              </div>
              <div className="pt-3 sm:pl-4 sm:pt-0">
                <p className="text-xs text-slate-500">Indikator IOC</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {totalIocs} entitas
                </p>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-2 divide-y divide-slate-200 border-t border-slate-200 pt-5 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
              <div className="pb-3 sm:pb-0 sm:pr-4">
                <p className="text-xs text-slate-500">Entropi Shannon</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {record.staticAnalysis.entropy.toFixed(2)} / 8.00
                </p>
              </div>
              <div className="pb-3 sm:px-4 sm:pb-0">
                <p className="text-xs text-slate-500">Temuan Heuristik</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {record.staticAnalysis.findings.length} aturan
                </p>
              </div>
              <div className="pt-3 sm:px-4 sm:pt-0">
                <p className="text-xs text-slate-500">Indikator IOC</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {totalIocs} entitas
                </p>
              </div>
              <div className="pt-3 sm:pl-4 sm:pt-0">
                <p className="text-xs text-slate-500">Keyakinan AI</p>
                <p className="mt-1 text-base font-semibold text-slate-900">
                  {record.aiReport ? record.aiReport.confidence : 'Hanya Statis'}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* SHA-256 / Fingerprint Bar */}
        <div className="flex flex-col gap-2 border-t border-slate-200 bg-slate-50/70 px-6 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-xs font-medium text-slate-500 shrink-0">
              {record.directorySummary ? 'Sidik Direktori SHA-256' : 'SHA-256'}
            </span>
            <code className="truncate font-mono text-xs text-slate-800">
              {record.staticAnalysis.sha256}
            </code>
          </div>
          <button
            type="button"
            onClick={handleCopySha}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            {copiedSha ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                Tersalin
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Salin Hash
              </>
            )}
          </button>
        </div>
      </section>

      {record.aiError && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 px-5 py-4 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <div className="space-y-1">
            <p className="font-semibold">Analisis AI tidak dapat diselesaikan</p>
            <p className="text-xs leading-relaxed text-amber-800">
              {record.aiError} Hasil di bawah menampilkan inspeksi mesin heuristik statis lokal.
            </p>
          </div>
        </div>
      )}

      {/* Daftar Berkas dalam Direktori */}
      {record.directorySummary && (
        <section className="rounded-xl border border-slate-200 bg-white divide-y divide-slate-200">
          <div className="flex flex-col gap-3 p-6 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900">
                Rincian Berkas dalam Direktori
              </h2>
              <p className="text-xs text-slate-500">
                {record.directorySummary.maliciousCount} berbahaya ·{' '}
                {record.directorySummary.suspiciousCount} mencurigakan ·{' '}
                {record.directorySummary.cleanCount} bersih
                {record.directorySummary.skippedFiles > 0
                  ? ` · ${record.directorySummary.skippedFiles} dilewati`
                  : ''}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={dirSearch}
                  onChange={(e) => setDirSearch(e.target.value)}
                  placeholder="Filter path berkas..."
                  className="w-44 rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                />
              </div>

              <div className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1">
                {(
                  [
                    ['all', 'Semua'],
                    ['flagged', 'Terindikasi'],
                    ['clean', 'Bersih'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setDirFilter(key)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                      dirFilter === key
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="px-6 py-2.5 font-medium">Jalur Berkas</th>
                  <th className="px-4 py-2.5 font-medium">Tipe</th>
                  <th className="px-4 py-2.5 font-medium">Vonis</th>
                  <th className="px-4 py-2.5 text-right font-medium">Skor</th>
                  <th className="px-4 py-2.5 text-right font-medium">Entropi</th>
                  <th className="px-6 py-2.5 text-right font-medium">Ukuran</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredDirectoryFiles.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-6 py-8 text-center text-slate-500">
                      Tidak ada berkas yang cocok dengan filter saat ini.
                    </td>
                  </tr>
                ) : (
                  filteredDirectoryFiles.map((file: DirectoryFileEntry) => {
                    const isOpen = expandedFile === file.relativePath;
                    const fv = getVerdictVisual(file.verdict);
                    const FIcon = fv.icon;
                    return (
                      <React.Fragment key={file.relativePath}>
                        <tr
                          onClick={() =>
                            setExpandedFile(isOpen ? null : file.relativePath)
                          }
                          className="h-10 cursor-pointer transition-colors hover:bg-slate-50/90"
                        >
                          <td className="px-6 py-2.5 font-mono text-slate-900">
                            <span className="inline-flex items-center gap-2">
                              {isOpen ? (
                                <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                              )}
                              <span className="break-all">{file.relativePath}</span>
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-slate-600 whitespace-nowrap">
                            {file.detectedType}
                          </td>
                          <td className="px-4 py-2.5 whitespace-nowrap">
                            <span className={`inline-flex items-center gap-1.5 font-semibold ${fv.textClass}`}>
                              <FIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              {getVerdictLabel(file.verdict)}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                            {file.heuristicScore}/100
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-slate-600 tabular-nums whitespace-nowrap">
                            {file.entropy.toFixed(2)}
                          </td>
                          <td className="px-6 py-2.5 text-right font-mono text-slate-600 tabular-nums whitespace-nowrap">
                            {formatBytes(file.sizeBytes)}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-slate-50/70">
                            <td colSpan={6} className="px-6 py-4 space-y-3">
                              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600">
                                <span>
                                  SHA-256:{' '}
                                  <code className="font-mono text-slate-800">{file.sha256}</code>
                                </span>
                              </div>

                              {file.findings.length > 0 ? (
                                <div className="space-y-1.5">
                                  <p className="text-xs font-semibold text-slate-700">
                                    Kecocokan Aturan ({file.findings.length}):
                                  </p>
                                  <ul className="space-y-1 text-xs text-slate-700">
                                    {file.findings.map((f) => (
                                      <li key={f.id}>
                                        <span className="font-semibold text-slate-900">
                                          [{getSeverityLabel(f.severity)}] {f.ruleName}
                                        </span>{' '}
                                        — {f.description}{' '}
                                        <code className="font-mono text-red-700">
                                          {f.matchedEvidence}
                                        </code>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              ) : (
                                <p className="text-xs text-slate-600">
                                  Tidak ada temuan heuristik berbahaya pada berkas ini.
                                </p>
                              )}

                              {file.snippetPreview && (
                                <pre className="max-h-48 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100">
                                  {file.snippetPreview}
                                </pre>
                              )}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Analisis AI */}
      {record.aiReport && (
        <section className="rounded-xl border border-slate-200 bg-white divide-y divide-slate-200">
          <div className="p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900">
                Evaluasi Kecerdasan Buatan
              </h2>
              {record.modelUsed && (
                <span className="font-mono text-xs text-slate-500">
                  Model: {record.modelUsed}
                </span>
              )}
            </div>
            <p className="text-sm leading-relaxed text-slate-800">{record.aiReport.summary}</p>
            <div className="pt-2 space-y-1.5">
              <h3 className="text-xs font-semibold text-slate-600">Analisis Teknis Mendalam</h3>
              <p className="text-sm leading-relaxed text-slate-700 whitespace-pre-line">
                {record.aiReport.technicalAnalysis}
              </p>
            </div>
          </div>

          {record.aiReport.mitreTechniques.length > 0 && (
            <div className="p-6 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">
                Pemetaan Teknik MITRE ATT&amp;CK
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 pr-4 font-medium">ID Teknik</th>
                      <th className="py-2 pr-4 font-medium">Nama Teknik</th>
                      <th className="py-2 font-medium">Taktik</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {record.aiReport.mitreTechniques.map((tech) => (
                      <tr key={`${tech.id}-${tech.name}`} className="h-9">
                        <td className="py-2 pr-4 font-mono font-medium text-slate-900 whitespace-nowrap">
                          {tech.id}
                        </td>
                        <td className="py-2 pr-4 text-slate-800">{tech.name}</td>
                        <td className="py-2 text-slate-600">{tech.tactic}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {record.aiReport.remediationSteps.length > 0 && (
            <div className="p-6 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">
                Rekomendasi Mitigasi &amp; Tindakan
              </h3>
              <ol className="list-decimal space-y-2 pl-5 text-sm text-slate-700">
                {record.aiReport.remediationSteps.map((step, index) => (
                  <li key={index} className="leading-relaxed">
                    {step}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {record.aiReport.yaraRule && record.aiReport.yaraRule.trim().length > 0 && (
            <div className="p-6 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  Aturan Deteksi YARA
                </h3>
                <button
                  type="button"
                  onClick={handleCopyYara}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap shrink-0"
                >
                  {copiedYara ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                      Tersalin
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      Salin Rule
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
                {record.aiReport.yaraRule}
              </pre>
            </div>
          )}
        </section>
      )}

      {/* Temuan Heuristik Statis & IOC */}
      <section className="rounded-xl border border-slate-200 bg-white divide-y divide-slate-200">
        <div className="p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">
              Temuan Heuristik Statis Agregat
            </h2>
            <span className="font-mono text-xs text-slate-500 tabular-nums">
              Skor Statis Maks: {record.staticAnalysis.heuristicScore}/100
            </span>
          </div>

          {record.staticAnalysis.findings.length === 0 ? (
            <p className="text-sm text-slate-600">
              Tidak ditemukan kecocokan pola signature atau heuristik statis yang mencurigakan.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-4 font-medium">Aturan</th>
                    <th className="py-2 pr-4 font-medium">Kategori</th>
                    <th className="py-2 pr-4 font-medium">Tingkat</th>
                    <th className="py-2 font-medium">Bukti Terdeteksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {record.staticAnalysis.findings.map((finding) => {
                    const sevColor =
                      finding.severity === 'critical' || finding.severity === 'high'
                        ? 'text-red-700 font-semibold'
                        : finding.severity === 'medium'
                        ? 'text-amber-700 font-semibold'
                        : 'text-slate-600 font-medium';
                    return (
                      <tr key={finding.id} className="align-top">
                        <td className="py-3 pr-4">
                          <p className="font-semibold text-slate-900">{finding.ruleName}</p>
                          <p className="mt-0.5 text-slate-600">{finding.description}</p>
                        </td>
                        <td className="py-3 pr-4 text-slate-600 whitespace-nowrap">
                          {finding.category}
                        </td>
                        <td className={`py-3 pr-4 whitespace-nowrap ${sevColor}`}>
                          {getSeverityLabel(finding.severity)}
                        </td>
                        <td className="py-3 font-mono text-slate-800 break-all max-w-xs">
                          {finding.matchedEvidence}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="p-6 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900">
            Indikator Kompromi (IOC) Terekstrak
          </h3>
          {totalIocs === 0 ? (
            <p className="text-sm text-slate-600">
              Tidak ada URL, alamat IP, domain, atau jalur registry yang ditemukan.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {record.staticAnalysis.iocs.urls.length > 0 && (
                <div>
                  <p className="mb-1.5 text-xs font-medium text-slate-500">URL Terdeteksi</p>
                  <ul className="space-y-1 font-mono text-xs text-slate-800 break-all">
                    {record.staticAnalysis.iocs.urls.map((u) => (
                      <li key={u}>{u}</li>
                    ))}
                  </ul>
                </div>
              )}
              {record.staticAnalysis.iocs.ips.length > 0 && (
                <div>
                  <p className="mb-1.5 text-xs font-medium text-slate-500">Alamat IP</p>
                  <ul className="space-y-1 font-mono text-xs text-slate-800">
                    {record.staticAnalysis.iocs.ips.map((ip) => (
                      <li key={ip}>{ip}</li>
                    ))}
                  </ul>
                </div>
              )}
              {record.staticAnalysis.iocs.domains.length > 0 && (
                <div>
                  <p className="mb-1.5 text-xs font-medium text-slate-500">Domain</p>
                  <ul className="space-y-1 font-mono text-xs text-slate-800">
                    {record.staticAnalysis.iocs.domains.map((d) => (
                      <li key={d}>{d}</li>
                    ))}
                  </ul>
                </div>
              )}
              {record.staticAnalysis.iocs.pathsOrKeys.length > 0 && (
                <div>
                  <p className="mb-1.5 text-xs font-medium text-slate-500">
                    Jalur Sistem &amp; Registry
                  </p>
                  <ul className="space-y-1 font-mono text-xs text-slate-800 break-all">
                    {record.staticAnalysis.iocs.pathsOrKeys.map((p) => (
                      <li key={p}>{p}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      <ThreatAnalystChat record={record} />
    </div>
  );
};
