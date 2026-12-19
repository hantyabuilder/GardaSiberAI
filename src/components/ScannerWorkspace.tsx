import React, { useEffect, useRef, useState } from 'react';
import {
  FolderUp,
  Server,
  Code2,
  Globe,
  ShieldAlert,
  Loader2,
  Folder,
  ArrowUp,
  CheckCircle2,
  AlertCircle,
  ChevronRight,
} from 'lucide-react';
import { SAMPLE_PRESETS } from '../data/samplePayloads';
import type { ScanMode, ScanRecord } from '../types/malware';

interface ScannerWorkspaceProps {
  onScanComplete: (record: ScanRecord) => void;
}

interface LocalCollectedFile {
  relativePath: string;
  file: File;
}

interface ServerBrowseResponse {
  currentPath: string;
  parentPath: string | null;
  directories: { name: string; fullPath: string }[];
  fileCount: number;
  quickPaths: { label: string; path: string }[];
}

const EXCLUDED_SEGMENTS = new Set([
  'node_modules',
  '.git',
  'dist',
  '.next',
  '.cache',
  'vendor',
  '__pycache__',
]);

const MAX_LOCAL_FILES = 350;
const MAX_LOCAL_FILE_BYTES = 2 * 1024 * 1024;

export const ScannerWorkspace: React.FC<ScannerWorkspaceProps> = ({ onScanComplete }) => {
  const [mode, setMode] = useState<ScanMode>('directory-local');
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Local PC Directory state
  const [isDragging, setIsDragging] = useState(false);
  const [excludeLocalVendor, setExcludeLocalVendor] = useState(true);
  const [localRootName, setLocalRootName] = useState('');
  const [localFiles, setLocalFiles] = useState<LocalCollectedFile[]>([]);
  const [localSkippedCount, setLocalSkippedCount] = useState(0);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  // Web Server Directory state
  const [serverPathInput, setServerPathInput] = useState('');
  const [excludeServerVendor, setExcludeServerVendor] = useState(true);
  const [serverBrowse, setServerBrowse] = useState<ServerBrowseResponse | null>(null);
  const [isBrowsingServer, setIsBrowsingServer] = useState(false);

  // Script & URL state
  const [scriptLabel, setScriptLabel] = useState('skrip-analisis.ps1');
  const [scriptContent, setScriptContent] = useState('');
  const [urlInput, setUrlInput] = useState('');

  const loadServerDirectory = async (targetPath?: string) => {
    setIsBrowsingServer(true);
    setErrorMessage(null);
    try {
      const qs = targetPath ? `?path=${encodeURIComponent(targetPath)}` : '';
      const response = await fetch(`/api/server-fs/browse${qs}`);
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Gagal membaca direktori server.');
      }
      setServerBrowse(data as ServerBrowseResponse);
      setServerPathInput(data.currentPath);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal mengakses direktori server.');
    } finally {
      setIsBrowsingServer(false);
    }
  };

  useEffect(() => {
    if (mode === 'directory-server' && !serverBrowse) {
      loadServerDirectory();
    }
  }, [mode, serverBrowse]);

  const filterAndSetLocalFiles = (rawEntries: LocalCollectedFile[], detectedRoot: string) => {
    let skipped = 0;
    const accepted: LocalCollectedFile[] = [];

    for (const item of rawEntries) {
      const segments = item.relativePath.split('/');
      if (
        excludeLocalVendor &&
        segments.some((seg) => EXCLUDED_SEGMENTS.has(seg))
      ) {
        skipped++;
        continue;
      }
      if (item.file.size === 0 || item.file.size > MAX_LOCAL_FILE_BYTES) {
        skipped++;
        continue;
      }
      if (accepted.length >= MAX_LOCAL_FILES) {
        skipped++;
        continue;
      }
      accepted.push(item);
    }

    setLocalRootName(detectedRoot);
    setLocalFiles(accepted);
    setLocalSkippedCount(skipped);
    if (accepted.length === 0) {
      setErrorMessage(
        'Tidak ada berkas yang memenuhi kriteria pindai di dalam direktori tersebut (kosong, > 2 MB, atau seluruhnya terfilter).'
      );
    }
  };

  const handleLocalInputFiles = (fileList: FileList | null) => {
    setErrorMessage(null);
    if (!fileList || fileList.length === 0) return;

    const rawEntries: LocalCollectedFile[] = [];
    let rootFolder = 'Direktori Lokal PC';

    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      if (i === 0 && rel.includes('/')) {
        rootFolder = rel.split('/')[0];
      }
      rawEntries.push({ relativePath: rel, file });
    }

    filterAndSetLocalFiles(rawEntries, rootFolder);
  };

  const traverseDroppedEntry = async (
    entry: FileSystemEntry,
    prefix = ''
  ): Promise<LocalCollectedFile[]> => {
    if (entry.isFile) {
      return new Promise((resolve) => {
        (entry as FileSystemFileEntry).file(
          (file) => {
            const relPath = prefix ? `${prefix}/${file.name}` : file.name;
            resolve([{ relativePath: relPath, file }]);
          },
          () => resolve([])
        );
      });
    }
    if (entry.isDirectory) {
      const dirReader = (entry as FileSystemDirectoryEntry).createReader();
      const readAllEntries = (): Promise<FileSystemEntry[]> =>
        new Promise((resolve) => {
          const all: FileSystemEntry[] = [];
          const readBatch = () => {
            dirReader.readEntries(
              (batch) => {
                if (batch.length === 0) {
                  resolve(all);
                } else {
                  all.push(...batch);
                  readBatch();
                }
              },
              () => resolve(all)
            );
          };
          readBatch();
        });

      const children = await readAllEntries();
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const nested = await Promise.all(
        children.map((child) => traverseDroppedEntry(child, nextPrefix))
      );
      return nested.flat();
    }
    return [];
  };

  const handleFolderDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    setErrorMessage(null);

    const items = e.dataTransfer.items;
    if (!items || items.length === 0) return;

    const entries: FileSystemEntry[] = [];
    for (let i = 0; i < items.length; i++) {
      const entry = items[i].webkitGetAsEntry?.();
      if (entry) entries.push(entry);
    }

    if (entries.length === 0) {
      handleLocalInputFiles(e.dataTransfer.files);
      return;
    }

    const collected = (
      await Promise.all(entries.map((entry) => traverseDroppedEntry(entry, '')))
    ).flat();

    const rootName =
      entries.length === 1 && entries[0].isDirectory ? entries[0].name : 'Direktori Pilihan PC';
    filterAndSetLocalFiles(collected, rootName);
  };

  const fileToBase64 = (file: File): Promise<string> =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = typeof reader.result === 'string' ? reader.result : '';
        const base64 = result.includes(',') ? result.split(',')[1] : result;
        resolve(base64);
      };
      reader.onerror = () => reject(new Error(`Gagal membaca berkas: ${file.name}`));
      reader.readAsDataURL(file);
    });

  const handleScanLocalDirectory = async () => {
    if (localFiles.length === 0) {
      setErrorMessage('Pilih atau jatuhkan direktori dari komputer Anda terlebih dahulu.');
      return;
    }
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const encodedFiles = await Promise.all(
        localFiles.map(async (item) => ({
          relativePath: item.relativePath,
          contentBase64: await fileToBase64(item.file),
        }))
      );

      const response = await fetch('/api/scan/directory-local', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rootName: localRootName,
          files: encodedFiles,
          skippedFiles: localSkippedCount,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Pemindaian direktori lokal gagal.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal memindai direktori lokal.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanServerDirectory = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const target = serverPathInput.trim() || serverBrowse?.currentPath;
    if (!target) {
      setErrorMessage('Masukkan jalur direktori server web yang akan dipindai.');
      return;
    }
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const response = await fetch('/api/scan/directory-server', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetPath: target,
          excludeVendorDirs: excludeServerVendor,
          maxFiles: 350,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Pemindaian direktori server gagal.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal memindai direktori server.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanDemoWebroot = async () => {
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const response = await fetch('/api/scan/demo-webroot', {
        method: 'POST',
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Simulasi direktori web gagal dijalankan.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal menjalankan simulasi direktori.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanScript = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scriptContent.trim()) {
      setErrorMessage('Tempelkan isi skrip atau kode yang ingin diperiksa.');
      return;
    }
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const response = await fetch('/api/scan/script', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: scriptLabel.trim() || 'skrip-tanpa-nama.txt',
          content: scriptContent,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Analisis skrip gagal.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal terhubung ke layanan pemindai.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) {
      setErrorMessage('Masukkan alamat URL atau domain yang ingin diperiksa.');
      return;
    }
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const response = await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Pemeriksaan URL gagal.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal terhubung ke layanan pemindai.');
    } finally {
      setIsScanning(false);
    }
  };

  const applyPreset = (presetId: string) => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setErrorMessage(null);
    if (preset.mode === 'script') {
      setMode('script');
      setScriptLabel(preset.label);
      setScriptContent(preset.content);
    } else {
      setMode('url');
      setUrlInput(preset.content);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
            Pemindai Direktori &amp; Analisis Ancaman AI
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            Audit seluruh isi folder pada PC lokal maupun direktori server web untuk mendeteksi webshell, backdoor, modifikasi .htaccess, skrip terobfuskasi, dan tautan phishing.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Mode Pemindaian"
          className="inline-flex flex-wrap shrink-0 items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1 self-start xl:self-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'directory-local'}
            onClick={() => {
              setMode('directory-local');
              setErrorMessage(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              mode === 'directory-local'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FolderUp className="h-3.5 w-3.5" aria-hidden="true" />
            Direktori PC Lokal
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'directory-server'}
            onClick={() => {
              setMode('directory-server');
              setErrorMessage(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              mode === 'directory-server'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Server className="h-3.5 w-3.5" aria-hidden="true" />
            Direktori Server Web
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'script'}
            onClick={() => {
              setMode('script');
              setErrorMessage(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              mode === 'script'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            Skrip &amp; Kode
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'url'}
            onClick={() => {
              setMode('url');
              setErrorMessage(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              mode === 'url'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            URL &amp; Domain
          </button>
        </div>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      )}

      <section className="rounded-xl border border-slate-200 bg-white">
        {mode === 'directory-local' && (
          <div className="p-6 space-y-5">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleFolderDrop}
              onClick={() => folderInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  folderInputRef.current?.click();
                }
              }}
              role="button"
              tabIndex={0}
              aria-label="Pilih direktori lokal dari komputer"
              className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-10 text-center transition-colors ${
                isDragging
                  ? 'border-blue-600 bg-blue-50/60'
                  : 'border-slate-300 bg-slate-50/60 hover:border-slate-400 hover:bg-slate-50'
              }`}
            >
              <input
                ref={folderInputRef}
                type="file"
                webkitdirectory=""
                multiple
                className="hidden"
                onChange={(e) => handleLocalInputFiles(e.target.files)}
              />
              <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700">
                <FolderUp className="h-5 w-5" aria-hidden="true" />
              </div>

              {localFiles.length > 0 ? (
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900">
                    Folder terpilih: <span className="font-mono">{localRootName}</span>
                  </p>
                  <p className="font-mono text-xs text-slate-600 tabular-nums">
                    {localFiles.length} berkas siap dipindai
                    {localSkippedCount > 0 ? ` · ${localSkippedCount} dilewati (filter/ukuran)` : ''}
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900">
                    Jatuhkan folder dari PC di sini atau klik untuk memilih direktori
                  </p>
                  <p className="text-xs text-slate-500">
                    Memindai seluruh subdirektori secara rekursif (maks. {MAX_LOCAL_FILES} berkas, maks. 2 MB per berkas)
                  </p>
                </div>
              )}
            </div>

            {localFiles.length > 0 && (
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-700">Pratinjau Struktur Berkas</span>
                  <span className="font-mono text-slate-500 tabular-nums">
                    Menampilkan {Math.min(12, localFiles.length)} dari {localFiles.length} berkas
                  </span>
                </div>
                <ul className="max-h-36 overflow-y-auto space-y-1 font-mono text-xs text-slate-700">
                  {localFiles.slice(0, 12).map((item) => (
                    <li key={item.relativePath} className="flex items-center justify-between gap-4">
                      <span className="truncate">{item.relativePath}</span>
                      <span className="shrink-0 text-slate-500 tabular-nums">
                        {(item.file.size / 1024).toFixed(1)} KB
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex flex-col gap-4 border-t border-slate-200 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={excludeLocalVendor}
                  onChange={(e) => setExcludeLocalVendor(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span>Lewati folder dependensi (node_modules, .git, vendor, dist)</span>
              </label>

              <div className="flex items-center gap-3 shrink-0">
                {localFiles.length > 0 && (
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setLocalFiles([]);
                      setLocalRootName('');
                      setLocalSkippedCount(0);
                      if (folderInputRef.current) folderInputRef.current.value = '';
                    }}
                    className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                  >
                    Bersihkan
                  </button>
                )}
                <button
                  type="button"
                  disabled={localFiles.length === 0 || isScanning}
                  onClick={handleScanLocalDirectory}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      Memindai Direktori PC...
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      Pindai Direktori Lokal
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>
        )}

        {mode === 'directory-server' && (
          <form onSubmit={handleScanServerDirectory} className="p-6 space-y-5">
            <div className="space-y-2">
              <label
                htmlFor="server-dir-path"
                className="block text-xs font-medium text-slate-700"
              >
                Jalur Direktori Server Web Target
              </label>
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  id="server-dir-path"
                  type="text"
                  value={serverPathInput}
                  onChange={(e) => setServerPathInput(e.target.value)}
                  placeholder="/var/www/html atau /app/applet/src"
                  className="flex-1 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                />
                <button
                  type="button"
                  disabled={isBrowsingServer}
                  onClick={() => loadServerDirectory(serverPathInput)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
                >
                  {isBrowsingServer ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Folder className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  Buka Jalur
                </button>
              </div>
            </div>

            {serverBrowse && (
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 divide-y divide-slate-200">
                <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-slate-500">Pintasan:</span>
                    {serverBrowse.quickPaths.map((qp) => (
                      <button
                        key={qp.path}
                        type="button"
                        onClick={() => loadServerDirectory(qp.path)}
                        className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
                      >
                        {qp.label}
                      </button>
                    ))}
                  </div>
                  {serverBrowse.parentPath && (
                    <button
                      type="button"
                      onClick={() => loadServerDirectory(serverBrowse.parentPath!)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
                    >
                      <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                      Naik Folder
                    </button>
                  )}
                </div>

                <div className="p-4 space-y-2">
                  <div className="flex items-center justify-between text-xs text-slate-600">
                    <span className="font-mono truncate">{serverBrowse.currentPath}</span>
                    <span className="font-mono shrink-0 tabular-nums">
                      {serverBrowse.directories.length} subfolder · {serverBrowse.fileCount} berkas di level ini
                    </span>
                  </div>
                  {serverBrowse.directories.length > 0 ? (
                    <div className="grid max-h-40 grid-cols-1 gap-1.5 overflow-y-auto sm:grid-cols-2 md:grid-cols-3">
                      {serverBrowse.directories.map((dir) => (
                        <button
                          key={dir.fullPath}
                          type="button"
                          onClick={() => loadServerDirectory(dir.fullPath)}
                          className="flex items-center justify-between rounded-md border border-slate-200 bg-white px-3 py-1.5 text-left text-xs text-slate-800 hover:border-blue-300 hover:bg-blue-50/40"
                        >
                          <span className="flex items-center gap-2 truncate">
                            <Folder className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
                            <span className="truncate font-mono">{dir.name}</span>
                          </span>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                        </button>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500">
                      Tidak ada subdirektori di dalam folder ini. Siap dipindai langsung.
                    </p>
                  )}
                </div>
              </div>
            )}

            <div className="flex flex-col gap-4 border-t border-slate-200 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={excludeServerVendor}
                  onChange={(e) => setExcludeServerVendor(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span>Lewati folder dependensi (node_modules, .git, vendor, dist)</span>
              </label>

              <button
                type="submit"
                disabled={isScanning || !serverPathInput.trim()}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Memindai Direktori Server...
                  </>
                ) : (
                  <>
                    <Server className="h-4 w-4" aria-hidden="true" />
                    Pindai Direktori Server
                  </>
                )}
              </button>
            </div>
          </form>
        )}

        {mode === 'script' && (
          <form onSubmit={handleScanScript} className="p-6 space-y-5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <label
                  htmlFor="script-label"
                  className="mb-1.5 block text-xs font-medium text-slate-700"
                >
                  Nama Berkas atau Identitas Sampel
                </label>
                <input
                  id="script-label"
                  type="text"
                  value={scriptLabel}
                  onChange={(e) => setScriptLabel(e.target.value)}
                  placeholder="mis. loader.ps1 atau shell.php"
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
                />
              </div>
              <div className="flex flex-col justify-end">
                <span className="mb-1.5 block text-xs font-medium text-slate-700">
                  Muat Sampel Uji Aman
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {SAMPLE_PRESETS.filter((p) => p.mode === 'script').map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => applyPreset(preset.id)}
                      className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
                    >
                      {preset.title}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div>
              <label
                htmlFor="script-content"
                className="mb-1.5 block text-xs font-medium text-slate-700"
              >
                Konten Skrip, Payload, atau Konfigurasi Server
              </label>
              <textarea
                id="script-content"
                rows={10}
                value={scriptContent}
                onChange={(e) => setScriptContent(e.target.value)}
                placeholder="Tempelkan kode PHP, PowerShell, Bash, JavaScript, Python, atau .htaccess..."
                className="w-full rounded-lg border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20"
              />
            </div>

            <div className="flex flex-col gap-3 border-t border-slate-200 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                {scriptContent.length.toLocaleString('id-ID')} karakter · Maks. 500.000
              </span>
              <div className="flex items-center gap-3 shrink-0">
                {scriptContent && (
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => setScriptContent('')}
                    className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                  >
                    Bersihkan
                  </button>
                )}
                <button
                  type="submit"
                  disabled={isScanning || !scriptContent.trim()}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      Menganalisis Skrip...
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      Analisis Skrip &amp; AI
                    </>
                  )}
                </button>
              </div>
            </div>
          </form>
        )}

        {mode === 'url' && (
          <form onSubmit={handleScanUrl} className="p-6 space-y-5">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="url-input"
                  className="block text-xs font-medium text-slate-700"
                >
                  Alamat URL atau Domain Target
                </label>
                <button
                  type="button"
                  onClick={() => applyPreset('phish-url')}
                  className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
                >
                  Gunakan URL Simulasi Phishing
                </button>
              </div>
              <input
                id="url-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://contoh-domain.com/verifikasi-akun"
                className="w-full rounded-lg border border-slate-200 bg-white px-4 py-3 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
              />
              <p className="text-xs text-slate-500">
                Memeriksa anomali homograph (Punycode), IP mentah, trik userinfo (@), TLD berisiko, dan analisis semantik phishing oleh AI.
              </p>
            </div>

            <div className="flex justify-end border-t border-slate-200 pt-5">
              <button
                type="submit"
                disabled={isScanning || !urlInput.trim()}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Memeriksa Tautan...
                  </>
                ) : (
                  <>
                    <Globe className="h-4 w-4" aria-hidden="true" />
                    Periksa Tautan
                  </>
                )}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Skenario Uji Cepat Direktori & Skrip */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            Skenario Uji Cepat
          </h2>
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
            <span>Hanya membaca byte statis tanpa eksekusi berkas</span>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <button
            type="button"
            disabled={isScanning}
            onClick={handleScanDemoWebroot}
            className="flex flex-col items-start justify-between rounded-xl border border-slate-200 bg-white p-4 text-left transition-colors hover:border-blue-300 hover:bg-blue-50/30 disabled:opacity-50"
          >
            <div className="space-y-1">
              <p className="text-xs font-medium text-blue-700">Direktori Server Web</p>
              <p className="text-sm font-semibold text-slate-900">
                Simulasi Webroot Terinfeksi
              </p>
              <p className="text-xs text-slate-500">
                5 berkas (webshell PHP, .htaccess hijack, skimmer JS)
              </p>
            </div>
            <span className="mt-3 font-mono text-xs font-medium text-blue-700">
              Jalankan simulasi
            </span>
          </button>

          {SAMPLE_PRESETS.slice(0, 3).map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset.id)}
              className="flex flex-col items-start justify-between rounded-xl border border-slate-200 bg-white p-4 text-left transition-colors hover:border-slate-300 hover:bg-slate-50/70"
            >
              <div className="space-y-1">
                <p className="text-xs font-medium text-slate-500">
                  {preset.mode === 'script' ? 'Skrip & Signature' : 'Tautan Web'}
                </p>
                <p className="text-sm font-semibold text-slate-900">{preset.title}</p>
              </div>
              <span className="mt-3 font-mono text-xs text-blue-700">
                Muat ke editor
              </span>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
};
