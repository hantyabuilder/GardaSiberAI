import React, { useRef, useState } from 'react';
import {
  FileUp,
  Code2,
  Globe,
  ShieldAlert,
  Loader2,
  Upload,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import { SAMPLE_PRESETS } from '../data/samplePayloads';
import type { ScanMode, ScanRecord } from '../types/malware';

interface ScannerWorkspaceProps {
  onScanComplete: (record: ScanRecord) => void;
}

export const ScannerWorkspace: React.FC<ScannerWorkspaceProps> = ({ onScanComplete }) => {
  const [mode, setMode] = useState<ScanMode>('file');
  const [isDragging, setIsDragging] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [scriptLabel, setScriptLabel] = useState('skrip-analisis.ps1');
  const [scriptContent, setScriptContent] = useState('');
  const [urlInput, setUrlInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleFileChosen = (file: File | undefined) => {
    setErrorMessage(null);
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) {
      setErrorMessage('Ukuran berkas melebihi batas maksimal 8 MB.');
      return;
    }
    setSelectedFile(file);
  };

  const fileToBase64 = (file: File): Promise<string> =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = typeof reader.result === 'string' ? reader.result : '';
        const base64 = result.includes(',') ? result.split(',')[1] : result;
        resolve(base64);
      };
      reader.onerror = () => reject(new Error('Gagal membaca berkas lokal.'));
      reader.readAsDataURL(file);
    });

  const handleScanFile = async () => {
    if (!selectedFile) {
      setErrorMessage('Pilih atau jatuhkan berkas terlebih dahulu.');
      return;
    }
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const contentBase64 = await fileToBase64(selectedFile);
      const response = await fetch('/api/scan/file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: selectedFile.name,
          contentBase64,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Pemindaian berkas gagal.');
      }
      onScanComplete(data as ScanRecord);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Gagal terhubung ke layanan pemindai.');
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
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
            Pemindai Ancaman &amp; Analisis AI
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            Inspeksi berkas, skrip mencurigakan, dan tautan phishing tanpa mengeksekusi muatan.
            Menggabungkan pencocokan heuristik statis, entropi SHA-256, dan evaluasi mendalam AI.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Mode Pemindaian"
          className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'file'}
            onClick={() => {
              setMode('file');
              setErrorMessage(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              mode === 'file'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            Berkas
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
        {mode === 'file' && (
          <div className="p-6 space-y-6">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                handleFileChosen(e.dataTransfer.files?.[0]);
              }}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              role="button"
              tabIndex={0}
              aria-label="Unggah berkas untuk dipindai"
              className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-12 text-center transition-colors ${
                isDragging
                  ? 'border-blue-600 bg-blue-50/60'
                  : 'border-slate-300 bg-slate-50/60 hover:border-slate-400 hover:bg-slate-50'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => handleFileChosen(e.target.files?.[0])}
              />
              <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700">
                <Upload className="h-5 w-5" aria-hidden="true" />
              </div>
              {selectedFile ? (
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900">{selectedFile.name}</p>
                  <p className="font-mono text-xs text-slate-500 tabular-nums">
                    {(selectedFile.size / 1024).toFixed(1)} KB · Siap diinspeksi secara statis
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-slate-900">
                    Jatuhkan berkas di sini atau klik untuk memilih
                  </p>
                  <p className="text-xs text-slate-500">
                    Mendukung skrip (.ps1, .js, .py, .sh, .bat), dokumen (.pdf, .html, .eml), hingga biner (.exe, .apk, .zip) maks. 8 MB
                  </p>
                </div>
              )}
            </div>

            <div className="flex flex-col gap-3 border-t border-slate-200 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" aria-hidden="true" />
                <span>Berkas hanya dibaca sebagai byte statis dan tidak pernah dijalankan di server.</span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                {selectedFile && (
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setSelectedFile(null);
                      if (fileInputRef.current) fileInputRef.current.value = '';
                    }}
                    className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 disabled:opacity-50"
                  >
                    Hapus Pilihan
                  </button>
                )}
                <button
                  type="button"
                  disabled={!selectedFile || isScanning}
                  onClick={handleScanFile}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      Memindai Berkas...
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      Mulai Pemindaian
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>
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
                  placeholder="mis. loader.ps1 atau email-phishing.html"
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
                Konten Skrip, Payload, atau Header Email
              </label>
              <textarea
                id="script-content"
                rows={10}
                value={scriptContent}
                onChange={(e) => setScriptContent(e.target.value)}
                placeholder="Tempelkan kode PowerShell, Bash, JavaScript, Python, VBScript, atau cuplikan log mencurigakan..."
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

      {/* Sampel Uji Cepat Bawah */}
      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900">
          Skenario Uji Cepat
        </h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          {SAMPLE_PRESETS.map((preset) => (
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
