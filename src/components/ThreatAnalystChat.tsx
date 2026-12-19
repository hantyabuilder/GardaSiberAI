import React, { useState } from 'react';
import { Send, Loader2, Bot, User, AlertCircle } from 'lucide-react';
import type { AnalystChatMessage, ScanRecord } from '../types/malware';

interface ThreatAnalystChatProps {
  record: ScanRecord;
}

const QUICK_PROMPTS = [
  'Jelaskan indikator paling berbahaya pada sampel ini',
  'Bagaimana langkah remediasi darurat jika file ini sempat dibuka?',
  'Buatkan YARA rule yang lebih ketat untuk mendeteksi varian ini',
];

export const ThreatAnalystChat: React.FC<ThreatAnalystChatProps> = ({ record }) => {
  const [messages, setMessages] = useState<AnalystChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const sendQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || isSending) return;

    const userMsg: AnalystChatMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setError(null);
    setIsSending(true);

    try {
      const response = await fetch('/api/analyze/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: trimmed,
          history: messages,
          scanContext: {
            targetName: record.targetName,
            mode: record.mode,
            verdict: record.verdict,
            riskScore: record.riskScore,
            sha256: record.staticAnalysis.sha256,
            detectedType: record.staticAnalysis.detectedType,
            findingsSummary:
              record.staticAnalysis.findings
                .map((f) => `${f.ruleName} (${f.severity}): ${f.matchedEvidence}`)
                .join('; ') || 'Tidak ada temuan statis',
            aiSummary: record.aiReport?.summary ?? 'Belum tersedia',
            technicalAnalysis: record.aiReport?.technicalAnalysis ?? 'Belum tersedia',
            samplePreview: record.targetPreview,
          },
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Gagal mendapatkan respons dari Analis AI.');
      }

      const assistantMsg: AnalystChatMessage = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: data.reply,
        timestamp: new Date().toISOString(),
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Terjadi kendala koneksi.');
    } finally {
      setIsSending(false);
    }
  };

  return (
    <section className="rounded-xl border border-slate-200 bg-white">
      <div className="flex flex-col gap-1 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="text-base font-semibold text-slate-900">
            Konsultasi Analis AI
          </h3>
          <p className="text-xs text-slate-500">
            Tanyakan deobfuskasi kode, dampak insiden, atau penyesuaian deteksi untuk{' '}
            <span className="font-mono text-slate-700">{record.targetName}</span>
          </p>
        </div>
      </div>

      <div className="p-6 space-y-4">
        {messages.length === 0 && (
          <div className="space-y-3">
            <p className="text-xs font-medium text-slate-600">
              Pertanyaan cepat berdasarkan laporan pemindaian ini:
            </p>
            <div className="flex flex-wrap gap-2">
              {QUICK_PROMPTS.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  disabled={isSending}
                  onClick={() => sendQuestion(prompt)}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-left text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 disabled:opacity-50"
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.length > 0 && (
          <div className="max-h-96 space-y-4 overflow-y-auto pr-1">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex gap-3 ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {msg.role === 'assistant' && (
                  <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-slate-50 text-slate-700">
                    <Bot className="h-4 w-4" aria-hidden="true" />
                  </div>
                )}
                <div
                  className={`max-w-2xl rounded-lg px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'user'
                      ? 'bg-blue-700 text-white'
                      : 'border border-slate-200 bg-slate-50 text-slate-800'
                  }`}
                >
                  {msg.content}
                </div>
                {msg.role === 'user' && (
                  <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-white">
                    <User className="h-4 w-4" aria-hidden="true" />
                  </div>
                )}
              </div>
            ))}
            {isSending && (
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Analis AI sedang menelaah konteks forensik...</span>
              </div>
            )}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendQuestion(input);
          }}
          className="flex gap-2 border-t border-slate-200 pt-4"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ajukan pertanyaan lanjutan kepada Analis AI..."
            className="flex-1 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/15"
          />
          <button
            type="submit"
            disabled={isSending || !input.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSending ? (
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            ) : (
              <Send className="h-4 w-4" aria-hidden="true" />
            )}
            Kirim
          </button>
        </form>
      </div>
    </section>
  );
};
