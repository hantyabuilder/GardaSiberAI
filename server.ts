import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { analyzeStaticBuffer, analyzeStaticUrl } from './server/heuristics.ts';
import { runAIThreatAnalysis, runAnalystFollowUpChat } from './server/aiAnalyzer.ts';
import type { AnalystChatMessage, ScanMode } from './src/types/malware.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

function formatGeminiError(err: unknown): { status: number; message: string } {
  const rawMessage = err instanceof Error ? err.message : String(err);
  if (rawMessage.includes('GEMINI_API_KEY')) {
    return { status: 400, message: rawMessage };
  }
  if (rawMessage.includes('403') || rawMessage.includes('PERMISSION_DENIED')) {
    return {
      status: 403,
      message: 'Akses Gemini API ditolak. Periksa API key pada panel Settings > Secrets.',
    };
  }
  if (rawMessage.includes('429') || rawMessage.includes('RESOURCE_EXHAUSTED')) {
    return {
      status: 429,
      message: 'Kuota Gemini API tercapai sementara. Silakan coba lagi beberapa saat atau periksa kuota di Secrets.',
    };
  }
  return {
    status: 502,
    message: `Analisis AI gagal: ${rawMessage}`,
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '12mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/scan/file', async (req, res) => {
    try {
      const { filename, contentBase64 } = req.body as {
        filename?: string;
        contentBase64?: string;
      };

      if (!filename || typeof contentBase64 !== 'string') {
        res.status(400).json({ error: 'Nama berkas dan konten base64 wajib disediakan.' });
        return;
      }

      const buffer = Buffer.from(contentBase64, 'base64');
      if (buffer.length === 0) {
        res.status(400).json({ error: 'Berkas kosong tidak dapat dipindai.' });
        return;
      }
      if (buffer.length > 8 * 1024 * 1024) {
        res.status(413).json({ error: 'Ukuran berkas melebihi batas maksimal 8 MB.' });
        return;
      }

      const { analysis, inspectableText } = analyzeStaticBuffer(buffer, filename);

      let aiReport = null;
      let aiError: string | null = null;
      let modelUsed: string | undefined;

      try {
        const aiResult = await runAIThreatAnalysis({
          mode: 'file',
          targetName: filename,
          inspectableContent: inspectableText,
          staticAnalysis: analysis,
        });
        aiReport = aiResult.report;
        modelUsed = aiResult.modelUsed;
      } catch (err) {
        aiError = formatGeminiError(err).message;
      }

      const verdict = aiReport?.verdict ?? analysis.preliminaryVerdict;
      const riskScore = aiReport?.riskScore ?? analysis.heuristicScore;

      res.json({
        id: crypto.randomUUID(),
        mode: 'file' as ScanMode,
        targetName: filename,
        targetPreview: inspectableText.slice(0, 2000),
        scannedAt: new Date().toISOString(),
        quarantined: verdict === 'malicious',
        verdict,
        riskScore,
        staticAnalysis: analysis,
        aiReport,
        aiError,
        modelUsed,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Terjadi kesalahan saat memindai berkas.',
      });
    }
  });

  app.post('/api/scan/script', async (req, res) => {
    try {
      const { label, content } = req.body as { label?: string; content?: string };
      if (!content || typeof content !== 'string' || content.trim().length === 0) {
        res.status(400).json({ error: 'Konten skrip atau payload wajib diisi.' });
        return;
      }
      if (content.length > 500_000) {
        res.status(413).json({ error: 'Panjang skrip melebihi batas 500.000 karakter.' });
        return;
      }

      const targetName = (label || 'cuplikan-skrip.txt').trim();
      const buffer = Buffer.from(content, 'utf8');
      const { analysis, inspectableText } = analyzeStaticBuffer(buffer, targetName);

      let aiReport = null;
      let aiError: string | null = null;
      let modelUsed: string | undefined;

      try {
        const aiResult = await runAIThreatAnalysis({
          mode: 'script',
          targetName,
          inspectableContent: inspectableText,
          staticAnalysis: analysis,
        });
        aiReport = aiResult.report;
        modelUsed = aiResult.modelUsed;
      } catch (err) {
        aiError = formatGeminiError(err).message;
      }

      const verdict = aiReport?.verdict ?? analysis.preliminaryVerdict;
      const riskScore = aiReport?.riskScore ?? analysis.heuristicScore;

      res.json({
        id: crypto.randomUUID(),
        mode: 'script' as ScanMode,
        targetName,
        targetPreview: content.slice(0, 4000),
        scannedAt: new Date().toISOString(),
        quarantined: verdict === 'malicious',
        verdict,
        riskScore,
        staticAnalysis: analysis,
        aiReport,
        aiError,
        modelUsed,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Terjadi kesalahan saat menganalisis skrip.',
      });
    }
  });

  app.post('/api/scan/url', async (req, res) => {
    try {
      const { url } = req.body as { url?: string };
      if (!url || typeof url !== 'string' || url.trim().length === 0) {
        res.status(400).json({ error: 'Alamat URL wajib diisi.' });
        return;
      }

      const { analysis, normalizedUrl } = analyzeStaticUrl(url);

      let aiReport = null;
      let aiError: string | null = null;
      let modelUsed: string | undefined;

      try {
        const aiResult = await runAIThreatAnalysis({
          mode: 'url',
          targetName: normalizedUrl,
          inspectableContent: `Target URL untuk inspeksi keamanan & phishing: ${normalizedUrl}`,
          staticAnalysis: analysis,
        });
        aiReport = aiResult.report;
        modelUsed = aiResult.modelUsed;
      } catch (err) {
        aiError = formatGeminiError(err).message;
      }

      const verdict = aiReport?.verdict ?? analysis.preliminaryVerdict;
      const riskScore = aiReport?.riskScore ?? analysis.heuristicScore;

      res.json({
        id: crypto.randomUUID(),
        mode: 'url' as ScanMode,
        targetName: normalizedUrl,
        targetPreview: normalizedUrl,
        scannedAt: new Date().toISOString(),
        quarantined: verdict === 'malicious',
        verdict,
        riskScore,
        staticAnalysis: analysis,
        aiReport,
        aiError,
        modelUsed,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Terjadi kesalahan saat memeriksa URL.',
      });
    }
  });

  app.post('/api/analyze/chat', async (req, res) => {
    try {
      const { question, history, scanContext } = req.body as {
        question?: string;
        history?: AnalystChatMessage[];
        scanContext?: Parameters<typeof runAnalystFollowUpChat>[0]['scanContext'];
      };

      if (!question || !scanContext) {
        res.status(400).json({ error: 'Pertanyaan dan konteks pemindaian wajib disediakan.' });
        return;
      }

      const result = await runAnalystFollowUpChat({
        question: question.trim(),
        history: Array.isArray(history) ? history : [],
        scanContext,
      });

      res.json(result);
    } catch (err) {
      const formatted = formatGeminiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`GardaSiber AI server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
