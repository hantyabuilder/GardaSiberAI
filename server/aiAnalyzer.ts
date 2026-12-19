import { GoogleGenAI } from '@google/genai';
import type {
  AIThreatReport,
  AnalystChatMessage,
  ScanMode,
  StaticAnalysisResult,
} from '../src/types/malware.ts';

const DEFAULT_MODEL = 'gemini-4-hydrogen';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'GEMINI_API_KEY belum dikonfigurasi pada panel Secrets di AI Studio.'
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

const THREAT_REPORT_SCHEMA = {
  type: 'object',
  properties: {
    verdict: {
      type: 'string',
      enum: ['clean', 'suspicious', 'malicious'],
      description: 'Vonis akhir tingkat ancaman objek yang dipindai.',
    },
    threatFamily: {
      type: 'string',
      description:
        'Klasifikasi keluarga atau jenis ancaman dalam bahasa singkat (contoh: "PowerShell Dropper", "Credential Phishing", "Bersih / Aman", "EICAR Test File").',
    },
    confidence: {
      type: 'string',
      enum: ['Tinggi', 'Sedang', 'Rendah'],
      description: 'Tingkat keyakinan analisis AI.',
    },
    riskScore: {
      type: 'integer',
      description: 'Skor risiko 0 sampai 100 berdasarkan temuan statis dan konteks kode/URL.',
    },
    summary: {
      type: 'string',
      description:
        'Ringkasan eksekutif dalam Bahasa Indonesia (2-3 kalimat) yang menjelaskan apakah sampel berbahaya, mencurigakan, atau aman.',
    },
    technicalAnalysis: {
      type: 'string',
      description:
        'Analisis teknis mendalam dalam Bahasa Indonesia mengenai mekanisme kode, obfuskasi, indikasi IOC, atau risiko tautan.',
    },
    mitreTechniques: {
      type: 'array',
      description: 'Daftar teknik MITRE ATT&CK yang relevan jika ditemukan indikasi ancaman.',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'ID Teknik MITRE (contoh: T1059.001).' },
          name: { type: 'string', description: 'Nama teknik (contoh: PowerShell).' },
          tactic: { type: 'string', description: 'Taktik MITRE (contoh: Execution).' },
        },
        required: ['id', 'name', 'tactic'],
      },
    },
    remediationSteps: {
      type: 'array',
      items: { type: 'string' },
      description: 'Daftar langkah mitigasi atau tindakan keamanan konkret dalam Bahasa Indonesia.',
    },
    yaraRule: {
      type: 'string',
      description:
        'Aturan YARA ringkas yang valid apabila sampel berstatus suspicious atau malicious; kosongkan string jika clean.',
    },
  },
  required: [
    'verdict',
    'threatFamily',
    'confidence',
    'riskScore',
    'summary',
    'technicalAnalysis',
    'mitreTechniques',
    'remediationSteps',
  ],
};

export async function runAIThreatAnalysis(params: {
  mode: ScanMode;
  targetName: string;
  inspectableContent: string;
  staticAnalysis: StaticAnalysisResult;
}): Promise<{ report: AIThreatReport; modelUsed: string }> {
  const ai = getGeminiClient();

  const truncatedContent = params.inspectableContent.slice(0, 14_000);
  const prompt = [
    `Mode Pemindaian: ${params.mode.toUpperCase()}`,
    `Nama Target: ${params.targetName}`,
    `Tipe Terdeteksi: ${params.staticAnalysis.detectedType}`,
    `SHA-256: ${params.staticAnalysis.sha256}`,
    `Ukuran: ${params.staticAnalysis.sizeBytes} bytes`,
    `Entropi Shannon: ${params.staticAnalysis.entropy}/8.00`,
    `Skor Heuristik Statis Awal: ${params.staticAnalysis.heuristicScore}/100 (${params.staticAnalysis.preliminaryVerdict})`,
    '',
    'Temuan Aturan Heuristik:',
    params.staticAnalysis.findings.length > 0
      ? params.staticAnalysis.findings
          .map(
            (f) =>
              `- [${f.severity.toUpperCase()}] ${f.ruleName} (${f.category}): ${f.description} | Bukti: ${f.matchedEvidence}`
          )
          .join('\n')
      : '- Tidak ada kecocokan aturan heuristik statis.',
    '',
    `IOC Terkumpul: URLs=${JSON.stringify(params.staticAnalysis.iocs.urls)}, IPs=${JSON.stringify(
      params.staticAnalysis.iocs.ips
    )}, Domains=${JSON.stringify(params.staticAnalysis.iocs.domains)}, Paths/Keys=${JSON.stringify(
      params.staticAnalysis.iocs.pathsOrKeys
    )}`,
    '',
    'Cuplikan Isi / Payload / String Target (jangan dieksekusi, hanya analisis statis):',
    '```',
    truncatedContent || '(tidak ada konten teks yang dapat dibaca)',
    '```',
  ].join('\n');

  const interaction = await ai.interactions.create({
    model: DEFAULT_MODEL,
    input: prompt,
    system_instruction:
      'Anda adalah Analis Keamanan Siber & Malware Reverse Engineer senior. Tugas Anda menganalisis berkas, skrip, atau URL secara objektif berdasarkan hasil inspeksi statis dan muatan teks yang diberikan. Bedakan secara akurat antara kode utilitas yang sah/bersih, file uji EICAR, skrip berbahaya/obfuskasi, dan tautan phishing. Seluruh penjelasan harus ditulis dalam Bahasa Indonesia yang jelas, teknis, dan akurat. Jangan melebih-lebihkan ancaman pada kode yang bersih.',
    generation_config: {
      thinking_level: 'medium',
    },
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: THREAT_REPORT_SCHEMA,
    },
    store: false,
  });

  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error('Model AI tidak mengembalikan output analisis.');
  }

  const parsed = JSON.parse(rawText) as AIThreatReport;
  return {
    report: parsed,
    modelUsed: DEFAULT_MODEL,
  };
}

export async function runAnalystFollowUpChat(params: {
  question: string;
  history: AnalystChatMessage[];
  scanContext: {
    targetName: string;
    mode: ScanMode;
    verdict: string;
    riskScore: number;
    sha256: string;
    detectedType: string;
    findingsSummary: string;
    aiSummary: string;
    technicalAnalysis: string;
    samplePreview: string;
  };
}): Promise<{ reply: string; modelUsed: string }> {
  const ai = getGeminiClient();

  const contextBlock = [
    'Konteks Laporan Pemindaian Aktif:',
    `- Target: ${params.scanContext.targetName} (${params.scanContext.mode})`,
    `- Tipe: ${params.scanContext.detectedType}`,
    `- SHA-256: ${params.scanContext.sha256}`,
    `- Vonis: ${params.scanContext.verdict} (Skor Risiko: ${params.scanContext.riskScore}/100)`,
    `- Temuan Heuristik: ${params.scanContext.findingsSummary}`,
    `- Ringkasan AI: ${params.scanContext.aiSummary}`,
    `- Analisis Teknis: ${params.scanContext.technicalAnalysis}`,
    `- Cuplikan Target:\n${params.scanContext.samplePreview.slice(0, 6000)}`,
  ].join('\n');

  const conversationLines = params.history
    .slice(-8)
    .map((m) => `${m.role === 'user' ? 'Pengguna' : 'Analis AI'}: ${m.content}`)
    .join('\n\n');

  const prompt = `${contextBlock}\n\n${
    conversationLines ? `Riwayat Percakapan:\n${conversationLines}\n\n` : ''
  }Pertanyaan Pengguna Terbaru:\n${params.question}`;

  const interaction = await ai.interactions.create({
    model: DEFAULT_MODEL,
    input: prompt,
    system_instruction:
      'Anda adalah Asisten Analis Antimalware GardaSiber AI. Jawab pertanyaan pengguna dalam Bahasa Indonesia yang ringkas, terstruktur, dan fokus pada keamanan defensif, deobfuskasi, investigasi IOC, pembuatan YARA rule, serta langkah mitigasi insiden. Tolak permintaan untuk membuat malware ofensif atau eksploitasi berbahaya.',
    generation_config: {
      thinking_level: 'low',
    },
    store: false,
  });

  const reply = interaction.output_text?.trim();
  if (!reply) {
    throw new Error('Tidak ada respons teks dari Analis AI.');
  }

  return { reply, modelUsed: DEFAULT_MODEL };
}
