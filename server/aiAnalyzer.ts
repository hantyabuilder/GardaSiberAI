import { GoogleGenAI } from '@google/genai';
import type {
  AIThreatReport,
  AnalystChatMessage,
  DirectoryScanSummary,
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
      description: 'Vonis akhir tingkat ancaman objek atau direktori yang dipindai.',
    },
    threatFamily: {
      type: 'string',
      description:
        'Klasifikasi keluarga atau jenis ancaman dalam bahasa singkat (contoh: "PHP Webshell & Dropper", "Direktori Bersih", "Credential Phishing").',
    },
    confidence: {
      type: 'string',
      enum: ['Tinggi', 'Sedang', 'Rendah'],
      description: 'Tingkat keyakinan analisis AI.',
    },
    riskScore: {
      type: 'integer',
      description: 'Skor risiko 0 sampai 100 berdasarkan temuan statis dan konteks kode/direktori.',
    },
    summary: {
      type: 'string',
      description:
        'Ringkasan eksekutif dalam Bahasa Indonesia (2-4 kalimat) yang menjelaskan apakah direktori, skrip, atau URL berbahaya, mencurigakan, atau aman.',
    },
    technicalAnalysis: {
      type: 'string',
      description:
        'Analisis teknis mendalam dalam Bahasa Indonesia mengenai berkas-berkas yang bermasalah, mekanisme backdoor/obfuskasi, indikasi IOC, atau risiko tautan.',
    },
    mitreTechniques: {
      type: 'array',
      description: 'Daftar teknik MITRE ATT&CK yang relevan jika ditemukan indikasi ancaman.',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'ID Teknik MITRE (contoh: T1505.003).' },
          name: { type: 'string', description: 'Nama teknik (contoh: Web Shell).' },
          tactic: { type: 'string', description: 'Taktik MITRE (contoh: Persistence).' },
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
  directorySummary?: DirectoryScanSummary;
}): Promise<{ report: AIThreatReport; modelUsed: string }> {
  const ai = getGeminiClient();

  const truncatedContent = params.inspectableContent.slice(0, 18_000);
  const directoryHeader = params.directorySummary
    ? [
        `Lokasi Direktori: ${params.directorySummary.rootPath}`,
        `Total Berkas Dipindai: ${params.directorySummary.totalFilesScanned}`,
        `Rincian Vonis Statis: ${params.directorySummary.maliciousCount} Berbahaya, ${params.directorySummary.suspiciousCount} Mencurigakan, ${params.directorySummary.cleanCount} Bersih`,
        `Entropi Tertinggi: ${params.directorySummary.maxEntropy}/8.00`,
      ].join('\n')
    : '';

  const prompt = [
    `Mode Pemindaian: ${params.mode.toUpperCase()}`,
    `Nama Target: ${params.targetName}`,
    `Tipe Terdeteksi: ${params.staticAnalysis.detectedType}`,
    `Hash / Fingerprint SHA-256: ${params.staticAnalysis.sha256}`,
    `Total Ukuran: ${params.staticAnalysis.sizeBytes} bytes`,
    `Entropi Maksimum: ${params.staticAnalysis.entropy}/8.00`,
    `Skor Heuristik Statis Awal: ${params.staticAnalysis.heuristicScore}/100 (${params.staticAnalysis.preliminaryVerdict})`,
    directoryHeader,
    '',
    'Temuan Aturan Heuristik:',
    params.staticAnalysis.findings.length > 0
      ? params.staticAnalysis.findings
          .slice(0, 25)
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
    'Cuplikan Isi / Daftar Berkas & Payload Target (analisis statis saja):',
    '```',
    truncatedContent || '(tidak ada konten teks yang dapat dibaca)',
    '```',
  ]
    .filter(Boolean)
    .join('\n');

  const interaction = await ai.interactions.create({
    model: DEFAULT_MODEL,
    input: prompt,
    system_instruction:
      'Anda adalah Analis Keamanan Siber & Malware Reverse Engineer senior. Tugas Anda mengevaluasi hasil pemindaian direktori PC lokal, direktori server web, skrip, atau URL berdasarkan hasil inspeksi statis dan cuplikan berkas yang diberikan. Pada pemindaian direktori, identifikasi berkas mana yang merupakan webshell, dropper, backdoor, atau modifikasi .htaccess berbahaya, dan bedakan secara objektif dari berkas kode aplikasi yang sah. Seluruh penjelasan harus ditulis dalam Bahasa Indonesia yang jelas, teknis, dan akurat.',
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
    `- Cuplikan Target:\n${params.scanContext.samplePreview.slice(0, 7000)}`,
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
      'Anda adalah Asisten Analis Antimalware GardaSiber AI. Jawab pertanyaan pengguna dalam Bahasa Indonesia yang ringkas, terstruktur, dan fokus pada keamanan defensif, audit direktori server web maupun PC lokal, deobfuskasi, investigasi IOC, pembuatan YARA rule, serta langkah mitigasi insiden. Tolak permintaan untuk membuat malware ofensif atau eksploitasi berbahaya.',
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
