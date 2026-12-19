import type { ScanRecord, SeverityLevel, ThreatVerdict } from '../types/malware';

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / Math.pow(1024, i);
  return `${value >= 10 || i === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
}

export function formatDateID(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('id-ID', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function getVerdictLabel(verdict: ThreatVerdict): string {
  switch (verdict) {
    case 'malicious':
      return 'Berbahaya';
    case 'suspicious':
      return 'Mencurigakan';
    case 'clean':
      return 'Bersih';
  }
}

export function getSeverityLabel(severity: SeverityLevel): string {
  switch (severity) {
    case 'critical':
      return 'Kritis';
    case 'high':
      return 'Tinggi';
    case 'medium':
      return 'Sedang';
    case 'low':
      return 'Rendah';
  }
}

export function getModeLabel(mode: ScanRecord['mode']): string {
  switch (mode) {
    case 'directory-local':
      return 'Direktori Lokal PC';
    case 'directory-server':
      return 'Direktori Server Web';
    case 'script':
      return 'Skrip & Kode';
    case 'url':
      return 'URL & Domain';
  }
}

export function buildMarkdownReport(record: ScanRecord): string {
  const lines: string[] = [
    `# Laporan Analisis Keamanan GardaSiber AI`,
    ``,
    `- **Target**: ${record.targetName}`,
    `- **Mode**: ${getModeLabel(record.mode)}`,
    `- **Waktu Pindai**: ${formatDateID(record.scannedAt)}`,
    `- **Vonis**: ${getVerdictLabel(record.verdict)} (Skor Risiko: ${record.riskScore}/100)`,
    `- **Status Karantina**: ${record.quarantined ? 'Dikuarantina' : 'Tidak Dikuarantina'}`,
    `- **SHA-256**: \`${record.staticAnalysis.sha256}\``,
    `- **Tipe Terdeteksi**: ${record.staticAnalysis.detectedType}`,
    `- **Entropi Maksimum**: ${record.staticAnalysis.entropy}/8.00`,
    ``,
  ];

  if (record.directorySummary) {
    const d = record.directorySummary;
    lines.push(`## Ringkasan Pemindaian Direktori`);
    lines.push(
      `- **Total Berkas Dipindai**: ${d.totalFilesScanned} (${formatBytes(d.totalBytes)}, dilewati: ${d.skippedFiles})`
    );
    lines.push(
      `- **Distribusi Vonis**: ${d.maliciousCount} Berbahaya, ${d.suspiciousCount} Mencurigakan, ${d.cleanCount} Bersih`
    );
    lines.push(``);
    const flagged = d.files.filter((f) => f.verdict !== 'clean');
    if (flagged.length > 0) {
      lines.push(`### Berkas Terindikasi`);
      for (const f of flagged) {
        lines.push(
          `- \`${f.relativePath}\` — **${getVerdictLabel(f.verdict)}** (Skor: ${f.heuristicScore}/100, SHA-256: \`${f.sha256.slice(0, 16)}...\`)`
        );
      }
      lines.push(``);
    }
  }

  if (record.aiReport) {
    lines.push(`## Analisis AI (${record.aiReport.threatFamily})`);
    lines.push(`- **Keyakinan**: ${record.aiReport.confidence}`);
    lines.push(``);
    lines.push(record.aiReport.summary);
    lines.push(``);
    lines.push(`### Detail Teknis`);
    lines.push(record.aiReport.technicalAnalysis);
    lines.push(``);
    if (record.aiReport.mitreTechniques.length > 0) {
      lines.push(`### Teknik MITRE ATT&CK`);
      for (const t of record.aiReport.mitreTechniques) {
        lines.push(`- **${t.id}** ${t.name} (${t.tactic})`);
      }
      lines.push(``);
    }
    if (record.aiReport.remediationSteps.length > 0) {
      lines.push(`### Langkah Mitigasi`);
      record.aiReport.remediationSteps.forEach((step, idx) => {
        lines.push(`${idx + 1}. ${step}`);
      });
      lines.push(``);
    }
    if (record.aiReport.yaraRule) {
      lines.push(`### Aturan YARA`);
      lines.push('```yara');
      lines.push(record.aiReport.yaraRule);
      lines.push('```');
      lines.push(``);
    }
  }

  lines.push(`## Temuan Heuristik Statis (${record.staticAnalysis.findings.length})`);
  if (record.staticAnalysis.findings.length === 0) {
    lines.push(`Tidak ada pola mencurigakan yang cocok dengan aturan statis.`);
  } else {
    for (const f of record.staticAnalysis.findings) {
      lines.push(
        `- **[${getSeverityLabel(f.severity)}] ${f.ruleName}** (${f.category}): ${f.description} — Bukti: \`${f.matchedEvidence}\``
      );
    }
  }

  return lines.join('\n');
}
