import crypto from 'crypto';
import type {
  DirectoryFileEntry,
  DirectoryScanSummary,
  ExtractedIOCs,
  HeuristicFinding,
  SeverityLevel,
  StaticAnalysisResult,
  ThreatVerdict,
} from '../src/types/malware.ts';

interface RuleDefinition {
  id: string;
  ruleName: string;
  category: string;
  severity: SeverityLevel;
  score: number;
  description: string;
  pattern: RegExp;
}

const HEURISTIC_RULES: RuleDefinition[] = [
  {
    id: 'SIG-EICAR-TEST',
    ruleName: 'EICAR Standard Antivirus Test Signature',
    category: 'Signature Uji Standar',
    severity: 'high',
    score: 75,
    description: 'Ditemukan string uji standar EICAR untuk memverifikasi deteksi mesin antimalware.',
    pattern: /X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*/i,
  },
  {
    id: 'HEUR-PHP-WEBSHELL',
    ruleName: 'PHP Webshell / Remote Command Execution',
    category: 'Webshell Server',
    severity: 'critical',
    score: 70,
    description: 'Pola backdoor PHP klasik yang mengeksekusi input HTTP langsung ke eval, system, shell_exec, atau passthru.',
    pattern: /(?:(?:eval|assert|system|shell_exec|passthru|exec|proc_open|popen)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE|SERVER))|preg_replace\s*\(\s*["'][^"']*\/e["'])/i,
  },
  {
    id: 'HEUR-PHP-OBFUSCATE',
    ruleName: 'PHP Multi-Layer Obfuscated Loader',
    category: 'Obfuskasi Server',
    severity: 'high',
    score: 45,
    description: 'Dekode bertingkat (base64_decode / gzinflate / gzuncompress) yang lazim dipakai menyembunyikan webshell.',
    pattern: /(?:eval\s*\(\s*gzinflate\s*\(|gzuncompress\s*\(\s*base64_decode|\$\w+\s*=\s*str_replace\s*\([^)]+\);\s*\$\w+\s*\()/i,
  },
  {
    id: 'HEUR-HTACCESS-HIJACK',
    ruleName: 'Apache .htaccess Redirect / Auto-Prepend Hijack',
    category: 'Konfigurasi Server Berbahaya',
    severity: 'high',
    score: 50,
    description: 'Aturan .htaccess mencurigakan yang menyuntikkan skrip PHP otomatis atau membajak trafik ke domain eksternal.',
    pattern: /(?:php_value\s+auto_(?:prepend|append)_file|RewriteRule\s+.*https?:\/\/(?!localhost)[^\s]+\s+\[[^\]]*R=30[12])/i,
  },
  {
    id: 'HEUR-NODE-RCE',
    ruleName: 'Node.js Child Process / Dynamic Eval Injection',
    category: 'Backdoor Aplikasi Web',
    severity: 'critical',
    score: 60,
    description: 'Eksekusi perintah shell dinamis melalui child_process atau eval dari muatan eksternal/request.',
    pattern: /(?:require\s*\(\s*['"]child_process['"]\s*\).*(?:exec|execSync|spawn)\s*\(\s*(?:req\.|Buffer\.from)|eval\s*\(\s*Buffer\.from\s*\()/i,
  },
  {
    id: 'HEUR-PS-ENCODED',
    ruleName: 'PowerShell Encoded Execution',
    category: 'Obfuskasi & Eksekusi',
    severity: 'high',
    score: 40,
    description: 'Skrip menggunakan parameter encoded atau konversi Base64 untuk menyembunyikan perintah PowerShell.',
    pattern: /(?:powershell(?:\.exe)?\s+.*(?:-e|-en|-enc|-encodedcommand)|FromBase64String\s*\()/i,
  },
  {
    id: 'HEUR-PS-DOWNLOAD',
    ruleName: 'Remote Payload Download Cradle',
    category: 'Downloader / Dropper',
    severity: 'critical',
    score: 50,
    description: 'Pola pengunduhan muatan eksternal langsung ke memori (Invoke-Expression / WebClient / curl pipe).',
    pattern: /(?:(?:IEX|Invoke-Expression)\s*\(.*(?:DownloadString|DownloadData|Invoke-WebRequest|iwr|irm)|(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash|zsh))/i,
  },
  {
    id: 'HEUR-JS-OBFUSCATED',
    ruleName: 'Dynamic Eval & Base64 Decoding',
    category: 'Obfuskasi Skrip',
    severity: 'high',
    score: 35,
    description: 'Eksekusi kode dinamis melalui eval/Function yang dipadukan dengan dekode Base64 atau unescape.',
    pattern: /(?:eval\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from)|new\s+Function\s*\(\s*(?:atob|['"`]))/i,
  },
  {
    id: 'HEUR-WSCRIPT-EXEC',
    ruleName: 'Windows Script Host Shell Execution',
    category: 'Eksekusi Sistem',
    severity: 'critical',
    score: 45,
    description: 'Pembuatan objek WScript.Shell atau Shell.Application untuk menjalankan proses sistem.',
    pattern: /(?:WScript\.Shell|Shell\.Application|ActiveXObject\s*\(|CreateObject\s*\(\s*["']WScript)/i,
  },
  {
    id: 'HEUR-REV-SHELL',
    ruleName: 'Reverse Shell Socket Pattern',
    category: 'Akses Jarak Jauh / C2',
    severity: 'critical',
    score: 65,
    description: 'Indikasi pembukaan koneksi balik (reverse shell) menuju host jarak jauh.',
    pattern: /(?:\/dev\/tcp\/\d{1,3}(?:\.\d{1,3}){3}\/\d+|nc\s+(?:-e|-c)\s+\/bin\/(?:sh|bash)|bash\s+-i\s+>&|Net\.Sockets\.TCPClient|fsockopen\s*\([^)]+\)\s*;.*proc_open)/i,
  },
  {
    id: 'HEUR-PERSIST-REG',
    ruleName: 'Registry Run Key Persistence',
    category: 'Persistensi',
    severity: 'high',
    score: 40,
    description: 'Upaya memodifikasi kunci Registry Windows Run/RunOnce atau Scheduled Task agar berjalan otomatis.',
    pattern: /(?:CurrentVersion\\Run(?:Once)?|schtasks\s+\/create|reg\s+add\s+HK(?:CU|LM))/i,
  },
  {
    id: 'HEUR-DEFENSE-EVASION',
    ruleName: 'Security Tool Tampering / AMSI Bypass',
    category: 'Penghindaran Pertahanan',
    severity: 'critical',
    score: 55,
    description: 'Percobaan menonaktifkan Windows Defender, AMSI, atau menyembunyikan jendela eksekusi.',
    pattern: /(?:Set-MpPreference\s+-DisableRealtimeMonitoring|AmsiUtils|amsiInitFailed|-WindowStyle\s+Hidden|-w\s+hidden)/i,
  },
  {
    id: 'HEUR-EXFIL-WEBHOOK',
    ruleName: 'Webhook / Bot Data Exfiltration',
    category: 'Eksfiltrasi Data',
    severity: 'high',
    score: 40,
    description: 'Terdeteksi endpoint Telegram Bot API atau Discord Webhook yang sering disalahgunakan untuk mencuri data.',
    pattern: /(?:api\.telegram\.org\/bot[0-9A-Za-z:_-]+|discord(?:app)?\.com\/api\/webhooks\/)/i,
  },
  {
    id: 'HEUR-PHISH-FORM',
    ruleName: 'Credential Harvesting Form Indicators',
    category: 'Phishing & Pencurian Kredensial',
    severity: 'medium',
    score: 30,
    description: 'Formulir input kata sandi atau data kartu pembayaran yang dikirim ke tujuan eksternal atau skrip pengumpul.',
    pattern: /(<form[^>]*action=["']https?:\/\/[^"']+["'][^>]*>[\s\S]{0,600}type=["']password["']|document\.cookie\s*.*fetch\s*\(|keylogger|addEventListener\s*\(\s*["']key(?:down|press)["'])/i,
  },
  {
    id: 'HEUR-CRYPTO-MINER',
    ruleName: 'Cryptomining Pool / Stratum Reference',
    category: 'Cryptojacking',
    severity: 'high',
    score: 45,
    description: 'Referensi protokol penambangan Stratum atau pool kripto (xmrig / coinhive).',
    pattern: /(?:stratum\+tcp:\/\/|xmrig|moneroocean|minexmr|coinhive)/i,
  },
  {
    id: 'HEUR-EXEC-PERMS',
    ruleName: 'Suspicious Binary Download & Execution',
    category: 'Dropper',
    severity: 'medium',
    score: 25,
    description: 'Mengunduh berkas ke direktori sementara lalu mengubah izin eksekusi.',
    pattern: /(?:chmod\s+\+x\s+\/(?:tmp|var\/tmp|dev\/shm)|certutil\s+-urlcache\s+-split\s+-f)/i,
  },
];

export function computeSha256(buffer: Buffer): string {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export function calculateShannonEntropy(buffer: Buffer): number {
  if (buffer.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function detectMagicType(buffer: Buffer, filename = ''): string {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    return 'Windows PE Executable (MZ)';
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
    return 'Linux ELF Executable';
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x25 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x44 &&
    buffer[3] === 0x46
  ) {
    return 'Dokumen PDF';
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    buffer[2] === 0x03 &&
    buffer[3] === 0x04
  ) {
    const ext = filename.toLowerCase().split('.').pop();
    if (ext === 'apk') return 'Android Package (APK / ZIP)';
    if (ext === 'docx' || ext === 'xlsx' || ext === 'pptx') {
      return `Dokumen Office OOXML (${ext.toUpperCase()})`;
    }
    return 'Arsip ZIP / Kontainer PK';
  }
  if (
    buffer.length >= 4 &&
    ((buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && buffer[3] === 0xce) ||
      (buffer[0] === 0xcf && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe))
  ) {
    return 'macOS Mach-O Binary';
  }

  const head = buffer.subarray(0, 256).toString('utf8').trimStart();
  if (head.startsWith('#!')) return 'Skrip Shell / Shebang';
  if (head.startsWith('<!DOCTYPE html') || head.startsWith('<html')) return 'Dokumen HTML';
  if (head.startsWith('<?php')) return 'Skrip PHP';
  if (head.startsWith('{') || head.startsWith('[')) return 'Data JSON';

  const baseName = filename.toLowerCase().split('/').pop() ?? '';
  if (baseName === '.htaccess') return 'Konfigurasi Apache (.htaccess)';

  const ext = baseName.split('.').pop();
  const extMap: Record<string, string> = {
    ps1: 'Skrip PowerShell (.ps1)',
    js: 'Skrip JavaScript (.js)',
    mjs: 'ES Module (.mjs)',
    cjs: 'CommonJS (.cjs)',
    ts: 'Berkas TypeScript (.ts)',
    tsx: 'React TypeScript (.tsx)',
    php: 'Skrip PHP (.php)',
    py: 'Skrip Python (.py)',
    bat: 'Windows Batch (.bat)',
    cmd: 'Windows Command (.cmd)',
    vbs: 'VBScript (.vbs)',
    sh: 'Shell Script (.sh)',
    txt: 'Teks Polos (.txt)',
    log: 'Berkas Log (.log)',
    eml: 'Email Message (.eml)',
    css: 'Stylesheet (.css)',
    html: 'Halaman HTML (.html)',
  };
  if (ext && extMap[ext]) return extMap[ext];

  let nonPrintable = 0;
  const sampleLen = Math.min(buffer.length, 1024);
  for (let i = 0; i < sampleLen; i++) {
    const b = buffer[i];
    if (b < 9 || (b > 13 && b < 32)) nonPrintable++;
  }
  if (sampleLen > 0 && nonPrintable / sampleLen > 0.15) {
    return 'Berkas Biner Tidak Dikenal';
  }
  return 'Berkas Teks / Kode Sumber';
}

export function extractPrintableStrings(buffer: Buffer, maxStrings = 60): string[] {
  const text = buffer.toString('latin1');
  const matches = text.match(/[\x20-\x7e]{6,}/g) ?? [];
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const m of matches) {
    const trimmed = m.trim();
    if (trimmed.length >= 6 && !seen.has(trimmed)) {
      seen.add(trimmed);
      unique.push(trimmed.slice(0, 180));
      if (unique.length >= maxStrings) break;
    }
  }
  return unique;
}

export function extractIOCs(text: string): ExtractedIOCs {
  const urlMatches = text.match(/https?:\/\/[^\s"'<>()]+/gi) ?? [];
  const ipMatches =
    text.match(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g) ?? [];
  const emailMatches = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) ?? [];
  const pathMatches =
    text.match(/(?:HK(?:CU|LM)\\[^\s"']+|\/(?:tmp|etc|var\/tmp|dev\/shm)\/[^\s"']+|[A-Za-z]:\\(?:Users|Windows|ProgramData)\\[^\s"']+)/g) ??
    [];

  const domains = new Set<string>();
  for (const u of urlMatches) {
    try {
      const parsed = new URL(u);
      domains.add(parsed.hostname);
    } catch {
      // ignore malformed URL
    }
  }

  return {
    urls: Array.from(new Set(urlMatches)).slice(0, 20),
    ips: Array.from(new Set(ipMatches)).slice(0, 20),
    domains: Array.from(domains).slice(0, 20),
    emails: Array.from(new Set(emailMatches)).slice(0, 15),
    pathsOrKeys: Array.from(new Set(pathMatches)).slice(0, 15),
  };
}

export function analyzeStaticBuffer(
  buffer: Buffer,
  filename: string
): { analysis: StaticAnalysisResult; inspectableText: string } {
  const sha256 = computeSha256(buffer);
  const entropy = calculateShannonEntropy(buffer);
  const detectedType = detectMagicType(buffer, filename);
  const strings = extractPrintableStrings(buffer, 80);

  const isBinary =
    detectedType.includes('Executable') ||
    detectedType.includes('Biner') ||
    detectedType.includes('Arsip') ||
    detectedType.includes('APK');
  const rawUtf8 = buffer.subarray(0, 200_000).toString('utf8');
  const inspectableText = isBinary ? strings.join('\n') : rawUtf8;

  const findings: HeuristicFinding[] = [];
  let heuristicScore = 0;

  if (/\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|bat|cmd|ps1|vbs|js|hta|php)$/i.test(filename)) {
    findings.push({
      id: 'HEUR-DOUBLE-EXT',
      ruleName: 'Double Extension Spoofing',
      category: 'Penyamaran Berkas',
      severity: 'high',
      description: 'Nama berkas menggunakan ekstensi ganda untuk menyamarkan file eksekusi sebagai dokumen atau gambar.',
      matchedEvidence: filename,
    });
    heuristicScore += 45;
  }

  // Suspicious executable/script placed inside web upload/media folder
  if (/(?:^|\/)(?:uploads|media|images|avatars|assets)\/.*\.(?:php|phtml|php5|exe|sh|bat|ps1)$/i.test(filename)) {
    findings.push({
      id: 'HEUR-UPLOAD-EXEC',
      ruleName: 'Executable Script in Public Upload Directory',
      category: 'Anomali Direktori Web',
      severity: 'high',
      description: 'Berkas skrip server atau eksekusi ditemukan di dalam folder unggahan/aset publik.',
      matchedEvidence: filename,
    });
    heuristicScore += 40;
  }

  if (entropy >= 7.2 && (isBinary || filename.match(/\.(js|ps1|vbs|py|bat|php)$/i))) {
    findings.push({
      id: 'HEUR-HIGH-ENTROPY',
      ruleName: 'High Shannon Entropy (Packed / Encrypted)',
      category: 'Anomali Struktur',
      severity: 'medium',
      description: `Entropi byte tinggi (${entropy}/8.00) sering mengindikasikan muatan terenkripsi, terkompresi, atau ter-pack.`,
      matchedEvidence: `Entropi: ${entropy} bits/byte`,
    });
    heuristicScore += 25;
  }

  for (const rule of HEURISTIC_RULES) {
    const match = inspectableText.match(rule.pattern);
    if (match) {
      findings.push({
        id: rule.id,
        ruleName: rule.ruleName,
        category: rule.category,
        severity: rule.severity,
        description: rule.description,
        matchedEvidence: match[0].slice(0, 140),
      });
      heuristicScore += rule.score;
    }
  }

  heuristicScore = Math.min(100, heuristicScore);
  const preliminaryVerdict: ThreatVerdict =
    heuristicScore >= 60 ? 'malicious' : heuristicScore >= 25 ? 'suspicious' : 'clean';

  const iocs = extractIOCs(inspectableText);
  const lineCount = isBinary ? undefined : rawUtf8.split(/\r?\n/).length;

  return {
    analysis: {
      sha256,
      sizeBytes: buffer.length,
      detectedType,
      entropy,
      lineCount,
      heuristicScore,
      preliminaryVerdict,
      findings,
      iocs,
      extractedStringsPreview: strings.slice(0, 25),
    },
    inspectableText,
  };
}

export function aggregateDirectoryScan(
  rootPath: string,
  items: { relativePath: string; buffer: Buffer }[],
  skippedFiles = 0
): { summary: DirectoryScanSummary; aggregateStatic: StaticAnalysisResult; aiContextText: string } {
  const entries: DirectoryFileEntry[] = [];
  let totalBytes = 0;
  let maliciousCount = 0;
  let suspiciousCount = 0;
  let cleanCount = 0;
  let maxEntropy = 0;

  const allFindings: HeuristicFinding[] = [];
  const urls = new Set<string>();
  const ips = new Set<string>();
  const domains = new Set<string>();
  const emails = new Set<string>();
  const pathsOrKeys = new Set<string>();
  const rootHash = crypto.createHash('sha256');

  for (const item of items) {
    totalBytes += item.buffer.length;
    const { analysis, inspectableText } = analyzeStaticBuffer(item.buffer, item.relativePath);
    rootHash.update(`${item.relativePath}:${analysis.sha256};`);

    if (analysis.entropy > maxEntropy) maxEntropy = analysis.entropy;
    if (analysis.preliminaryVerdict === 'malicious') maliciousCount++;
    else if (analysis.preliminaryVerdict === 'suspicious') suspiciousCount++;
    else cleanCount++;

    for (const f of analysis.findings) {
      allFindings.push({
        ...f,
        id: `${item.relativePath}::${f.id}`,
        matchedEvidence: `[${item.relativePath}] ${f.matchedEvidence}`,
      });
    }
    analysis.iocs.urls.forEach((v) => urls.add(v));
    analysis.iocs.ips.forEach((v) => ips.add(v));
    analysis.iocs.domains.forEach((v) => domains.add(v));
    analysis.iocs.emails.forEach((v) => emails.add(v));
    analysis.iocs.pathsOrKeys.forEach((v) => pathsOrKeys.add(v));

    entries.push({
      relativePath: item.relativePath,
      sizeBytes: item.buffer.length,
      sha256: analysis.sha256,
      detectedType: analysis.detectedType,
      entropy: analysis.entropy,
      heuristicScore: analysis.heuristicScore,
      verdict: analysis.preliminaryVerdict,
      findings: analysis.findings,
      iocs: analysis.iocs,
      snippetPreview: inspectableText.slice(0, 1200),
    });
  }

  // Sort flagged files first, then highest score
  entries.sort((a, b) => b.heuristicScore - a.heuristicScore || a.relativePath.localeCompare(b.relativePath));

  const maxScore = entries.length > 0 ? entries[0].heuristicScore : 0;
  const preliminaryVerdict: ThreatVerdict =
    maliciousCount > 0 || maxScore >= 60
      ? 'malicious'
      : suspiciousCount > 0 || maxScore >= 25
      ? 'suspicious'
      : 'clean';

  const flaggedFiles = entries.filter((e) => e.verdict !== 'clean');
  const aiContextLines: string[] = [
    `Direktori Root: ${rootPath}`,
    `Total Berkas Dipindai: ${entries.length} (Dilewati/Batas: ${skippedFiles})`,
    `Ringkasan Awal: ${maliciousCount} Berbahaya, ${suspiciousCount} Mencurigakan, ${cleanCount} Bersih`,
    '',
    'Daftar Berkas (Prioritas Terindikasi):',
  ];

  for (const entry of (flaggedFiles.length > 0 ? flaggedFiles : entries).slice(0, 20)) {
    aiContextLines.push(
      `--- FILE: ${entry.relativePath} | Tipe: ${entry.detectedType} | Skor: ${entry.heuristicScore}/100 | Entropi: ${entry.entropy} ---`
    );
    if (entry.findings.length > 0) {
      aiContextLines.push(
        `Temuan: ${entry.findings.map((f) => `${f.ruleName} (${f.matchedEvidence})`).join(' ; ')}`
      );
    }
    if (entry.snippetPreview) {
      aiContextLines.push(`Cuplikan:\n${entry.snippetPreview.slice(0, 700)}`);
    }
  }

  return {
    summary: {
      rootPath,
      totalFilesScanned: entries.length,
      totalBytes,
      skippedFiles,
      maliciousCount,
      suspiciousCount,
      cleanCount,
      maxEntropy,
      files: entries,
    },
    aggregateStatic: {
      sha256: rootHash.digest('hex'),
      sizeBytes: totalBytes,
      detectedType: `Direktori (${entries.length} berkas)`,
      entropy: maxEntropy,
      heuristicScore: maxScore,
      preliminaryVerdict,
      findings: allFindings.slice(0, 60),
      iocs: {
        urls: Array.from(urls).slice(0, 25),
        ips: Array.from(ips).slice(0, 25),
        domains: Array.from(domains).slice(0, 25),
        emails: Array.from(emails).slice(0, 20),
        pathsOrKeys: Array.from(pathsOrKeys).slice(0, 20),
      },
      extractedStringsPreview: entries.slice(0, 20).map((e) => e.relativePath),
    },
    aiContextText: aiContextLines.join('\n'),
  };
}

export function analyzeStaticUrl(rawUrl: string): {
  analysis: StaticAnalysisResult;
  normalizedUrl: string;
} {
  let normalizedUrl = rawUrl.trim();
  if (!/^https?:\/\//i.test(normalizedUrl)) {
    normalizedUrl = `https://${normalizedUrl}`;
  }

  const buffer = Buffer.from(normalizedUrl, 'utf8');
  const sha256 = computeSha256(buffer);
  const entropy = calculateShannonEntropy(buffer);
  const findings: HeuristicFinding[] = [];
  let heuristicScore = 0;

  let parsed: URL | null = null;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    findings.push({
      id: 'URL-MALFORMED',
      ruleName: 'Malformed URL Structure',
      category: 'Anomali Sintaks',
      severity: 'medium',
      description: 'Format URL tidak standar dan berpotensi menyembunyikan tujuan pengalihan.',
      matchedEvidence: normalizedUrl,
    });
    heuristicScore += 30;
  }

  if (parsed) {
    const hostname = parsed.hostname.toLowerCase();

    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
      findings.push({
        id: 'URL-IP-HOST',
        ruleName: 'Raw IPv4 Hostname',
        category: 'Phishing / C2',
        severity: 'high',
        description: 'Tautan langsung mengarah ke alamat IP mentah tanpa nama domain sah.',
        matchedEvidence: hostname,
      });
      heuristicScore += 40;
    }

    if (hostname.includes('xn--')) {
      findings.push({
        id: 'URL-PUNYCODE',
        ruleName: 'IDN Homograph / Punycode Domain',
        category: 'Spoofing Domain',
        severity: 'high',
        description: 'Domain menggunakan Punycode (xn--) yang kerap dipakai untuk serangan homograph meniru merek resmi.',
        matchedEvidence: hostname,
      });
      heuristicScore += 45;
    }

    if (parsed.username || parsed.password || normalizedUrl.includes('@')) {
      findings.push({
        id: 'URL-USERINFO-TRICK',
        ruleName: 'Userinfo (@) Deception',
        category: 'Manipulasi Tautan',
        severity: 'high',
        description: 'Tautan menyertakan karakter @ untuk mengecoh pengguna mengenai host tujuan sebenarnya.',
        matchedEvidence: normalizedUrl.slice(0, 120),
      });
      heuristicScore += 45;
    }

    if (hostname.split('.').length >= 5) {
      findings.push({
        id: 'URL-DEEP-SUBDOMAIN',
        ruleName: 'Excessive Subdomain Nesting',
        category: 'Phishing',
        severity: 'medium',
        description: 'Struktur subdomain terlalu dalam, pola umum situs phishing yang meniru merek perbankan/cloud.',
        matchedEvidence: hostname,
      });
      heuristicScore += 25;
    }

    if (
      /\.(?:zip|mov|tk|ml|ga|cf|gq|top|xyz|click|work|support)$/i.test(hostname) &&
      /(?:login|verify|secure|update|bank|wallet|signin|account|auth)/i.test(normalizedUrl)
    ) {
      findings.push({
        id: 'URL-PHISH-TLD-KEYWORD',
        ruleName: 'High-Risk TLD with Credential Keyword',
        category: 'Phishing',
        severity: 'high',
        description: 'Kombinasi TLD berisiko dengan kata kunci verifikasi akun atau login.',
        matchedEvidence: normalizedUrl.slice(0, 120),
      });
      heuristicScore += 40;
    }

    if (parsed.protocol === 'http:') {
      findings.push({
        id: 'URL-INSECURE-HTTP',
        ruleName: 'Unencrypted HTTP Transport',
        category: 'Keamanan Transportasi',
        severity: 'low',
        description: 'Tautan tidak menggunakan enkripsi TLS/HTTPS.',
        matchedEvidence: parsed.protocol,
      });
      heuristicScore += 10;
    }

    if (/\.(?:exe|scr|bat|ps1|vbs|hta|msi|apk|iso)$/i.test(parsed.pathname)) {
      findings.push({
        id: 'URL-DIRECT-BINARY',
        ruleName: 'Direct Executable Download Link',
        category: 'Distribusi Malware',
        severity: 'medium',
        description: 'Tautan mengarah langsung ke unduhan berkas eksekusi atau installer.',
        matchedEvidence: parsed.pathname,
      });
      heuristicScore += 30;
    }
  }

  heuristicScore = Math.min(100, heuristicScore);
  const preliminaryVerdict: ThreatVerdict =
    heuristicScore >= 60 ? 'malicious' : heuristicScore >= 25 ? 'suspicious' : 'clean';

  return {
    analysis: {
      sha256,
      sizeBytes: buffer.length,
      detectedType: 'URL / Tautan Web',
      entropy,
      heuristicScore,
      preliminaryVerdict,
      findings,
      iocs: {
        urls: [normalizedUrl],
        ips: parsed && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(parsed.hostname) ? [parsed.hostname] : [],
        domains: parsed ? [parsed.hostname] : [],
        emails: [],
        pathsOrKeys: [],
      },
      extractedStringsPreview: [normalizedUrl],
    },
    normalizedUrl,
  };
}
