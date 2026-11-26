/**
 * SentinelGuard Rule-Base & Malware Detection Engine
 * Berjalan sepenuhnya secara real-time di sisi klien (Web Crypto API + Rule Engine)
 */

export async function computeSha256(input) {
  let buffer
  if (input instanceof ArrayBuffer) {
    buffer = input
  } else if (ArrayBuffer.isView(input)) {
    buffer = input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength)
  } else {
    buffer = new TextEncoder().encode(String(input || ''))
  }

  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer)
    const hashArray = Array.from(new Uint8Array(hashBuffer))
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('')
  }

  // Fallback sederhana jika Web Crypto tidak tersedia (non-HTTPS LAN)
  const bytes = new Uint8Array(buffer)
  let h1 = 0xdeadbeef
  let h2 = 0x41c6ce57
  for (let i = 0; i < bytes.length; i++) {
    h1 = Math.imul(h1 ^ bytes[i], 2654435761)
    h2 = Math.imul(h2 ^ bytes[i], 1597334677)
  }
  return (
    (h1 >>> 0).toString(16).padStart(8, '0') +
    (h2 >>> 0).toString(16).padStart(8, '0')
  ).repeat(4)
}

export function calculateShannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0
  const freq = new Uint32Array(256)
  for (let i = 0; i < bytes.length; i++) {
    freq[bytes[i]]++
  }
  let entropy = 0
  const len = bytes.length
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue
    const p = freq[i] / len
    entropy -= p * Math.log2(p)
  }
  return Number(entropy.toFixed(2))
}

export function detectMagicBytesMismatch(fileName, bytes) {
  if (!fileName || !bytes || bytes.length < 4) return null
  const lower = fileName.toLowerCase()
  const safeDocOrImageExt = [
    '.pdf',
    '.txt',
    '.csv',
    '.json',
    '.png',
    '.jpg',
    '.jpeg',
    '.gif',
    '.doc',
    '.docx',
    '.xls',
    '.xlsx'
  ]
  const claimsSafeExt = safeDocOrImageExt.some((ext) => lower.endsWith(ext))
  if (!claimsSafeExt) return null

  // Windows PE Executable ("MZ")
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return 'Header biner Windows PE/EXE (MZ) ditemukan pada file berekstensi aman'
  }
  // Linux ELF Executable (0x7F E L F)
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return 'Header biner Linux ELF ditemukan pada file berekstensi aman'
  }
  // Unix Shell Shebang ("#!")
  if (bytes[0] === 0x23 && bytes[1] === 0x21) {
    return 'Header skrip eksekusi (#!) ditemukan pada file dokumen/gambar'
  }
  return null
}

function extractSnippet(text, index, matchLength) {
  if (!text) return ''
  const start = Math.max(0, index - 24)
  const end = Math.min(text.length, index + matchLength + 36)
  const prefix = start > 0 ? '...' : ''
  const suffix = end < text.length ? '...' : ''
  return `${prefix}${text.slice(start, end).replace(/\s+/g, ' ')}${suffix}`
}

export function evaluateSingleRule(rule, context) {
  if (!rule.enabled) return null

  const {
    targetName = '',
    textContent = '',
    bytes = new Uint8Array(),
    fileSize = 0,
    sha256 = '',
    entropy = 0
  } = context

  const combinedText = `${targetName}\n${textContent}`

  try {
    switch (rule.condition_type) {
      case 'contains': {
        if (!rule.pattern) return null
        const idx = combinedText.toLowerCase().indexOf(rule.pattern.toLowerCase())
        if (idx !== -1) {
          return {
            matched: true,
            evidence: extractSnippet(combinedText, idx, rule.pattern.length)
          }
        }
        return null
      }

      case 'regex': {
        if (!rule.pattern) return null
        const regex = new RegExp(rule.pattern, 'i')
        const match = regex.exec(combinedText)
        if (match) {
          return {
            matched: true,
            evidence: extractSnippet(combinedText, match.index, match[0].length)
          }
        }
        return null
      }

      case 'hash_match': {
        if (!sha256 || !rule.pattern) return null
        const hashes = rule.pattern
          .split(/[,\n\s]+/)
          .map((h) => h.trim().toLowerCase())
          .filter(Boolean)
        if (hashes.includes(sha256.toLowerCase())) {
          return {
            matched: true,
            evidence: `SHA-256 cocok: ${sha256}`
          }
        }
        return null
      }

      case 'extension': {
        if (!targetName || !rule.pattern) return null
        const lowerName = targetName.toLowerCase().trim()
        const exts = rule.pattern
          .split(',')
          .map((e) => e.trim().toLowerCase())
          .filter(Boolean)
        const hit = exts.find((ext) => lowerName.endsWith(ext))
        if (hit) {
          return {
            matched: true,
            evidence: `Ekstensi berisiko terdeteksi: ${hit} (${targetName})`
          }
        }
        return null
      }

      case 'double_extension': {
        if (!targetName || !rule.pattern) return null
        const regex = new RegExp(rule.pattern, 'i')
        const match = regex.exec(targetName.trim())
        if (match) {
          return {
            matched: true,
            evidence: `Penyamaran ekstensi ganda: "${match[0]}" pada ${targetName}`
          }
        }
        return null
      }

      case 'entropy_gt': {
        const threshold = Number.parseFloat(rule.pattern)
        if (Number.isNaN(threshold)) return null
        // Abaikan format media/arsip terkompresi standar agar meminimalkan false positive
        const compressedExts = ['.png', '.jpg', '.jpeg', '.webp', '.mp4', '.mp3', '.zip', '.gz', '.woff2']
        const isCompressed = compressedExts.some((ext) =>
          targetName.toLowerCase().endsWith(ext)
        )
        if (!isCompressed && bytes.length >= 64 && entropy > threshold) {
          return {
            matched: true,
            evidence: `Entropi Shannon ${entropy} melebihi ambang ${threshold}`
          }
        }
        return null
      }

      case 'magic_mismatch': {
        const mismatchReason = detectMagicBytesMismatch(targetName, bytes)
        if (mismatchReason) {
          return {
            matched: true,
            evidence: mismatchReason
          }
        }
        return null
      }

      case 'file_size_gt': {
        const thresholdMb = Number.parseFloat(rule.pattern)
        if (Number.isNaN(thresholdMb)) return null
        const sizeMb = fileSize / (1024 * 1024)
        if (sizeMb > thresholdMb) {
          return {
            matched: true,
            evidence: `Ukuran berkas ${sizeMb.toFixed(2)} MB melebihi batas ${thresholdMb} MB`
          }
        }
        return null
      }

      default:
        return null
    }
  } catch (err) {
    console.warn(`Rule ${rule.code} error:`, err)
    return null
  }
}

export function determineVerdict(riskScore, matchedRules) {
  const hasBlock = matchedRules.some((r) => r.action === 'block' || r.severity === 'critical')
  const hasQuarantine = matchedRules.some((r) => r.action === 'quarantine')

  if (riskScore >= 80 || (hasBlock && riskScore >= 65)) {
    return {
      verdict: 'critical',
      verdictLabel: 'Kritis (Malware Terdeteksi)',
      recommendedAction: 'Blokir & Hapus Segera'
    }
  }
  if (riskScore >= 50 || hasQuarantine) {
    return {
      verdict: 'malicious',
      verdictLabel: 'Berbahaya',
      recommendedAction: 'Karantina Berkas / Payload'
    }
  }
  if (riskScore >= 20 || matchedRules.length > 0) {
    return {
      verdict: 'suspicious',
      verdictLabel: 'Mencurigakan',
      recommendedAction: 'Tinjau Manual (Alert)'
    }
  }
  return {
    verdict: 'clean',
    verdictLabel: 'Aman (Tidak Ada Ancaman)',
    recommendedAction: 'Izinkan'
  }
}

export async function runMalwareScan({ targetType, targetName, textContent = '', bytes = null, fileSize = 0 }, rules = []) {
  const startedAt = performance.now()
  const encoder = new TextEncoder()
  const byteArray = bytes instanceof Uint8Array ? bytes : encoder.encode(textContent)
  const resolvedSize = fileSize || byteArray.byteLength

  let resolvedText = textContent
  if (!resolvedText && byteArray.length > 0) {
    // Decode hingga 512KB pertama untuk inspeksi teks/signature
    const slice = byteArray.slice(0, 512 * 1024)
    resolvedText = new TextDecoder('utf-8', { fatal: false }).decode(slice)
  }

  const [sha256] = await Promise.all([computeSha256(byteArray)])
  const entropy = calculateShannonEntropy(byteArray)

  const context = {
    targetType,
    targetName,
    textContent: resolvedText,
    bytes: byteArray,
    fileSize: resolvedSize,
    sha256,
    entropy
  }

  const activeRules = rules.filter((r) => r.enabled)
  const matchedRules = []

  for (const rule of activeRules) {
    const result = evaluateSingleRule(rule, context)
    if (result?.matched) {
      matchedRules.push({
        id: rule.id,
        code: rule.code,
        name: rule.name,
        category: rule.category,
        severity: rule.severity,
        weight: Number(rule.weight) || 20,
        action: rule.action,
        evidence: result.evidence
      })
    }
  }

  const rawScore = matchedRules.reduce((acc, item) => acc + item.weight, 0)
  const riskScore = Math.min(100, rawScore)
  const { verdict, verdictLabel, recommendedAction } = determineVerdict(riskScore, matchedRules)
  const durationMs = Math.max(1, Math.round(performance.now() - startedAt))

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    target_type: targetType,
    target_name: targetName,
    file_size: resolvedSize,
    sha256,
    entropy,
    risk_score: riskScore,
    verdict,
    verdict_label: verdictLabel,
    recommended_action: recommendedAction,
    matched_rules: matchedRules,
    rules_evaluated: activeRules.length,
    duration_ms: durationMs,
    scanned_at: new Date().toISOString()
  }
}

export async function testRuleAgainstSample(rule, sampleText = '', sampleFileName = 'sample.txt') {
  const bytes = new TextEncoder().encode(sampleText)
  const sha256 = await computeSha256(bytes)
  const entropy = calculateShannonEntropy(bytes)

  const evalResult = evaluateSingleRule(
    { ...rule, enabled: true },
    {
      targetName: sampleFileName,
      textContent: sampleText,
      bytes,
      fileSize: bytes.byteLength,
      sha256,
      entropy
    }
  )

  return {
    matched: Boolean(evalResult?.matched),
    evidence: evalResult?.evidence || 'Tidak cocok dengan sampel uji.',
    sha256,
    entropy
  }
}

