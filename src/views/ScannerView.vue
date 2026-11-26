<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRouter } from 'vue-router'
import {
  UploadCloud,
  FileCode2,
  Link2,
  ScanSearch,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Copy,
  Check,
  Trash2,
  Sparkles,
  SlidersHorizontal,
  RefreshCw,
  Download,
  Search,
  Database,
  Radio
} from 'lucide-vue-next'
import { useScannerStore } from '@/stores/scannerStore'
import { useRulesStore } from '@/stores/rulesStore'
import { useAuthStore } from '@/stores/authStore'
import { SAMPLE_TEST_PAYLOADS } from '@/engine/defaultRules'

const router = useRouter()
const scannerStore = useScannerStore()
const rulesStore = useRulesStore()
const authStore = useAuthStore()

const activeTab = ref('file') // 'file' | 'payload' | 'url'
const dragActive = ref(false)
const selectedFile = ref(null)

const payloadName = ref('script_suspicious.ps1')
const payloadContent = ref('')
const urlInput = ref('')

const copiedHash = ref(false)
const localError = ref('')
const resultSectionRef = ref(null)

// Filter Riwayat Pemindaian
const historySearch = ref('')
const historyTypeFilter = ref('all')
const historyVerdictFilter = ref('all')
const historyUploaderFilter = ref('all')

const canViewAllUsers = computed(() => authStore.hasPermission('scanner:history_all'))

const filteredHistory = computed(() => {
  const q = historySearch.value.trim().toLowerCase()
  return scannerStore.visibleHistory.filter((row) => {
    if (historyTypeFilter.value !== 'all' && row.target_type !== historyTypeFilter.value) {
      return false
    }
    if (historyVerdictFilter.value !== 'all' && row.verdict !== historyVerdictFilter.value) {
      return false
    }
    if (
      canViewAllUsers.value &&
      historyUploaderFilter.value !== 'all' &&
      row.user_email !== historyUploaderFilter.value
    ) {
      return false
    }
    if (!q) return true
    return (
      (row.target_name || '').toLowerCase().includes(q) ||
      (row.user_email || '').toLowerCase().includes(q) ||
      (row.user_name || '').toLowerCase().includes(q) ||
      (row.sha256 || '').toLowerCase().includes(q)
    )
  })
})

onMounted(async () => {
  await scannerStore.loadHistory()
  scannerStore.subscribeRealtime()
})

onUnmounted(() => {
  scannerStore.unsubscribeRealtime()
})

function handleFileInput(event) {
  const file = event.target.files?.[0]
  if (file) {
    selectedFile.value = file
    localError.value = ''
  }
}

function handleDrop(event) {
  dragActive.value = false
  const file = event.dataTransfer?.files?.[0]
  if (file) {
    selectedFile.value = file
    localError.value = ''
  }
}

async function startFileScan() {
  if (!selectedFile.value) {
    localError.value = 'Pilih atau seret satu berkas terlebih dahulu.'
    return
  }
  localError.value = ''
  try {
    await scannerStore.scanFile(selectedFile.value)
  } catch (err) {
    localError.value = err?.message || 'Gagal memindai berkas.'
  }
}

async function startPayloadScan() {
  localError.value = ''
  try {
    await scannerStore.scanPayload({
      targetType: 'payload',
      targetName: payloadName.value || 'Payload Skrip',
      content: payloadContent.value
    })
  } catch (err) {
    localError.value = err?.message || 'Gagal memindai payload.'
  }
}

async function startUrlScan() {
  localError.value = ''
  try {
    await scannerStore.scanPayload({
      targetType: 'url',
      targetName: urlInput.value.trim().slice(0, 64) || 'URL Target',
      content: urlInput.value
    })
  } catch (err) {
    localError.value = err?.message || 'Gagal memindai URL.'
  }
}

async function loadAndScanSample(sample) {
  localError.value = ''
  if (sample.targetType === 'url') {
    activeTab.value = 'url'
    urlInput.value = sample.content
    await startUrlScan()
  } else {
    activeTab.value = 'payload'
    payloadName.value = sample.targetName
    payloadContent.value = sample.content
    await startPayloadScan()
  }
}

function inspectHistoryItem(item) {
  scannerStore.lastResult = item
  resultSectionRef.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

async function handleDeleteRow(row) {
  if (!confirm(`Hapus riwayat pemindaian "${row.target_name}" oleh ${row.user_email}?`)) return
  try {
    await scannerStore.deleteScanLog(row.id)
  } catch (err) {
    localError.value = err?.message || 'Gagal menghapus riwayat.'
  }
}

function exportCsv() {
  const headers = [
    'Waktu',
    'Pengunggah',
    'Email',
    'Tipe',
    'Nama Target',
    'Ukuran (Bytes)',
    'Skor Risiko',
    'Status',
    'Rekomendasi Aksi',
    'Rule Terpicu',
    'SHA-256'
  ]
  const escapeCsv = (val) => `"${String(val ?? '').replace(/"/g, '""')}"`
  const rows = filteredHistory.value.map((r) => [
    r.scanned_at,
    r.user_name || '',
    r.user_email || '',
    r.target_type,
    r.target_name,
    r.file_size,
    r.risk_score,
    r.verdict,
    r.recommended_action,
    (r.matched_rules || []).map((m) => m.code).join('; '),
    r.sha256 || ''
  ])

  const csvContent = [headers, ...rows].map((line) => line.map(escapeCsv).join(',')).join('\n')
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `riwayat-scan-malware-${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

async function copyHash(hash) {
  try {
    await navigator.clipboard.writeText(hash)
    copiedHash.value = true
    setTimeout(() => {
      copiedHash.value = false
    }, 1800)
  } catch {
    // ignore
  }
}

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

function formatTime(iso) {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  })
}

function scoreColor(score) {
  if (score >= 80) return '#ef4444'
  if (score >= 50) return '#f97316'
  if (score >= 20) return '#f59e0b'
  return '#10b981'
}

function verdictText(verdict) {
  const map = {
    clean: 'Aman',
    suspicious: 'Mencurigakan',
    malicious: 'Berbahaya',
    critical: 'Kritis'
  }
  return map[verdict] || verdict
}
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">Pendeteksi Malware (Rule-Base Scanner)</h1>
        <p class="page-subtitle">
          Evaluasi berkas, skrip/payload, dan URL terhadap
          <strong>{{ rulesStore.activeRulesCount }} rule aktif</strong>. Setiap hasil otomatis
          disimpan ke riwayat pemindaian.
        </p>
      </div>
      <button v-permission="'rules:view'" class="btn btn-secondary" @click="router.push('/rules')">
        <SlidersHorizontal :size="16" />
        Atur Rule-Base ({{ rulesStore.activeRulesCount }})
      </button>
    </div>

    <!-- Banner Error Sinkronisasi Supabase jika ada -->
    <div
      v-if="scannerStore.syncStatus === 'error'"
      class="alert alert-danger"
      style="margin-bottom: 16px"
    >
      <AlertTriangle :size="17" style="flex-shrink: 0; margin-top: 1px" />
      <div>
        <strong>Gagal Menyinkronkan ke Supabase:</strong> {{ scannerStore.syncMessage }}
        <div style="margin-top: 4px; font-size: 12px; opacity: 0.9">
          Pastikan Anda sudah menjalankan script terbaru <code>supabase/schema.sql</code> di
          Supabase SQL Editor.
        </div>
      </div>
    </div>

    <!-- Sampel Uji Cepat -->
    <div class="card sample-bar" style="margin-bottom: 20px">
      <div class="sample-title">
        <Sparkles :size="16" style="color: #38bdf8" />
        <span>Uji Cepat Sampel Malware &amp; Payload:</span>
      </div>
      <div class="sample-chips">
        <button
          v-for="sample in SAMPLE_TEST_PAYLOADS"
          :key="sample.id"
          class="sample-btn"
          @click="loadAndScanSample(sample)"
        >
          <span>{{ sample.label }}</span>
          <span
            class="badge"
            :class="
              sample.badge === 'Kritis'
                ? 'badge-critical'
                : sample.badge === 'Berbahaya'
                  ? 'badge-malicious'
                  : sample.badge === 'Mencurigakan'
                    ? 'badge-suspicious'
                    : 'badge-clean'
            "
          >
            {{ sample.badge }}
          </span>
        </button>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 22px">
      <!-- Kolom Kiri: Panel Input Pemindaian -->
      <div class="card">
        <div class="tab-bar">
          <button
            class="tab-btn"
            :class="{ active: activeTab === 'file' }"
            @click="activeTab = 'file'"
          >
            <UploadCloud :size="15" />
            Pindai Berkas
          </button>
          <button
            class="tab-btn"
            :class="{ active: activeTab === 'payload' }"
            @click="activeTab = 'payload'"
          >
            <FileCode2 :size="15" />
            Skrip / Payload
          </button>
          <button
            class="tab-btn"
            :class="{ active: activeTab === 'url' }"
            @click="activeTab = 'url'"
          >
            <Link2 :size="15" />
            Pindai URL
          </button>
        </div>

        <div v-if="localError" class="alert alert-danger" style="margin-bottom: 14px">
          <AlertTriangle :size="16" style="flex-shrink: 0" />
          <span>{{ localError }}</span>
        </div>

        <!-- Tab 1: Upload Berkas -->
        <div v-if="activeTab === 'file'">
          <label
            class="dropzone"
            :class="{ active: dragActive }"
            @dragover.prevent="dragActive = true"
            @dragleave.prevent="dragActive = false"
            @drop.prevent="handleDrop"
          >
            <input type="file" class="hidden-input" @change="handleFileInput" />
            <UploadCloud :size="34" class="drop-icon" />
            <div class="drop-title">
              {{ selectedFile ? selectedFile.name : 'Seret berkas ke sini atau klik untuk memilih' }}
            </div>
            <div class="drop-sub">
              {{
                selectedFile
                  ? `Ukuran: ${formatBytes(selectedFile.size)} • Siap dipindai & disimpan ke riwayat`
                  : 'Mendukung semua format (.txt, .js, .ps1, .php, .pdf, .exe, dll). Analisis konten lokal, laporan hasil otomatis tersimpan ke database.'
              }}
            </div>
          </label>

          <button
            class="btn btn-primary"
            style="width: 100%; margin-top: 14px"
            :disabled="!selectedFile || scannerStore.isScanning"
            @click="startFileScan"
          >
            <ScanSearch :size="17" />
            {{ scannerStore.isScanning ? 'Memindai...' : 'Mulai Pindai Berkas' }}
          </button>
        </div>

        <!-- Tab 2: Payload / Skrip -->
        <div v-else-if="activeTab === 'payload'">
          <div class="form-group">
            <label class="form-label">Nama Target / Berkas Simulasi</label>
            <input
              v-model="payloadName"
              class="input"
              placeholder="mis. invoice.pdf.exe atau payload.ps1"
            />
          </div>
          <div class="form-group">
            <label class="form-label">Konten Skrip / Kode / String Uji</label>
            <textarea
              v-model="payloadContent"
              class="textarea mono"
              rows="6"
              placeholder="Tempel perintah PowerShell, JavaScript, PHP, atau string EICAR di sini..."
            ></textarea>
          </div>
          <button
            class="btn btn-primary"
            style="width: 100%"
            :disabled="scannerStore.isScanning"
            @click="startPayloadScan"
          >
            <ScanSearch :size="17" />
            {{ scannerStore.isScanning ? 'Memindai...' : 'Analisis Payload dengan Rule-Base' }}
          </button>
        </div>

        <!-- Tab 3: URL -->
        <div v-else>
          <div class="form-group">
            <label class="form-label">URL yang Ingin Diperiksa</label>
            <input
              v-model="urlInput"
              class="input mono"
              placeholder="https://contoh-tautan-mencurigakan.xyz/login"
            />
          </div>
          <p class="hint-text">
            Mesin rule-base akan memeriksa alamat IP mentah, punycode (<code>xn--</code>), pola
            phishing kredensial, serta signature berbahaya lainnya.
          </p>
          <button
            class="btn btn-primary"
            style="width: 100%"
            :disabled="scannerStore.isScanning"
            @click="startUrlScan"
          >
            <ScanSearch :size="17" />
            {{ scannerStore.isScanning ? 'Memindai...' : 'Periksa Keamanan URL' }}
          </button>
        </div>
      </div>

      <!-- Kolom Kanan: Laporan Hasil Analisis -->
      <div ref="resultSectionRef" class="card">
        <div class="card-header">
          <h3 class="card-title">
            <ShieldAlert
              v-if="scannerStore.lastResult && scannerStore.lastResult.verdict !== 'clean'"
              :size="18"
              style="color: #f87171"
            />
            <ShieldCheck v-else :size="18" style="color: #34d399" />
            Hasil Analisis Forensik
          </h3>
          <span
            v-if="scannerStore.lastResult"
            class="badge"
            :class="`badge-${scannerStore.lastResult.verdict}`"
          >
            {{ verdictText(scannerStore.lastResult.verdict) }}
          </span>
        </div>

        <div v-if="!scannerStore.lastResult" class="empty-state">
          Belum ada target dipindai pada sesi ini. Unggah berkas atau klik salah satu
          <strong>Sampel Uji</strong> di atas, atau klik <strong>Lihat Detail</strong> pada
          tabel riwayat di bawah.
        </div>

        <div v-else class="result-body">
          <!-- Risk Score Meter -->
          <div class="score-panel">
            <div class="score-top">
              <div>
                <div class="result-target">{{ scannerStore.lastResult.target_name }}</div>
                <div class="result-action">
                  Pengunggah: <strong>{{ scannerStore.lastResult.user_name || scannerStore.lastResult.user_email }}</strong>
                  ({{ scannerStore.lastResult.user_email }})
                </div>
                <div class="result-action">
                  Rekomendasi Aksi: <strong>{{ scannerStore.lastResult.recommended_action }}</strong>
                </div>
              </div>
              <div
                class="score-number mono"
                :style="{ color: scoreColor(scannerStore.lastResult.risk_score) }"
              >
                {{ scannerStore.lastResult.risk_score }}<span>/100</span>
              </div>
            </div>
            <div class="score-bar-track">
              <div
                class="score-bar-fill"
                :style="{
                  width: `${scannerStore.lastResult.risk_score}%`,
                  background: scoreColor(scannerStore.lastResult.risk_score)
                }"
              ></div>
            </div>
          </div>

          <!-- Forensik Metadata -->
          <div class="forensic-grid">
            <div class="forensic-box">
              <span class="forensic-label">Entropi Shannon</span>
              <span class="forensic-val mono">{{ scannerStore.lastResult.entropy }} / 8.0</span>
            </div>
            <div class="forensic-box">
              <span class="forensic-label">Ukuran Target</span>
              <span class="forensic-val mono">{{ formatBytes(scannerStore.lastResult.file_size) }}</span>
            </div>
            <div class="forensic-box">
              <span class="forensic-label">Rule Dievaluasi</span>
              <span class="forensic-val mono">{{ scannerStore.lastResult.rules_evaluated || rulesStore.activeRulesCount }} rule</span>
            </div>
            <div class="forensic-box">
              <span class="forensic-label">Waktu Pindai</span>
              <span class="forensic-val mono">{{ formatTime(scannerStore.lastResult.scanned_at) }}</span>
            </div>
          </div>

          <!-- SHA-256 -->
          <div class="hash-box">
            <div class="hash-label">SHA-256 Fingerprint</div>
            <div class="hash-row">
              <code class="hash-value">{{ scannerStore.lastResult.sha256 }}</code>
              <button
                class="btn-icon"
                title="Salin SHA-256"
                @click="copyHash(scannerStore.lastResult.sha256)"
              >
                <Check v-if="copiedHash" :size="14" style="color: #34d399" />
                <Copy v-else :size="14" />
              </button>
            </div>
          </div>

          <!-- Daftar Rule yang Cocok -->
          <div class="matched-section">
            <div class="matched-header">
              Rule Terpicu ({{ scannerStore.lastResult.matched_rules?.length || 0 }})
            </div>

            <div
              v-if="!scannerStore.lastResult.matched_rules?.length"
              class="alert alert-success"
            >
              <ShieldCheck :size="16" style="flex-shrink: 0" />
              <span>Tidak ada indikator malware yang cocok dengan seluruh rule aktif.</span>
            </div>

            <div v-else class="matched-list">
              <div
                v-for="hit in scannerStore.lastResult.matched_rules"
                :key="hit.id"
                class="matched-item"
              >
                <div class="matched-top">
                  <span class="mono rule-code">{{ hit.code }}</span>
                  <strong class="matched-name">{{ hit.name }}</strong>
                  <span class="badge" :class="`badge-${hit.severity}`">{{ hit.severity }}</span>
                </div>
                <div class="matched-meta">
                  Bobot: +{{ hit.weight }} • Aksi: <strong>{{ hit.action.toUpperCase() }}</strong>
                </div>
                <div class="matched-evidence mono">{{ hit.evidence }}</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Tabel Riwayat Pemindaian Tersimpan -->
    <div class="card">
      <div class="card-header history-header">
        <div>
          <div class="history-title-row">
            <h3 class="card-title">Riwayat Pemindaian Malware</h3>
            <span
              v-if="scannerStore.syncStatus === 'synced'"
              class="badge badge-clean"
              title="Riwayat tersimpan di tabel public.scan_logs Supabase"
            >
              <Database :size="12" />
              Tersimpan di Supabase
            </span>
            <span
              v-if="scannerStore.realtimeConnected"
              class="badge badge-analyst"
              title="Otomatis memperbarui saat pengguna lain mengunggah file"
            >
              <Radio :size="12" />
              Live
            </span>
          </div>
          <span class="history-scope">
            {{
              canViewAllUsers
                ? `Menampilkan riwayat file yang diunggah SELURUH pengguna (${filteredHistory.length} dari ${scannerStore.visibleHistory.length} catatan)`
                : `Menampilkan riwayat pemindaian milik akun Anda saja (${filteredHistory.length} catatan)`
            }}
          </span>
        </div>

        <div class="history-actions">
          <button
            class="btn btn-secondary btn-sm"
            :disabled="scannerStore.loadingHistory"
            @click="scannerStore.loadHistory()"
          >
            <RefreshCw :size="14" :class="{ spin: scannerStore.loadingHistory }" />
            Muat Ulang
          </button>
          <button
            v-if="canViewAllUsers && filteredHistory.length > 0"
            class="btn btn-secondary btn-sm"
            @click="exportCsv"
          >
            <Download :size="14" />
            Ekspor CSV
          </button>
        </div>
      </div>

      <!-- Filter Bar Riwayat -->
      <div class="history-filters">
        <div class="search-wrap">
          <Search :size="15" class="search-ic" />
          <input
            v-model="historySearch"
            class="input search-inp"
            placeholder="Cari nama file, SHA-256, atau email pengunggah..."
          />
        </div>

        <select v-model="historyTypeFilter" class="select filter-sel">
          <option value="all">Semua Tipe</option>
          <option value="file">Berkas (File)</option>
          <option value="payload">Skrip / Payload</option>
          <option value="url">URL</option>
        </select>

        <select v-model="historyVerdictFilter" class="select filter-sel">
          <option value="all">Semua Status</option>
          <option value="critical">Kritis</option>
          <option value="malicious">Berbahaya</option>
          <option value="suspicious">Mencurigakan</option>
          <option value="clean">Aman</option>
        </select>

        <select
          v-if="canViewAllUsers"
          v-model="historyUploaderFilter"
          class="select filter-sel uploader-sel"
        >
          <option value="all">Semua Pengunggah ({{ scannerStore.uniqueUploaders.length }})</option>
          <option v-for="u in scannerStore.uniqueUploaders" :key="u.email" :value="u.email">
            {{ u.name }} ({{ u.email }})
          </option>
        </select>
      </div>

      <div v-if="filteredHistory.length === 0" class="empty-state">
        {{
          scannerStore.visibleHistory.length === 0
            ? 'Belum ada catatan pemindaian tersimpan.'
            : 'Tidak ada riwayat yang sesuai dengan filter pencarian.'
        }}
      </div>

      <div v-else class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Waktu</th>
              <th>File / Target</th>
              <th>Tipe</th>
              <th>Diunggah Oleh</th>
              <th>Skor Risiko</th>
              <th>Rule Cocok</th>
              <th>Status</th>
              <th>Aksi</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="row in filteredHistory"
              :key="row.id"
              :class="{ selectedRow: scannerStore.lastResult?.id === row.id }"
            >
              <td class="cell-muted">{{ formatTime(row.scanned_at) }}</td>
              <td>
                <div style="font-weight: 500">{{ row.target_name }}</div>
                <div class="cell-muted mono" style="font-size: 11px">
                  {{ formatBytes(row.file_size) }} • {{ row.sha256?.slice(0, 16) }}...
                </div>
              </td>
              <td>
                <span class="badge badge-viewer">{{ row.target_type }}</span>
              </td>
              <td>
                <div style="font-weight: 500; font-size: 12.5px">
                  {{ row.user_name || row.user_email?.split('@')[0] }}
                  <span v-if="row.user_email === authStore.user?.email" class="own-pill">Anda</span>
                </div>
                <div class="cell-muted" style="font-size: 11.5px">{{ row.user_email }}</div>
              </td>
              <td class="mono" :style="{ color: scoreColor(row.risk_score), fontWeight: 700 }">
                {{ row.risk_score }}/100
              </td>
              <td class="mono">{{ row.matched_rules?.length || 0 }}</td>
              <td>
                <span class="badge" :class="`badge-${row.verdict}`">
                  {{ verdictText(row.verdict) }}
                </span>
              </td>
              <td>
                <div class="action-btns">
                  <button class="btn btn-secondary btn-sm" @click="inspectHistoryItem(row)">
                    Detail
                  </button>
                  <button
                    v-if="authStore.currentRole === 'admin'"
                    class="btn-icon danger-icon"
                    title="Hapus catatan ini dari database"
                    @click="handleDeleteRow(row)"
                  >
                    <Trash2 :size="14" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.sample-bar {
  padding: 14px 18px;
}

.sample-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 10px;
}

.sample-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.sample-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 9px;
  border: 1px solid var(--border-subtle);
  background: #0c1322;
  color: var(--text-primary);
  font-size: 12.5px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.sample-btn:hover {
  border-color: rgba(56, 189, 248, 0.5);
  background: #152238;
}

.tab-bar {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px;
  padding: 4px;
  background: #0c1322;
  border-radius: 10px;
  border: 1px solid var(--border-subtle);
  margin-bottom: 16px;
}

.tab-btn {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 8px 10px;
  border: none;
  border-radius: 7px;
  background: transparent;
  color: var(--text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tab-btn.active {
  background: rgba(56, 189, 248, 0.16);
  color: #7dd3fc;
}

.dropzone {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 36px 20px;
  border: 1.5px dashed var(--border-strong);
  border-radius: 12px;
  background: #0c1322;
  cursor: pointer;
  transition: all 0.18s ease;
}

.dropzone:hover,
.dropzone.active {
  border-color: var(--accent-primary);
  background: rgba(56, 189, 248, 0.07);
}

.hidden-input {
  display: none;
}

.drop-icon {
  color: #38bdf8;
  margin-bottom: 10px;
}

.drop-title {
  font-weight: 600;
  font-size: 14px;
  margin-bottom: 4px;
  word-break: break-all;
}

.drop-sub {
  font-size: 12px;
  color: var(--text-muted);
  max-width: 390px;
}

.hint-text {
  font-size: 12.5px;
  color: var(--text-secondary);
  margin: 0 0 16px;
}

.score-panel {
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  border-radius: 10px;
  padding: 14px;
  margin-bottom: 14px;
}

.score-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 10px;
}

.result-target {
  font-weight: 600;
  font-size: 14.5px;
  word-break: break-all;
}

.result-action {
  font-size: 12px;
  color: var(--text-secondary);
  margin-top: 2px;
}

.score-number {
  font-size: 26px;
  font-weight: 700;
  white-space: nowrap;
}

.score-number span {
  font-size: 13px;
  color: var(--text-muted);
}

.score-bar-track {
  height: 8px;
  border-radius: 99px;
  background: #1e293b;
  overflow: hidden;
}

.score-bar-fill {
  height: 100%;
  border-radius: 99px;
  transition: width 0.35s ease;
}

.forensic-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 10px;
  margin-bottom: 12px;
}

.forensic-box {
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 9px 11px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.forensic-label {
  font-size: 11px;
  color: var(--text-muted);
}

.forensic-val {
  font-size: 12.5px;
  font-weight: 600;
}

.hash-box {
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 14px;
}

.hash-label {
  font-size: 11px;
  color: var(--text-muted);
  margin-bottom: 4px;
}

.hash-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.hash-value {
  font-size: 11.5px;
  color: #7dd3fc;
  word-break: break-all;
  flex: 1;
}

.matched-header {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 10px;
}

.matched-list {
  display: grid;
  gap: 9px;
  max-height: 260px;
  overflow-y: auto;
}

.matched-item {
  background: rgba(239, 68, 68, 0.06);
  border: 1px solid rgba(239, 68, 68, 0.25);
  border-radius: 9px;
  padding: 10px 12px;
}

.matched-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.rule-code {
  font-size: 11.5px;
  padding: 2px 6px;
  border-radius: 5px;
  background: rgba(148, 163, 184, 0.16);
  color: #e2e8f0;
}

.matched-name {
  font-size: 13px;
  flex: 1;
}

.matched-meta {
  font-size: 11.5px;
  color: var(--text-secondary);
  margin-top: 4px;
}

.matched-evidence {
  margin-top: 6px;
  font-size: 11.5px;
  padding: 6px 8px;
  border-radius: 6px;
  background: #090e1a;
  color: #fca5a5;
  word-break: break-all;
}

.history-header {
  flex-wrap: wrap;
  align-items: flex-start;
}

.history-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 3px;
}

.history-scope {
  font-size: 12px;
  color: var(--text-muted);
}

.history-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.history-filters {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 14px;
}

.search-wrap {
  position: relative;
  flex: 1;
  min-width: 220px;
}

.search-ic {
  position: absolute;
  left: 11px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-muted);
}

.search-inp {
  padding-left: 34px;
}

.filter-sel {
  width: 155px;
}

.uploader-sel {
  width: 230px;
}

.selectedRow {
  background: rgba(56, 189, 248, 0.08) !important;
}

.own-pill {
  margin-left: 5px;
  font-size: 10px;
  padding: 1px 6px;
  border-radius: 99px;
  background: rgba(16, 185, 129, 0.16);
  color: #34d399;
}

.action-btns {
  display: flex;
  align-items: center;
  gap: 6px;
}

.danger-icon:hover {
  color: #f87171;
  border-color: rgba(239, 68, 68, 0.4);
}

.cell-muted {
  color: var(--text-secondary);
  font-size: 12.5px;
}

.spin {
  animation: spin 0.9s linear infinite;
}

@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
</style>
