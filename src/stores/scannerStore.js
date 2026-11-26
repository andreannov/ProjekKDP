import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { runMalwareScan } from '@/engine/ruleEngine'
import { supabase } from '@/lib/supabase'
import { useAuthStore } from './authStore'
import { useRulesStore } from './rulesStore'

const STORAGE_KEY = 'sg_scan_history_v1'

function loadLocalHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    return raw ? JSON.parse(raw) : []
  } catch {
    return []
  }
}

function saveLocalHistory(items) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 200)))
  } catch {
    // ignore quota error
  }
}

function normalizeScanRecord(row) {
  return {
    ...row,
    matched_rules: Array.isArray(row.matched_rules) ? row.matched_rules : [],
    risk_score: Number(row.risk_score) || 0,
    entropy: Number(row.entropy) || 0,
    file_size: Number(row.file_size) || 0,
    user_name: row.user_name || row.user_email?.split('@')[0] || 'Pengguna'
  }
}

export const useScannerStore = defineStore('scanner', () => {
  const history = ref(loadLocalHistory().map(normalizeScanRecord))
  const lastResult = ref(null)
  const isScanning = ref(false)
  const loadingHistory = ref(false)
  const errorMessage = ref('')
  const syncStatus = ref('idle') // 'idle' | 'synced' | 'local' | 'error'
  const syncMessage = ref('')
  const realtimeConnected = ref(false)

  let realtimeChannel = null

  const visibleHistory = computed(() => {
    const authStore = useAuthStore()
    if (!authStore.user) return []
    if (authStore.hasPermission('scanner:history_all')) {
      return history.value
    }
    return history.value.filter(
      (item) => item.user_id === authStore.user.id || item.user_email === authStore.user.email
    )
  })

  const uniqueUploaders = computed(() => {
    const map = new Map()
    for (const item of visibleHistory.value) {
      const email = item.user_email || 'unknown'
      if (!map.has(email)) {
        map.set(email, {
          email,
          name: item.user_name || email.split('@')[0]
        })
      }
    }
    return Array.from(map.values())
  })

  const stats = computed(() => {
    const list = visibleHistory.value
    const threats = list.filter((s) => s.verdict !== 'clean').length
    const critical = list.filter((s) => s.verdict === 'critical').length
    const clean = list.filter((s) => s.verdict === 'clean').length
    return {
      totalScans: list.length,
      threatsDetected: threats,
      criticalCount: critical,
      cleanCount: clean
    }
  })

  async function loadHistory() {
    const authStore = useAuthStore()
    if (!supabase || authStore.authMode !== 'supabase') {
      history.value = loadLocalHistory().map(normalizeScanRecord)
      syncStatus.value = 'local'
      syncMessage.value = 'Mode Simulasi — riwayat disimpan di browser lokal.'
      return
    }

    loadingHistory.value = true
    try {
      const { data, error } = await supabase
        .from('scan_logs')
        .select('*')
        .order('scanned_at', { ascending: false })
        .limit(200)

      if (error) {
        syncStatus.value = 'error'
        syncMessage.value = `Gagal memuat scan_logs dari Supabase: ${error.message}`
        console.warn('Supabase loadHistory error:', error)
        return
      }

      if (Array.isArray(data)) {
        history.value = data.map(normalizeScanRecord)
        saveLocalHistory(history.value)
        syncStatus.value = 'synced'
        syncMessage.value = `Tersinkron dengan Supabase (${data.length} catatan)`
      }
    } catch (err) {
      syncStatus.value = 'error'
      syncMessage.value = err?.message || 'Gagal terhubung ke tabel scan_logs.'
    } finally {
      loadingHistory.value = false
    }
  }

  function subscribeRealtime() {
    const authStore = useAuthStore()
    if (!supabase || authStore.authMode !== 'supabase' || realtimeChannel) return

    realtimeChannel = supabase
      .channel('sentinelguard-scan-logs')
      .on(
        'postgres_changes',
        { event: 'INSERT', schema: 'public', table: 'scan_logs' },
        (payload) => {
          const incoming = normalizeScanRecord(payload.new)
          const exists = history.value.some((row) => row.id === incoming.id)
          if (!exists) {
            history.value = [incoming, ...history.value].slice(0, 200)
            saveLocalHistory(history.value)
          }
        }
      )
      .on(
        'postgres_changes',
        { event: 'DELETE', schema: 'public', table: 'scan_logs' },
        (payload) => {
          const deletedId = payload.old?.id
          if (deletedId) {
            history.value = history.value.filter((row) => row.id !== deletedId)
            saveLocalHistory(history.value)
          }
        }
      )
      .subscribe((status) => {
        realtimeConnected.value = status === 'SUBSCRIBED'
      })
  }

  function unsubscribeRealtime() {
    if (realtimeChannel && supabase) {
      supabase.removeChannel(realtimeChannel)
      realtimeChannel = null
      realtimeConnected.value = false
    }
  }

  async function insertToSupabase(record) {
    const basePayload = {
      user_id: record.user_id,
      user_email: record.user_email,
      target_type: record.target_type,
      target_name: record.target_name,
      file_size: record.file_size,
      sha256: record.sha256,
      entropy: record.entropy,
      risk_score: record.risk_score,
      verdict: record.verdict,
      recommended_action: record.recommended_action,
      matched_rules: record.matched_rules,
      scanned_at: record.scanned_at
    }

    const extendedPayload = {
      ...basePayload,
      user_name: record.user_name,
      user_role: record.user_role,
      rules_evaluated: record.rules_evaluated,
      duration_ms: record.duration_ms
    }

    let response = await supabase
      .from('scan_logs')
      .insert(extendedPayload)
      .select()
      .single()

    // Fallback otomatis bila tabel scan_logs masih memakai skema lama (belum ada kolom tambahan)
    if (
      response.error &&
      (response.error.code === '42703' ||
        response.error.code === 'PGRST204' ||
        /column .* does not exist|schema cache/i.test(response.error.message || ''))
    ) {
      response = await supabase
        .from('scan_logs')
        .insert(basePayload)
        .select()
        .single()
    }

    return response
  }

  async function persistScanResult(result) {
    const authStore = useAuthStore()
    let record = normalizeScanRecord({
      ...result,
      user_id: authStore.user?.id || null,
      user_name: authStore.user?.full_name || authStore.user?.email?.split('@')[0] || 'Pengguna',
      user_email: authStore.user?.email || 'anonymous',
      user_role: authStore.user?.role || 'viewer'
    })

    if (supabase && authStore.authMode === 'supabase' && authStore.user) {
      try {
        const { data, error } = await insertToSupabase(record)
        if (error) {
          syncStatus.value = 'error'
          syncMessage.value = `Hasil scan tersimpan lokal, namun gagal simpan ke Supabase: ${error.message}`
          console.error('Gagal insert scan_logs ke Supabase:', error)
        } else if (data) {
          record = normalizeScanRecord({
            ...record,
            ...data
          })
          syncStatus.value = 'synced'
          syncMessage.value = 'Hasil pemindaian tersimpan ke database Supabase.'
        }
      } catch (err) {
        syncStatus.value = 'error'
        syncMessage.value = `Gagal simpan ke Supabase: ${err?.message || 'Kesalahan jaringan'}`
      }
    } else {
      syncStatus.value = 'local'
      syncMessage.value = 'Hasil pemindaian tersimpan di penyimpanan lokal.'
    }

    lastResult.value = record
    const filtered = history.value.filter((item) => item.id !== record.id)
    history.value = [record, ...filtered].slice(0, 200)
    saveLocalHistory(history.value)

    await authStore.logAudit(
      'MALWARE_SCAN',
      record.target_name,
      `Hasil: ${record.verdict.toUpperCase()} (Skor ${record.risk_score}/100, ${record.matched_rules.length} rule cocok)`
    )

    return record
  }

  async function scanFile(file) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('scanner:run')) {
      throw new Error('Anda tidak memiliki hak akses untuk menjalankan pemindaian.')
    }

    const rulesStore = useRulesStore()
    isScanning.value = true
    errorMessage.value = ''

    try {
      const buffer = await file.arrayBuffer()
      const bytes = new Uint8Array(buffer)
      const result = await runMalwareScan(
        {
          targetType: 'file',
          targetName: file.name,
          bytes,
          fileSize: file.size
        },
        rulesStore.rules
      )
      return await persistScanResult(result)
    } catch (err) {
      errorMessage.value = err?.message || 'Gagal memindai berkas.'
      throw err
    } finally {
      isScanning.value = false
    }
  }

  async function scanPayload({ targetType = 'payload', targetName = 'Payload Manual', content = '' }) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('scanner:run')) {
      throw new Error('Anda tidak memiliki hak akses untuk menjalankan pemindaian.')
    }

    if (!content.trim()) {
      throw new Error('Konten payload atau URL tidak boleh kosong.')
    }

    const rulesStore = useRulesStore()
    isScanning.value = true
    errorMessage.value = ''

    try {
      const result = await runMalwareScan(
        {
          targetType,
          targetName: targetName.trim() || (targetType === 'url' ? 'URL Target' : 'Skrip Manual'),
          textContent: content
        },
        rulesStore.rules
      )
      return await persistScanResult(result)
    } catch (err) {
      errorMessage.value = err?.message || 'Gagal memindai payload.'
      throw err
    } finally {
      isScanning.value = false
    }
  }

  async function deleteScanLog(scanId) {
    const authStore = useAuthStore()
    if (authStore.currentRole !== 'admin') {
      throw new Error('Hanya Administrator yang dapat menghapus riwayat pemindaian.')
    }

    if (supabase && authStore.authMode === 'supabase') {
      const { error } = await supabase.from('scan_logs').delete().eq('id', scanId)
      if (error) {
        syncStatus.value = 'error'
        syncMessage.value = `Gagal menghapus dari Supabase: ${error.message}`
        throw error
      }
    }

    history.value = history.value.filter((item) => item.id !== scanId)
    if (lastResult.value?.id === scanId) {
      lastResult.value = null
    }
    saveLocalHistory(history.value)
    await authStore.logAudit('SCAN_LOG_DELETE', String(scanId), 'Menghapus catatan riwayat pemindaian.')
  }

  async function clearHistory() {
    const authStore = useAuthStore()
    if (authStore.currentRole !== 'admin') return

    if (supabase && authStore.authMode === 'supabase') {
      const ids = history.value.map((h) => h.id)
      if (ids.length > 0) {
        const { error } = await supabase.from('scan_logs').delete().in('id', ids)
        if (error) {
          syncStatus.value = 'error'
          syncMessage.value = `Gagal membersihkan tabel scan_logs di Supabase: ${error.message}`
          return
        }
      }
    }

    history.value = []
    lastResult.value = null
    saveLocalHistory([])
  }

  return {
    history,
    visibleHistory,
    uniqueUploaders,
    lastResult,
    isScanning,
    loadingHistory,
    errorMessage,
    syncStatus,
    syncMessage,
    realtimeConnected,
    stats,
    loadHistory,
    subscribeRealtime,
    unsubscribeRealtime,
    scanFile,
    scanPayload,
    deleteScanLog,
    clearHistory
  }
})
