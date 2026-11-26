import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { DEFAULT_RULES } from '@/engine/defaultRules'
import { supabase } from '@/lib/supabase'
import { useAuthStore } from './authStore'

const STORAGE_KEY = 'sg_detection_rules_v1'

function loadLocalRules() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (Array.isArray(parsed) && parsed.length > 0) return parsed
    }
  } catch {
    // ignore
  }
  return JSON.parse(JSON.stringify(DEFAULT_RULES))
}

function saveLocalRules(rules) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(rules))
  } catch {
    // ignore
  }
}

export const useRulesStore = defineStore('rules', () => {
  const rules = ref(loadLocalRules())
  const loading = ref(false)
  const syncedWithSupabase = ref(false)

  const activeRules = computed(() => rules.value.filter((r) => r.enabled))
  const totalRulesCount = computed(() => rules.value.length)
  const activeRulesCount = computed(() => activeRules.value.length)

  async function loadRules() {
    const authStore = useAuthStore()
    if (!supabase || authStore.authMode !== 'supabase') {
      rules.value = loadLocalRules()
      syncedWithSupabase.value = false
      return
    }

    loading.value = true
    try {
      const { data, error } = await supabase
        .from('detection_rules')
        .select('*')
        .order('code', { ascending: true })

      if (error) throw error

      if (data && data.length > 0) {
        rules.value = data
        syncedWithSupabase.value = true
      } else if (authStore.hasPermission('rules:create')) {
        // Seed aturan bawaan ke Supabase jika tabel masih kosong
        const seedRows = DEFAULT_RULES.map(({ id, ...rest }) => ({
          ...rest,
          created_by: authStore.user?.id || null
        }))
        const { data: inserted } = await supabase
          .from('detection_rules')
          .insert(seedRows)
          .select()
        if (inserted?.length) {
          rules.value = inserted
          syncedWithSupabase.value = true
        }
      }
    } catch (err) {
      console.warn('Menggunakan rule-base lokal (Supabase fallback):', err.message)
      rules.value = loadLocalRules()
      syncedWithSupabase.value = false
    } finally {
      loading.value = false
    }
  }

  async function addRule(payload) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('rules:create')) {
      throw new Error('Anda tidak memiliki izin untuk menambah rule baru.')
    }

    const cleanCode = (payload.code || `CUS-${Date.now().toString().slice(-3)}`).toUpperCase().trim()
    const newRule = {
      id: `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      code: cleanCode,
      name: payload.name.trim(),
      description: (payload.description || '').trim(),
      category: payload.category || 'script',
      condition_type: payload.condition_type || 'regex',
      pattern: payload.pattern.trim(),
      severity: payload.severity || 'medium',
      weight: Math.min(100, Math.max(1, Number(payload.weight) || 25)),
      action: payload.action || 'alert',
      enabled: payload.enabled !== false,
      is_system: false,
      created_at: new Date().toISOString()
    }

    if (supabase && authStore.authMode === 'supabase' && syncedWithSupabase.value) {
      const { id, ...dbPayload } = newRule
      const { data, error } = await supabase
        .from('detection_rules')
        .insert({ ...dbPayload, created_by: authStore.user?.id || null })
        .select()
        .single()
      if (error) throw error
      rules.value = [data, ...rules.value]
    } else {
      rules.value = [newRule, ...rules.value]
      saveLocalRules(rules.value)
    }

    await authStore.logAudit('RULE_CREATE', newRule.code, `Menambahkan rule "${newRule.name}" (${newRule.severity})`)
    return newRule
  }

  async function updateRule(ruleId, patch) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('rules:edit')) {
      throw new Error('Anda tidak memiliki izin untuk mengubah rule.')
    }

    const existing = rules.value.find((r) => r.id === ruleId)
    if (!existing) return

    const updated = {
      ...existing,
      ...patch,
      weight: Math.min(100, Math.max(1, Number(patch.weight ?? existing.weight) || 25)),
      updated_at: new Date().toISOString()
    }

    if (supabase && authStore.authMode === 'supabase' && syncedWithSupabase.value) {
      const { error } = await supabase
        .from('detection_rules')
        .update({
          code: updated.code,
          name: updated.name,
          description: updated.description,
          category: updated.category,
          condition_type: updated.condition_type,
          pattern: updated.pattern,
          severity: updated.severity,
          weight: updated.weight,
          action: updated.action,
          enabled: updated.enabled,
          updated_at: updated.updated_at
        })
        .eq('id', ruleId)
      if (error) throw error
    }

    rules.value = rules.value.map((r) => (r.id === ruleId ? updated : r))
    saveLocalRules(rules.value)

    await authStore.logAudit('RULE_UPDATE', updated.code, `Memperbarui rule "${updated.name}"`)
    return updated
  }

  async function toggleRule(ruleId) {
    const existing = rules.value.find((r) => r.id === ruleId)
    if (!existing) return
    return updateRule(ruleId, { enabled: !existing.enabled })
  }

  async function deleteRule(ruleId) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('rules:delete')) {
      throw new Error('Hanya Administrator yang dapat menghapus rule.')
    }

    const existing = rules.value.find((r) => r.id === ruleId)
    if (!existing) return

    if (supabase && authStore.authMode === 'supabase' && syncedWithSupabase.value) {
      const { error } = await supabase.from('detection_rules').delete().eq('id', ruleId)
      if (error) throw error
    }

    rules.value = rules.value.filter((r) => r.id !== ruleId)
    saveLocalRules(rules.value)
    await authStore.logAudit('RULE_DELETE', existing.code, `Menghapus rule "${existing.name}"`)
  }

  async function resetDefaultRules() {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('rules:edit')) return
    rules.value = JSON.parse(JSON.stringify(DEFAULT_RULES))
    saveLocalRules(rules.value)
    await authStore.logAudit('RULE_RESET', 'Rule-Base', 'Mengembalikan seluruh rule ke daftar bawaan.')
  }

  async function importRulesJson(jsonText) {
    const authStore = useAuthStore()
    if (!authStore.hasPermission('rules:create')) {
      throw new Error('Anda tidak memiliki izin mengimpor rule.')
    }
    const parsed = JSON.parse(jsonText)
    if (!Array.isArray(parsed)) {
      throw new Error('Format JSON harus berupa array daftar rule.')
    }

    let importedCount = 0
    for (const item of parsed) {
      if (!item.name || !item.pattern) continue
      const exists = rules.value.some((r) => r.code === item.code)
      if (!exists) {
        await addRule(item)
        importedCount++
      }
    }
    return importedCount
  }

  return {
    rules,
    loading,
    syncedWithSupabase,
    activeRules,
    totalRulesCount,
    activeRulesCount,
    loadRules,
    addRule,
    updateRule,
    toggleRule,
    deleteRule,
    resetDefaultRules,
    importRulesJson
  }
})

