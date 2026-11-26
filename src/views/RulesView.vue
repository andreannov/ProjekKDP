<script setup>
import { ref, computed } from 'vue'
import {
  Plus,
  Search,
  Pencil,
  Trash2,
  Download,
  Upload,
  RotateCcw,
  FlaskConical,
  X,
  CheckCircle2,
  AlertCircle,
  Lock
} from 'lucide-vue-next'
import { useRulesStore } from '@/stores/rulesStore'
import { useAuthStore } from '@/stores/authStore'
import { RULE_CATEGORIES, CONDITION_TYPES } from '@/engine/defaultRules'
import { testRuleAgainstSample } from '@/engine/ruleEngine'

const rulesStore = useRulesStore()
const authStore = useAuthStore()

const searchQuery = ref('')
const categoryFilter = ref('all')
const severityFilter = ref('all')
const toastMessage = ref('')
const toastType = ref('success')

// Modal state
const showModal = ref(false)
const editingId = ref(null)
const formError = ref('')
const form = ref(createEmptyForm())

// Live rule tester state
const testFileName = ref('dokumen.pdf.exe')
const testSampleText = ref('powershell -EncodedCommand ZQBjAGgAbwA= ; eval(atob("YWxlcnQoMSk="))')
const testResult = ref(null)

function createEmptyForm() {
  return {
    code: '',
    name: '',
    description: '',
    category: 'script',
    condition_type: 'regex',
    pattern: '',
    severity: 'high',
    weight: 40,
    action: 'quarantine',
    enabled: true
  }
}

const filteredRules = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return rulesStore.rules.filter((rule) => {
    if (categoryFilter.value !== 'all' && rule.category !== categoryFilter.value) return false
    if (severityFilter.value !== 'all' && rule.severity !== severityFilter.value) return false
    if (!q) return true
    return (
      rule.code.toLowerCase().includes(q) ||
      rule.name.toLowerCase().includes(q) ||
      (rule.description || '').toLowerCase().includes(q) ||
      (rule.pattern || '').toLowerCase().includes(q)
    )
  })
})

const selectedConditionHint = computed(() => {
  const found = CONDITION_TYPES.find((c) => c.value === form.value.condition_type)
  return found?.hint || ''
})

function notify(message, type = 'success') {
  toastMessage.value = message
  toastType.value = type
  setTimeout(() => {
    toastMessage.value = ''
  }, 3200)
}

function openCreateModal() {
  editingId.value = null
  form.value = createEmptyForm()
  form.value.code = `CUS-${Math.floor(100 + Math.random() * 900)}`
  formError.value = ''
  testResult.value = null
  showModal.value = true
}

function openEditModal(rule) {
  editingId.value = rule.id
  form.value = {
    code: rule.code,
    name: rule.name,
    description: rule.description || '',
    category: rule.category,
    condition_type: rule.condition_type,
    pattern: rule.pattern,
    severity: rule.severity,
    weight: rule.weight,
    action: rule.action,
    enabled: rule.enabled
  }
  formError.value = ''
  testResult.value = null
  showModal.value = true
}

function closeModal() {
  showModal.value = false
}

async function runLiveTest() {
  formError.value = ''
  if (!form.value.pattern.trim()) {
    formError.value = 'Isi pola (pattern) terlebih dahulu sebelum menguji rule.'
    return
  }
  if (form.value.condition_type === 'regex' || form.value.condition_type === 'double_extension') {
    try {
      new RegExp(form.value.pattern, 'i')
    } catch (e) {
      formError.value = `Regex tidak valid: ${e.message}`
      return
    }
  }
  testResult.value = await testRuleAgainstSample(form.value, testSampleText.value, testFileName.value)
}

async function saveRule() {
  formError.value = ''
  if (!form.value.code.trim() || !form.value.name.trim() || !form.value.pattern.trim()) {
    formError.value = 'Kode, Nama Rule, dan Pola (Pattern) wajib diisi.'
    return
  }

  if (form.value.condition_type === 'regex' || form.value.condition_type === 'double_extension') {
    try {
      new RegExp(form.value.pattern, 'i')
    } catch (e) {
      formError.value = `Regex tidak valid: ${e.message}`
      return
    }
  }

  try {
    if (editingId.value) {
      await rulesStore.updateRule(editingId.value, form.value)
      notify(`Rule ${form.value.code} berhasil diperbarui.`)
    } else {
      await rulesStore.addRule(form.value)
      notify(`Rule ${form.value.code} berhasil ditambahkan ke Rule-Base.`)
    }
    showModal.value = false
  } catch (err) {
    formError.value = err?.message || 'Gagal menyimpan rule.'
  }
}

async function handleToggle(rule) {
  try {
    await rulesStore.toggleRule(rule.id)
    notify(`Rule ${rule.code} ${rule.enabled ? 'diaktifkan' : 'dinonaktifkan'}.`)
  } catch (err) {
    notify(err?.message || 'Gagal mengubah status rule.', 'danger')
  }
}

async function handleDelete(rule) {
  if (!confirm(`Hapus rule "${rule.code} — ${rule.name}" secara permanen?`)) return
  try {
    await rulesStore.deleteRule(rule.id)
    notify(`Rule ${rule.code} telah dihapus.`)
  } catch (err) {
    notify(err?.message || 'Gagal menghapus rule.', 'danger')
  }
}

function exportRulesJson() {
  const blob = new Blob([JSON.stringify(rulesStore.rules, null, 2)], {
    type: 'application/json'
  })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `sentinelguard-rules-${new Date().toISOString().slice(0, 10)}.json`
  a.click()
  URL.revokeObjectURL(url)
  notify('Daftar Rule-Base berhasil diekspor ke JSON.')
}

async function handleImportJson(event) {
  const file = event.target.files?.[0]
  if (!file) return
  try {
    const text = await file.text()
    const count = await rulesStore.importRulesJson(text)
    notify(`Berhasil mengimpor ${count} rule baru.`)
  } catch (err) {
    notify(err?.message || 'File JSON tidak valid.', 'danger')
  } finally {
    event.target.value = ''
  }
}

async function handleResetDefaults() {
  if (!confirm('Kembalikan seluruh daftar rule ke aturan bawaan sistem?')) return
  await rulesStore.resetDefaultRules()
  notify('Rule-Base berhasil direset ke konfigurasi default.')
}

function categoryLabel(val) {
  return RULE_CATEGORIES.find((c) => c.value === val)?.label || val
}

function conditionLabel(val) {
  return CONDITION_TYPES.find((c) => c.value === val)?.label || val
}
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">Manajemen Rule-Base</h1>
        <p class="page-subtitle">
          Kelola aturan deteksi malware (Signature, Regex, Heuristik, Metadata &amp; Phishing).
          Perubahan langsung diterapkan pada mesin pemindai.
        </p>
      </div>
      <div class="header-actions">
        <button class="btn btn-secondary" @click="exportRulesJson">
          <Download :size="15" />
          Ekspor JSON
        </button>
        <label v-if="authStore.hasPermission('rules:create')" class="btn btn-secondary">
          <Upload :size="15" />
          Impor JSON
          <input type="file" accept=".json" style="display: none" @change="handleImportJson" />
        </label>
        <button
          v-if="authStore.hasPermission('rules:edit')"
          class="btn btn-secondary"
          @click="handleResetDefaults"
        >
          <RotateCcw :size="15" />
          Reset Default
        </button>
        <button
          v-if="authStore.hasPermission('rules:create')"
          class="btn btn-primary"
          @click="openCreateModal"
        >
          <Plus :size="16" />
          Tambah Rule
        </button>
      </div>
    </div>

    <!-- Banner Read-Only untuk Viewer -->
    <div
      v-if="!authStore.hasPermission('rules:edit')"
      class="alert alert-info"
      style="margin-bottom: 16px"
    >
      <Lock :size="16" style="flex-shrink: 0" />
      <span>
        Anda sedang berada pada mode <strong>Read-Only</strong> (Role:
        {{ authStore.roleInfo.label }}). Hanya <strong>Administrator</strong> atau
        <strong>Security Analyst</strong> yang dapat menambah atau mengubah rule deteksi.
      </span>
    </div>

    <!-- Notifikasi -->
    <div
      v-if="toastMessage"
      class="alert"
      :class="toastType === 'danger' ? 'alert-danger' : 'alert-success'"
      style="margin-bottom: 16px"
    >
      <CheckCircle2 v-if="toastType === 'success'" :size="16" />
      <AlertCircle v-else :size="16" />
      <span>{{ toastMessage }}</span>
    </div>

    <!-- Filter Toolbar -->
    <div class="card filter-bar" style="margin-bottom: 18px">
      <div class="search-box">
        <Search :size="16" class="search-icon" />
        <input
          v-model="searchQuery"
          class="input search-input"
          placeholder="Cari kode, nama rule, atau pattern regex..."
        />
      </div>

      <select v-model="categoryFilter" class="select filter-select">
        <option value="all">Semua Kategori</option>
        <option v-for="cat in RULE_CATEGORIES" :key="cat.value" :value="cat.value">
          {{ cat.label }}
        </option>
      </select>

      <select v-model="severityFilter" class="select filter-select">
        <option value="all">Semua Severity</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
    </div>

    <!-- Tabel Rule-Base -->
    <div class="card">
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Aktif</th>
              <th>Kode &amp; Nama Rule</th>
              <th>Kategori &amp; Kondisi</th>
              <th>Pola (Pattern)</th>
              <th>Severity</th>
              <th>Bobot</th>
              <th>Aksi</th>
              <th v-if="authStore.hasPermission('rules:edit') || authStore.hasPermission('rules:delete')">
                Kelola
              </th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rule in filteredRules" :key="rule.id" :class="{ disabledRow: !rule.enabled }">
              <td>
                <label class="switch">
                  <input
                    type="checkbox"
                    :checked="rule.enabled"
                    :disabled="!authStore.hasPermission('rules:edit')"
                    @change="handleToggle(rule)"
                  />
                  <span class="switch-slider"></span>
                </label>
              </td>
              <td>
                <div class="rule-title-row">
                  <code class="code-tag">{{ rule.code }}</code>
                  <strong>{{ rule.name }}</strong>
                </div>
                <div class="rule-desc">{{ rule.description }}</div>
              </td>
              <td>
                <div class="cat-text">{{ categoryLabel(rule.category) }}</div>
                <div class="cond-text">{{ conditionLabel(rule.condition_type) }}</div>
              </td>
              <td>
                <code class="pattern-preview">{{ rule.pattern }}</code>
              </td>
              <td>
                <span class="badge" :class="`badge-${rule.severity}`">{{ rule.severity }}</span>
              </td>
              <td class="mono">+{{ rule.weight }}</td>
              <td>
                <span class="action-pill">{{ rule.action.toUpperCase() }}</span>
              </td>
              <td v-if="authStore.hasPermission('rules:edit') || authStore.hasPermission('rules:delete')">
                <div class="row-actions">
                  <button
                    v-if="authStore.hasPermission('rules:edit')"
                    class="btn-icon"
                    title="Ubah rule"
                    @click="openEditModal(rule)"
                  >
                    <Pencil :size="15" />
                  </button>
                  <button
                    v-if="authStore.hasPermission('rules:delete')"
                    class="btn-icon danger-icon"
                    title="Hapus rule"
                    @click="handleDelete(rule)"
                  >
                    <Trash2 :size="15" />
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="filteredRules.length === 0" class="empty-state">
        Tidak ada rule yang cocok dengan filter pencarian.
      </div>
    </div>

    <!-- Modal Tambah / Edit Rule + Live Rule Tester -->
    <div v-if="showModal" class="modal-backdrop" @click.self="closeModal">
      <div class="modal-box">
        <div class="modal-head">
          <h3>{{ editingId ? 'Edit Rule Deteksi' : 'Tambah Rule Deteksi Baru' }}</h3>
          <button class="btn-icon" @click="closeModal"><X :size="17" /></button>
        </div>

        <div v-if="formError" class="alert alert-danger" style="margin-bottom: 14px">
          <AlertCircle :size="16" style="flex-shrink: 0" />
          <span>{{ formError }}</span>
        </div>

        <div class="form-grid-2">
          <div class="form-group">
            <label class="form-label">Kode Rule *</label>
            <input v-model="form.code" class="input mono" placeholder="mis. CUS-501" />
          </div>
          <div class="form-group">
            <label class="form-label">Kategori *</label>
            <select v-model="form.category" class="select">
              <option v-for="cat in RULE_CATEGORIES" :key="cat.value" :value="cat.value">
                {{ cat.label }}
              </option>
            </select>
          </div>
        </div>

        <div class="form-group">
          <label class="form-label">Nama Rule *</label>
          <input
            v-model="form.name"
            class="input"
            placeholder="mis. Deteksi Skrip Crypto Miner Browser"
          />
        </div>

        <div class="form-group">
          <label class="form-label">Deskripsi</label>
          <input
            v-model="form.description"
            class="input"
            placeholder="Jelaskan jenis ancaman yang dideteksi rule ini..."
          />
        </div>

        <div class="form-grid-2">
          <div class="form-group">
            <label class="form-label">Tipe Kondisi *</label>
            <select v-model="form.condition_type" class="select">
              <option v-for="cond in CONDITION_TYPES" :key="cond.value" :value="cond.value">
                {{ cond.label }}
              </option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Aksi Rekomendasi</label>
            <select v-model="form.action" class="select">
              <option value="log">LOG (Catat Saja)</option>
              <option value="alert">ALERT (Peringatan)</option>
              <option value="quarantine">QUARANTINE (Karantina)</option>
              <option value="block">BLOCK (Blokir Segera)</option>
            </select>
          </div>
        </div>

        <div class="form-group">
          <label class="form-label">Pola / Nilai Ambang (Pattern) *</label>
          <textarea
            v-model="form.pattern"
            class="textarea mono"
            rows="3"
            placeholder="Masukkan regex, substring, ekstensi (.exe,.bat), hash SHA-256, atau angka ambang..."
          ></textarea>
          <small class="hint-small">{{ selectedConditionHint }}</small>
        </div>

        <div class="form-grid-2">
          <div class="form-group">
            <label class="form-label">Tingkat Keparahan (Severity)</label>
            <select v-model="form.severity" class="select">
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Bobot Skor Risiko (1 - 100)</label>
            <input v-model.number="form.weight" type="number" min="1" max="100" class="input mono" />
          </div>
        </div>

        <!-- Live Rule Tester -->
        <div class="tester-box">
          <div class="tester-head">
            <span><FlaskConical :size="15" /> Uji Rule Secara Langsung (Sandbox)</span>
            <button type="button" class="btn btn-secondary btn-sm" @click="runLiveTest">
              Jalankan Uji
            </button>
          </div>
          <div class="form-grid-2">
            <input
              v-model="testFileName"
              class="input mono"
              placeholder="Nama file uji (mis. invoice.pdf.exe)"
            />
            <input
              v-model="testSampleText"
              class="input mono"
              placeholder="Teks payload uji..."
            />
          </div>
          <div
            v-if="testResult"
            class="alert"
            :class="testResult.matched ? 'alert-danger' : 'alert-success'"
            style="margin-top: 10px"
          >
            <div>
              <strong>{{ testResult.matched ? 'TERPICU (MATCH)' : 'TIDAK TERPICU' }}:</strong>
              {{ testResult.evidence }}
            </div>
          </div>
        </div>

        <div class="modal-footer">
          <button class="btn btn-secondary" @click="closeModal">Batal</button>
          <button class="btn btn-primary" @click="saveRule">
            {{ editingId ? 'Simpan Perubahan' : 'Tambahkan Rule' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.header-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  padding: 14px 16px;
}

.search-box {
  position: relative;
  flex: 1;
  min-width: 240px;
}

.search-icon {
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-muted);
}

.search-input {
  padding-left: 36px;
}

.filter-select {
  width: 190px;
}

.disabledRow {
  opacity: 0.52;
}

.rule-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 3px;
}

.code-tag {
  font-size: 11px;
  padding: 2px 6px;
  border-radius: 5px;
  background: rgba(56, 189, 248, 0.14);
  color: #7dd3fc;
}

.rule-desc {
  font-size: 12px;
  color: var(--text-muted);
  max-width: 340px;
}

.cat-text {
  font-weight: 500;
  font-size: 12.5px;
}

.cond-text {
  font-size: 11.5px;
  color: var(--text-muted);
}

.pattern-preview {
  display: inline-block;
  max-width: 210px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  font-size: 11.5px;
  padding: 3px 7px;
  border-radius: 6px;
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  color: #cbd5e1;
}

.action-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: 6px;
  background: rgba(148, 163, 184, 0.14);
  color: var(--text-primary);
}

.row-actions {
  display: flex;
  gap: 6px;
}

.danger-icon:hover {
  color: #f87171;
  border-color: rgba(239, 68, 68, 0.4);
}

.modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.modal-head h3 {
  margin: 0;
  font-size: 18px;
}

.form-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .form-grid-2 {
    grid-template-columns: 1fr;
  }
}

.hint-small {
  color: var(--text-muted);
  font-size: 11.5px;
}

.tester-box {
  margin-top: 10px;
  padding: 14px;
  border-radius: 10px;
  background: #0c1322;
  border: 1px solid var(--border-subtle);
}

.tester-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 10px;
  font-size: 12.5px;
  font-weight: 600;
}

.tester-head span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: #7dd3fc;
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 18px;
}
</style>

