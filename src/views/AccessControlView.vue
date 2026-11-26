<script setup>
import { ref, computed } from 'vue'
import {
  Users,
  ShieldCheck,
  Clock,
  RotateCcw,
  CheckCircle2,
  AlertCircle,
  Lock
} from 'lucide-vue-next'
import { useAuthStore } from '@/stores/authStore'
import { ROLES, PERMISSIONS } from '@/config/rbac'

const authStore = useAuthStore()

const activeTab = ref('users') // 'users' | 'matrix' | 'audit'
const feedback = ref('')
const feedbackType = ref('success')

const groupedPermissions = computed(() => {
  const groups = {}
  for (const perm of PERMISSIONS) {
    if (!groups[perm.group]) groups[perm.group] = []
    groups[perm.group].push(perm)
  }
  return groups
})

function notify(msg, type = 'success') {
  feedback.value = msg
  feedbackType.value = type
  setTimeout(() => {
    feedback.value = ''
  }, 3000)
}

async function handleRoleChange(userItem, event) {
  const newRole = event.target.value
  try {
    await authStore.updateUserRole(userItem.id, newRole)
    notify(`Peran ${userItem.email} diperbarui menjadi ${ROLES[newRole].label}.`)
  } catch (err) {
    notify(err?.message || 'Gagal memperbarui peran.', 'danger')
  }
}

async function handleStatusToggle(userItem) {
  try {
    await authStore.toggleUserActive(userItem.id)
    notify(`Status akun ${userItem.email} diperbarui.`)
  } catch (err) {
    notify(err?.message || 'Gagal mengubah status akun.', 'danger')
  }
}

async function handleMatrixToggle(roleId, permKey) {
  await authStore.toggleRolePermission(roleId, permKey)
  notify(`Matriks hak akses untuk peran ${ROLES[roleId].label} diperbarui.`)
}

async function handleResetMatrix() {
  if (!confirm('Reset matriks hak akses ke konfigurasi default?')) return
  await authStore.resetPermissionMatrix()
  notify('Matriks hak akses dikembalikan ke default.')
}

function roleHasPerm(roleId, permKey) {
  if (roleId === 'admin') return true
  return (authStore.rolePermissions[roleId] || []).includes(permKey)
}

function formatDate(iso) {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  })
}
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">Manajemen Hak Akses (RBAC)</h1>
        <p class="page-subtitle">
          Kelola peran pengguna Google SSO, sesuaikan matriks izin per peran, dan pantau audit log
          keamanan sistem.
        </p>
      </div>
    </div>

    <div
      v-if="feedback"
      class="alert"
      :class="feedbackType === 'danger' ? 'alert-danger' : 'alert-success'"
      style="margin-bottom: 16px"
    >
      <CheckCircle2 v-if="feedbackType === 'success'" :size="16" />
      <AlertCircle v-else :size="16" />
      <span>{{ feedback }}</span>
    </div>

    <!-- Navigation Tabs -->
    <div class="rbac-tabs">
      <button
        class="rbac-tab"
        :class="{ active: activeTab === 'users' }"
        @click="activeTab = 'users'"
      >
        <Users :size="16" />
        Pengguna SSO ({{ authStore.users.length }})
      </button>
      <button
        class="rbac-tab"
        :class="{ active: activeTab === 'matrix' }"
        @click="activeTab = 'matrix'"
      >
        <ShieldCheck :size="16" />
        Matriks Hak Akses
      </button>
      <button
        class="rbac-tab"
        :class="{ active: activeTab === 'audit' }"
        @click="activeTab = 'audit'"
      >
        <Clock :size="16" />
        Audit Log ({{ authStore.auditLogs.length }})
      </button>
    </div>

    <!-- Tab 1: Daftar Pengguna & Peran -->
    <div v-if="activeTab === 'users'" class="card">
      <div class="card-header">
        <h3 class="card-title">Daftar Pengguna Terdaftar (Google SSO)</h3>
        <span class="badge badge-viewer">
          Sumber: {{ authStore.authMode === 'supabase' ? 'Supabase user_profiles' : 'Data Simulasi Lokal' }}
        </span>
      </div>

      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Pengguna</th>
              <th>Provider SSO</th>
              <th>Peran (Role)</th>
              <th>Status Aktif</th>
              <th>Login Terakhir</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in authStore.users" :key="u.id">
              <td>
                <div style="font-weight: 600">
                  {{ u.full_name }}
                  <span v-if="u.id === authStore.user?.id" class="self-tag">Anda</span>
                </div>
                <div class="sub-text">{{ u.email }}</div>
              </td>
              <td>
                <span class="badge badge-analyst">{{ (u.provider || 'google').toUpperCase() }}</span>
              </td>
              <td>
                <select
                  class="select role-select"
                  :value="u.role"
                  :disabled="!authStore.hasPermission('rbac:manage_users')"
                  @change="handleRoleChange(u, $event)"
                >
                  <option v-for="r in Object.values(ROLES)" :key="r.id" :value="r.id">
                    {{ r.label }}
                  </option>
                </select>
              </td>
              <td>
                <label class="switch">
                  <input
                    type="checkbox"
                    :checked="u.is_active !== false"
                    :disabled="!authStore.hasPermission('rbac:manage_users') || u.id === authStore.user?.id"
                    @change="handleStatusToggle(u)"
                  />
                  <span class="switch-slider"></span>
                </label>
              </td>
              <td class="sub-text">{{ formatDate(u.last_login_at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Tab 2: Matriks Hak Akses -->
    <div v-else-if="activeTab === 'matrix'" class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Matriks Izin (Permission Matrix)</h3>
          <p class="sub-text" style="margin: 4px 0 0">
            Peran <strong>Administrator</strong> selalu memiliki seluruh izin. Anda dapat
            menyesuaikan izin untuk <strong>Security Analyst</strong> dan <strong>Viewer</strong>.
          </p>
        </div>
        <button
          v-if="authStore.hasPermission('rbac:manage_matrix')"
          class="btn btn-secondary btn-sm"
          @click="handleResetMatrix"
        >
          <RotateCcw :size="14" />
          Reset Default
        </button>
      </div>

      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Izin &amp; Modul</th>
              <th style="text-align: center">Administrator</th>
              <th style="text-align: center">Security Analyst</th>
              <th style="text-align: center">Viewer</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="(perms, groupName) in groupedPermissions" :key="groupName">
              <tr class="group-row">
                <td colspan="4">{{ groupName }}</td>
              </tr>
              <tr v-for="perm in perms" :key="perm.key">
                <td>
                  <div style="font-weight: 500">
                    {{ perm.label }}
                    <code class="perm-key">{{ perm.key }}</code>
                  </div>
                  <div class="sub-text">{{ perm.description }}</div>
                </td>
                <td style="text-align: center">
                  <span class="lock-always" title="Admin selalu memiliki izin penuh">
                    <Lock :size="14" /> Penuh
                  </span>
                </td>
                <td style="text-align: center">
                  <label class="switch">
                    <input
                      type="checkbox"
                      :checked="roleHasPerm('analyst', perm.key)"
                      :disabled="!authStore.hasPermission('rbac:manage_matrix')"
                      @change="handleMatrixToggle('analyst', perm.key)"
                    />
                    <span class="switch-slider"></span>
                  </label>
                </td>
                <td style="text-align: center">
                  <label class="switch">
                    <input
                      type="checkbox"
                      :checked="roleHasPerm('viewer', perm.key)"
                      :disabled="!authStore.hasPermission('rbac:manage_matrix')"
                      @change="handleMatrixToggle('viewer', perm.key)"
                    />
                    <span class="switch-slider"></span>
                  </label>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Tab 3: Audit Log -->
    <div v-else class="card">
      <div class="card-header">
        <h3 class="card-title">Catatan Audit Keamanan</h3>
      </div>

      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Waktu</th>
              <th>Aktor</th>
              <th>Aksi</th>
              <th>Target / Resource</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="log in authStore.auditLogs" :key="log.id">
              <td class="sub-text">{{ formatDate(log.created_at) }}</td>
              <td>
                <div style="font-weight: 500">{{ log.actor_email }}</div>
                <span class="badge" :class="`badge-${log.actor_role || 'viewer'}`">
                  {{ log.actor_role }}
                </span>
              </td>
              <td>
                <code class="perm-key">{{ log.action }}</code>
              </td>
              <td>{{ log.resource }}</td>
              <td class="sub-text">{{ log.details }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.rbac-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 18px;
}

.rbac-tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 9px 15px;
  border-radius: 10px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  color: var(--text-secondary);
  font-weight: 500;
  cursor: pointer;
  transition: all 0.15s ease;
}

.rbac-tab:hover {
  border-color: var(--border-strong);
  color: var(--text-primary);
}

.rbac-tab.active {
  background: rgba(56, 189, 248, 0.14);
  border-color: rgba(56, 189, 248, 0.38);
  color: #7dd3fc;
}

.sub-text {
  font-size: 12px;
  color: var(--text-muted);
}

.self-tag {
  margin-left: 6px;
  font-size: 10.5px;
  padding: 2px 6px;
  border-radius: 99px;
  background: rgba(16, 185, 129, 0.16);
  color: #34d399;
}

.role-select {
  width: 175px;
  padding: 6px 10px;
  font-size: 12.5px;
}

.group-row td {
  background: rgba(15, 23, 42, 0.9);
  font-size: 11.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #7dd3fc;
  padding: 9px 12px;
}

.perm-key {
  margin-left: 6px;
  font-size: 11px;
  padding: 2px 6px;
  border-radius: 5px;
  background: rgba(148, 163, 184, 0.14);
  color: #94a3b8;
}

.lock-always {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  color: #a5b4fc;
}
</style>

