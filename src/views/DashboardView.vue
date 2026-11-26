<script setup>
import { computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import {
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Activity,
  ScanSearch,
  Users,
  CheckCircle2,
  Clock,
  ArrowRight
} from 'lucide-vue-next'
import { useAuthStore } from '@/stores/authStore'
import { useRulesStore } from '@/stores/rulesStore'
import { useScannerStore } from '@/stores/scannerStore'
import { PERMISSIONS } from '@/config/rbac'

const router = useRouter()
const authStore = useAuthStore()
const rulesStore = useRulesStore()
const scannerStore = useScannerStore()

const myPermissions = computed(() =>
  PERMISSIONS.filter((p) => authStore.hasPermission(p.key))
)

const recentScans = computed(() => scannerStore.visibleHistory.slice(0, 5))
const recentAudits = computed(() => authStore.auditLogs.slice(0, 6))

onMounted(() => {
  scannerStore.loadHistory()
})

function formatTime(iso) {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('id-ID', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit'
  })
}

function verdictBadge(verdict) {
  return `badge-${verdict || 'clean'}`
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
        <h1 class="page-title">Dashboard Keamanan</h1>
        <p class="page-subtitle">
          Selamat datang, <strong>{{ authStore.user?.full_name }}</strong> — Ringkasan aktivitas
          deteksi malware, status rule-base, dan hak akses Anda.
        </p>
      </div>
      <div class="header-actions">
        <button class="btn btn-primary" @click="router.push('/scanner')">
          <ScanSearch :size="16" />
          Pindai Malware Baru
        </button>
        <button
          v-permission="'rules:view'"
          class="btn btn-secondary"
          @click="router.push('/rules')"
        >
          <SlidersHorizontal :size="16" />
          Kelola Rule-Base
        </button>
      </div>
    </div>

    <!-- KPI Cards -->
    <div class="grid-stats">
      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-label">Total Pemindaian</span>
          <div class="stat-icon icon-blue"><Activity :size="18" /></div>
        </div>
        <div class="stat-value">{{ scannerStore.stats.totalScans }}</div>
        <div class="stat-foot">{{ scannerStore.stats.cleanCount }} bersih tanpa ancaman</div>
      </div>

      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-label">Ancaman Terdeteksi</span>
          <div class="stat-icon icon-red"><ShieldAlert :size="18" /></div>
        </div>
        <div class="stat-value">{{ scannerStore.stats.threatsDetected }}</div>
        <div class="stat-foot">{{ scannerStore.stats.criticalCount }} berstatus kritis</div>
      </div>

      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-label">Rule-Base Aktif</span>
          <div class="stat-icon icon-emerald"><SlidersHorizontal :size="18" /></div>
        </div>
        <div class="stat-value">
          {{ rulesStore.activeRulesCount }}
          <span class="stat-subvalue">/ {{ rulesStore.totalRulesCount }}</span>
        </div>
        <div class="stat-foot">
          {{ rulesStore.syncedWithSupabase ? 'Tersinkron ke Supabase' : 'Penyimpanan lokal aktif' }}
        </div>
      </div>

      <div class="card stat-card">
        <div class="stat-top">
          <span class="stat-label">Peran &amp; Izin RBAC</span>
          <div class="stat-icon icon-indigo"><Users :size="18" /></div>
        </div>
        <div class="stat-value" style="font-size: 20px">{{ authStore.roleInfo.label }}</div>
        <div class="stat-foot">{{ myPermissions.length }} dari {{ PERMISSIONS.length }} hak akses aktif</div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 20px">
      <!-- Riwayat Pemindaian Terbaru -->
      <div class="card">
        <div class="card-header">
          <h3 class="card-title"><ScanSearch :size="17" /> Pemindaian Terbaru</h3>
          <button class="btn btn-secondary btn-sm" @click="router.push('/scanner')">
            Buka Scanner <ArrowRight :size="14" />
          </button>
        </div>

        <div v-if="recentScans.length === 0" class="empty-state">
          Belum ada riwayat pemindaian. Buka menu <strong>Pendeteksi Malware</strong> untuk mencoba
          sampel EICAR atau unggah berkas.
        </div>

        <div v-else class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Target</th>
                <th>Skor</th>
                <th>Status</th>
                <th>Waktu</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in recentScans" :key="item.id">
                <td>
                  <div class="cell-primary">{{ item.target_name }}</div>
                  <div class="cell-sub">
                    {{ item.user_name || item.user_email }} • {{ item.matched_rules?.length || 0 }} rule cocok
                  </div>
                </td>
                <td class="mono">{{ item.risk_score }}/100</td>
                <td>
                  <span class="badge" :class="verdictBadge(item.verdict)">
                    {{ verdictText(item.verdict) }}
                  </span>
                </td>
                <td class="cell-sub">{{ formatTime(item.scanned_at) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Ringkasan Hak Akses Aktif -->
      <div class="card">
        <div class="card-header">
          <h3 class="card-title"><ShieldCheck :size="17" /> Hak Akses Sesi Anda</h3>
          <button
            v-permission="'rbac:view'"
            class="btn btn-secondary btn-sm"
            @click="router.push('/access-control')"
          >
            Atur RBAC <ArrowRight :size="14" />
          </button>
        </div>
        <p class="role-summary">{{ authStore.roleInfo.description }}</p>

        <div class="perm-grid">
          <div v-for="perm in myPermissions" :key="perm.key" class="perm-pill">
            <CheckCircle2 :size="14" class="perm-check" />
            <span>{{ perm.label }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Audit Log Aktivitas Terbaru -->
    <div v-if="authStore.hasPermission('audit:view')" class="card">
      <div class="card-header">
        <h3 class="card-title"><Clock :size="17" /> Aktivitas &amp; Audit Log Terbaru</h3>
      </div>
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>Waktu</th>
              <th>Aktor</th>
              <th>Aksi</th>
              <th>Sumber Daya</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="log in recentAudits" :key="log.id">
              <td class="cell-sub">{{ formatTime(log.created_at) }}</td>
              <td>
                <div class="cell-primary">{{ log.actor_email }}</div>
                <span class="badge" :class="`badge-${log.actor_role || 'viewer'}`">
                  {{ log.actor_role }}
                </span>
              </td>
              <td>
                <code class="action-code">{{ log.action }}</code>
              </td>
              <td>{{ log.resource }}</td>
              <td class="cell-sub">{{ log.details }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.header-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.stat-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.stat-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.stat-label {
  font-size: 12.5px;
  color: var(--text-secondary);
  font-weight: 500;
}

.stat-icon {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.icon-blue {
  background: rgba(56, 189, 248, 0.14);
  color: #38bdf8;
}

.icon-red {
  background: rgba(239, 68, 68, 0.14);
  color: #f87171;
}

.icon-emerald {
  background: rgba(16, 185, 129, 0.14);
  color: #34d399;
}

.icon-indigo {
  background: rgba(99, 102, 241, 0.16);
  color: #a5b4fc;
}

.stat-value {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.15;
}

.stat-subvalue {
  font-size: 16px;
  font-weight: 500;
  color: var(--text-muted);
}

.stat-foot {
  font-size: 12px;
  color: var(--text-muted);
}

.cell-primary {
  font-weight: 500;
  color: var(--text-primary);
}

.cell-sub {
  font-size: 12px;
  color: var(--text-muted);
}

.role-summary {
  margin: 0 0 14px;
  color: var(--text-secondary);
  font-size: 13px;
}

.perm-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.perm-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 10px;
  border-radius: 8px;
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  font-size: 12px;
  color: var(--text-primary);
}

.perm-check {
  color: var(--accent-emerald);
}

.action-code {
  font-size: 11.5px;
  padding: 2px 7px;
  border-radius: 6px;
  background: rgba(56, 189, 248, 0.12);
  color: #7dd3fc;
}
</style>

