<script setup>
import { useRoute, useRouter } from 'vue-router'
import { ShieldOff, ArrowLeft } from 'lucide-vue-next'
import { useAuthStore } from '@/stores/authStore'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
</script>

<template>
  <div class="unauth-wrap">
    <div class="card unauth-card">
      <div class="unauth-icon">
        <ShieldOff :size="30" />
      </div>
      <h2>Akses Ditolak (403)</h2>
      <p>
        Peran Anda saat ini (<strong>{{ authStore.roleInfo.label }}</strong>) tidak memiliki izin
        untuk membuka halaman ini.
      </p>
      <div v-if="route.query.required" class="req-box">
        Izin yang dibutuhkan: <code class="mono">{{ route.query.required }}</code>
      </div>
      <button class="btn btn-primary" @click="router.push('/')">
        <ArrowLeft :size="16" />
        Kembali ke Dashboard
      </button>
    </div>
  </div>
</template>

<style scoped>
.unauth-wrap {
  display: flex;
  justify-content: center;
  padding: 48px 16px;
}

.unauth-card {
  max-width: 460px;
  width: 100%;
  text-align: center;
  padding: 34px 26px;
}

.unauth-icon {
  width: 58px;
  height: 58px;
  border-radius: 15px;
  margin: 0 auto 14px;
  background: rgba(239, 68, 68, 0.14);
  border: 1px solid rgba(239, 68, 68, 0.3);
  color: #f87171;
  display: flex;
  align-items: center;
  justify-content: center;
}

.unauth-card h2 {
  margin: 0 0 8px;
}

.unauth-card p {
  color: var(--text-secondary);
  margin: 0 0 16px;
}

.req-box {
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  border-radius: 8px;
  padding: 9px 12px;
  font-size: 12.5px;
  margin-bottom: 18px;
  color: var(--text-secondary);
}

.req-box code {
  color: #fca5a5;
}
</style>

