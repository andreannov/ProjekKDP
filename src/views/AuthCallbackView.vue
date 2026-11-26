<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ShieldCheck, Loader2, AlertCircle } from 'lucide-vue-next'
import { supabase } from '@/lib/supabase'
import { useAuthStore } from '@/stores/authStore'

const router = useRouter()
const authStore = useAuthStore()
const errorText = ref('')

onMounted(async () => {
  try {
    if (!supabase) {
      router.replace({ name: 'login' })
      return
    }

    // Supabase JS otomatis mendeteksi code / hash OAuth dari URL
    const { data, error } = await supabase.auth.getSession()
    if (error) throw error

    if (!data.session) {
      // Coba tukar kode PKCE bila ada parameter ?code=
      const params = new URLSearchParams(window.location.search)
      const code = params.get('code')
      if (code) {
        const { error: exchangeError } = await supabase.auth.exchangeCodeForSession(code)
        if (exchangeError) throw exchangeError
      }
    }

    authStore.initialized = false
    await authStore.initAuth()

    if (authStore.isAuthenticated) {
      router.replace({ name: 'dashboard' })
    } else {
      errorText.value = 'Sesi Google SSO tidak ditemukan. Silakan ulangi proses login.'
    }
  } catch (err) {
    errorText.value = err?.message || 'Terjadi kesalahan saat memverifikasi callback Google SSO.'
  }
})
</script>

<template>
  <div class="callback-page">
    <div class="card callback-card">
      <div class="icon-wrap">
        <ShieldCheck :size="28" />
      </div>
      <h2>Verifikasi Google SSO</h2>
      <template v-if="!errorText">
        <div class="loading-row">
          <Loader2 :size="18" class="spin" />
          <span>Menyinkronkan sesi Supabase &amp; hak akses pengguna...</span>
        </div>
      </template>
      <template v-else>
        <div class="alert alert-danger" style="text-align: left; margin: 16px 0">
          <AlertCircle :size="18" style="flex-shrink: 0" />
          <span>{{ errorText }}</span>
        </div>
        <button class="btn btn-primary" @click="router.replace({ name: 'login' })">
          Kembali ke Halaman Login
        </button>
      </template>
    </div>
  </div>
</template>

<style scoped>
.callback-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}

.callback-card {
  max-width: 440px;
  width: 100%;
  text-align: center;
  padding: 32px 26px;
}

.icon-wrap {
  width: 54px;
  height: 54px;
  margin: 0 auto 14px;
  border-radius: 14px;
  background: linear-gradient(135deg, #0ea5e9, #6366f1);
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
}

.callback-card h2 {
  margin: 0 0 10px;
  font-size: 20px;
}

.loading-row {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: var(--text-secondary);
  margin-top: 8px;
}

.spin {
  animation: spin 1s linear infinite;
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

