<script setup>
import { ref } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import {
  ShieldCheck,
  ScanSearch,
  SlidersHorizontal,
  Users,
  KeyRound,
  AlertCircle,
  CheckCircle2,
  FlaskConical,
  ArrowRight
} from 'lucide-vue-next'
import { useAuthStore } from '@/stores/authStore'
import { ROLES } from '@/config/rbac'

const router = useRouter()
const route = useRoute()
const authStore = useAuthStore()

const showSetupHelp = ref(false)

async function handleGoogleLogin() {
  await authStore.signInWithGoogle()
}

async function handleDemoLogin(roleId) {
  await authStore.signInDemo(roleId)
  const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/'
  router.push(redirect)
}
</script>

<template>
  <div class="login-page">
    <div class="login-grid">
      <!-- Kolom Kiri: Info Platform -->
      <section class="hero-panel">
        <div class="hero-brand">
          <div class="hero-logo">
            <ShieldCheck :size="26" />
          </div>
          <div>
            <h1>SentinelGuard</h1>
            <span>Platform Deteksi Malware, SSO &amp; Rule-Base</span>
          </div>
        </div>

        <h2 class="hero-headline">
          Keamanan Siber Terpadu dengan <span class="gradient-text">Google SSO</span> &amp; Mesin
          <span class="gradient-text">Rule-Base</span> Real-Time
        </h2>
        <p class="hero-desc">
          Pindai berkas, skrip berbahaya, dan URL mencurigakan menggunakan aturan deteksi dinamis
          yang dikendalikan penuh oleh sistem Hak Akses Berbasis Peran (RBAC).
        </p>

        <div class="feature-list">
          <div class="feature-item">
            <div class="feature-icon"><KeyRound :size="18" /></div>
            <div>
              <div class="feature-title">Single Sign-On (Supabase + Google OAuth)</div>
              <div class="feature-sub">
                Autentikasi aman berbasis kredensial Google dengan sinkronisasi sesi otomatis.
              </div>
            </div>
          </div>

          <div class="feature-item">
            <div class="feature-icon"><ScanSearch :size="18" /></div>
            <div>
              <div class="feature-title">Pendeteksi Malware Multi-Lapis</div>
              <div class="feature-sub">
                Analisis SHA-256, entropi Shannon, magic bytes spoofing, signature EICAR &amp; payload regex.
              </div>
            </div>
          </div>

          <div class="feature-item">
            <div class="feature-icon"><SlidersHorizontal :size="18" /></div>
            <div>
              <div class="feature-title">Rule-Base Dinamis &amp; Uji Langsung</div>
              <div class="feature-sub">
                Buat, ubah, aktifkan/nonaktifkan, dan uji aturan deteksi beserta bobot risikonya secara real-time.
              </div>
            </div>
          </div>

          <div class="feature-item">
            <div class="feature-icon"><Users :size="18" /></div>
            <div>
              <div class="feature-title">Manajemen Hak Akses (RBAC)</div>
              <div class="feature-sub">
                Pembatasan rute, tombol aksi, matriks izin, hingga Row Level Security (RLS) database.
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- Kolom Kanan: Kartu Login SSO -->
      <section class="auth-card">
        <div class="auth-header">
          <h3>Masuk ke SentinelGuard</h3>
          <p>Gunakan akun Google Anda melalui Supabase Single Sign-On.</p>
        </div>

        <!-- Status Konfigurasi Supabase -->
        <div v-if="authStore.supabaseReady" class="alert alert-success" style="margin-bottom: 18px">
          <CheckCircle2 :size="18" style="flex-shrink: 0; margin-top: 1px" />
          <div>
            <strong>Supabase SSO Terhubung</strong> — Kredensial proyek Supabase aktif. Klik tombol
            Google di bawah untuk autentikasi OAuth langsung.
          </div>
        </div>
        <div v-else class="alert alert-warning" style="margin-bottom: 18px">
          <AlertCircle :size="18" style="flex-shrink: 0; margin-top: 1px" />
          <div>
            <strong>Konfigurasi <code>.env</code> Supabase Belum Diisi.</strong>
            Salin <code>.env.example</code> menjadi <code>.env</code> untuk mengaktifkan Google SSO
            asli, atau gunakan <strong>Mode Simulasi SSO</strong> di bawah untuk langsung mencoba
            aplikasi.
          </div>
        </div>

        <!-- Error Alert -->
        <div v-if="authStore.authError" class="alert alert-danger" style="margin-bottom: 16px">
          <AlertCircle :size="18" style="flex-shrink: 0; margin-top: 1px" />
          <span>{{ authStore.authError }}</span>
        </div>

        <!-- Tombol Google OAuth (Supabase) -->
        <button
          class="google-btn"
          :disabled="authStore.loading"
          @click="handleGoogleLogin"
        >
          <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
            <path
              fill="#4285F4"
              d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
            />
            <path
              fill="#34A853"
              d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
            />
            <path
              fill="#FBBC05"
              d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"
            />
            <path
              fill="#EA4335"
              d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
            />
          </svg>
          <span>
            {{ authStore.loading ? 'Mengarahkan ke Google...' : 'Masuk dengan Google (Supabase SSO)' }}
          </span>
        </button>

        <button class="setup-toggle" @click="showSetupHelp = !showSetupHelp">
          {{ showSetupHelp ? 'Sembunyikan' : 'Lihat' }} panduan cepat setup Google SSO di Supabase
        </button>

        <div v-if="showSetupHelp" class="setup-box">
          <ol>
            <li>Buat project di <strong>Supabase Dashboard</strong> lalu jalankan file <code>supabase/schema.sql</code> di SQL Editor.</li>
            <li>Di <strong>Google Cloud Console</strong>, buat OAuth Client ID (Web) dengan Redirect URI: <code>https://&lt;project-ref&gt;.supabase.co/auth/v1/callback</code>.</li>
            <li>Aktifkan provider <strong>Google</strong> di Supabase → Authentication → Providers dan masukkan Client ID &amp; Secret.</li>
            <li>Tambahkan <code>http://localhost:5173/auth/callback</code> pada Supabase → URL Configuration → Redirect URLs.</li>
            <li>Salin URL &amp; Anon Key ke file <code>.env</code> lalu restart Vite.</li>
          </ol>
        </div>

        <div class="divider">
          <span>atau coba langsung (Mode Simulasi SSO)</span>
        </div>

        <div class="demo-section">
          <div class="demo-heading">
            <FlaskConical :size="15" />
            <span>Pilih Peran untuk Simulasi Hak Akses (RBAC)</span>
          </div>

          <div class="demo-role-list">
            <button
              v-for="role in Object.values(ROLES)"
              :key="role.id"
              class="demo-role-card"
              @click="handleDemoLogin(role.id)"
            >
              <div class="demo-role-top">
                <span class="badge" :class="role.badgeClass">{{ role.label }}</span>
                <ArrowRight :size="15" class="arrow-icon" />
              </div>
              <p class="demo-role-desc">{{ role.description }}</p>
            </button>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100vh;
  background:
    radial-gradient(circle at 12% 18%, rgba(14, 165, 233, 0.14), transparent 40%),
    radial-gradient(circle at 86% 82%, rgba(99, 102, 241, 0.14), transparent 42%),
    var(--bg-app);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 28px 20px;
}

.login-grid {
  width: 100%;
  max-width: 1120px;
  display: grid;
  grid-template-columns: 1.12fr 0.95fr;
  gap: 36px;
  align-items: center;
}

@media (max-width: 920px) {
  .login-grid {
    grid-template-columns: 1fr;
    max-width: 540px;
  }
}

.hero-brand {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 24px;
}

.hero-logo {
  width: 48px;
  height: 48px;
  border-radius: 13px;
  background: linear-gradient(135deg, #0ea5e9, #6366f1);
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  box-shadow: 0 10px 26px rgba(14, 165, 233, 0.3);
}

.hero-brand h1 {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
}

.hero-brand span {
  font-size: 12.5px;
  color: var(--text-muted);
}

.hero-headline {
  margin: 0 0 14px;
  font-size: 32px;
  line-height: 1.22;
  font-weight: 700;
  letter-spacing: -0.025em;
}

.gradient-text {
  background: linear-gradient(120deg, #38bdf8, #818cf8);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
}

.hero-desc {
  margin: 0 0 26px;
  color: var(--text-secondary);
  font-size: 14.5px;
}

.feature-list {
  display: grid;
  gap: 14px;
}

.feature-item {
  display: flex;
  gap: 12px;
  align-items: flex-start;
  padding: 12px 14px;
  border-radius: 12px;
  background: rgba(17, 24, 39, 0.65);
  border: 1px solid var(--border-subtle);
}

.feature-icon {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: rgba(56, 189, 248, 0.12);
  color: #38bdf8;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.feature-title {
  font-weight: 600;
  font-size: 13.5px;
}

.feature-sub {
  font-size: 12.5px;
  color: var(--text-secondary);
  margin-top: 2px;
}

.auth-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-strong);
  border-radius: 18px;
  padding: 28px;
  box-shadow: 0 22px 54px rgba(0, 0, 0, 0.45);
}

.auth-header h3 {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
}

.auth-header p {
  margin: 6px 0 18px;
  color: var(--text-secondary);
  font-size: 13.5px;
}

.google-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
  padding: 12px 16px;
  border-radius: 10px;
  border: 1px solid rgba(255, 255, 255, 0.15);
  background: #ffffff;
  color: #0f172a;
  font-weight: 600;
  font-size: 14px;
  cursor: pointer;
  transition: all 0.16s ease;
}

.google-btn:hover:not(:disabled) {
  background: #f1f5f9;
  transform: translateY(-1px);
  box-shadow: 0 8px 20px rgba(255, 255, 255, 0.12);
}

.google-btn:disabled {
  opacity: 0.65;
  cursor: not-allowed;
}

.setup-toggle {
  margin-top: 10px;
  width: 100%;
  background: transparent;
  border: none;
  color: #7dd3fc;
  font-size: 12.5px;
  cursor: pointer;
  padding: 4px;
}

.setup-toggle:hover {
  text-decoration: underline;
}

.setup-box {
  margin-top: 10px;
  background: #0c1322;
  border: 1px solid var(--border-subtle);
  border-radius: 10px;
  padding: 12px 14px;
  font-size: 12px;
  color: var(--text-secondary);
}

.setup-box ol {
  margin: 0;
  padding-left: 18px;
  display: grid;
  gap: 6px;
}

.setup-box code {
  color: #7dd3fc;
  background: rgba(56, 189, 248, 0.1);
  padding: 1px 5px;
  border-radius: 4px;
}

.divider {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 20px 0 16px;
  color: var(--text-muted);
  font-size: 12px;
}

.divider::before,
.divider::after {
  content: '';
  flex: 1;
  height: 1px;
  background: var(--border-subtle);
}

.demo-heading {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text-secondary);
  margin-bottom: 10px;
}

.demo-role-list {
  display: grid;
  gap: 9px;
}

.demo-role-card {
  width: 100%;
  text-align: left;
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--border-subtle);
  background: #0c1322;
  cursor: pointer;
  transition: all 0.16s ease;
}

.demo-role-card:hover {
  border-color: rgba(56, 189, 248, 0.45);
  background: #142038;
}

.demo-role-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 5px;
}

.arrow-icon {
  color: var(--text-muted);
}

.demo-role-desc {
  margin: 0;
  font-size: 12px;
  color: var(--text-secondary);
  line-height: 1.45;
}
</style>

