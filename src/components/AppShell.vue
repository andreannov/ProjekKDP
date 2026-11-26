<script setup>
import { ref, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ShieldCheck,
  LayoutDashboard,
  ScanSearch,
  SlidersHorizontal,
  Users,
  LogOut,
  Menu,
  X,
  Lock,
  Cloud,
  FlaskConical
} from 'lucide-vue-next'
import { useAuthStore } from '@/stores/authStore'
import { useRulesStore } from '@/stores/rulesStore'
import { ROLES } from '@/config/rbac'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const rulesStore = useRulesStore()

const mobileMenuOpen = ref(false)

const navItems = computed(() => [
  {
    name: 'dashboard',
    to: '/',
    label: 'Dashboard',
    icon: LayoutDashboard,
    permission: 'dashboard:view'
  },
  {
    name: 'scanner',
    to: '/scanner',
    label: 'Pendeteksi Malware',
    icon: ScanSearch,
    permission: 'scanner:run'
  },
  {
    name: 'rules',
    to: '/rules',
    label: 'Rule-Base Engine',
    icon: SlidersHorizontal,
    permission: 'rules:view',
    badge: `${rulesStore.activeRulesCount}/${rulesStore.totalRulesCount}`
  },
  {
    name: 'access-control',
    to: '/access-control',
    label: 'Hak Akses (RBAC)',
    icon: Users,
    permission: 'rbac:view'
  }
])

const userInitials = computed(() => {
  const name = authStore.user?.full_name || authStore.user?.email || 'U'
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('')
})

async function handleSignOut() {
  await authStore.signOut()
  router.push({ name: 'login' })
}

async function handleQuickDemoSwitch(roleId) {
  await authStore.signInDemo(roleId)
  if (route.meta.permission && !authStore.hasPermission(route.meta.permission)) {
    router.push({ name: 'dashboard' })
  }
}

function navigateTo(item) {
  mobileMenuOpen.value = false
  router.push(item.to)
}
</script>

<template>
  <div class="shell">
    <!-- Sidebar Desktop & Mobile -->
    <aside class="sidebar" :class="{ open: mobileMenuOpen }">
      <div class="brand">
        <div class="brand-icon">
          <ShieldCheck :size="22" />
        </div>
        <div>
          <div class="brand-name">SentinelGuard</div>
          <div class="brand-sub">Malware &amp; Rule-Base</div>
        </div>
        <button class="btn-icon mobile-close" @click="mobileMenuOpen = false" aria-label="Tutup menu">
          <X :size="18" />
        </button>
      </div>

      <div class="sso-pill" :class="authStore.authMode === 'supabase' ? 'sso-live' : 'sso-demo'">
        <Cloud v-if="authStore.authMode === 'supabase'" :size="15" />
        <FlaskConical v-else :size="15" />
        <span>
          {{ authStore.authMode === 'supabase' ? 'Supabase Google SSO' : 'Mode Simulasi SSO' }}
        </span>
      </div>

      <nav class="nav-list">
        <div class="nav-section-label">Menu Utama</div>
        <button
          v-for="item in navItems"
          :key="item.name"
          class="nav-item"
          :class="{
            active: route.name === item.name,
            locked: !authStore.hasPermission(item.permission)
          }"
          @click="navigateTo(item)"
        >
          <component :is="item.icon" :size="18" />
          <span class="nav-label">{{ item.label }}</span>
          <span v-if="item.badge && authStore.hasPermission(item.permission)" class="nav-pill">
            {{ item.badge }}
          </span>
          <Lock v-if="!authStore.hasPermission(item.permission)" :size="14" class="lock-icon" />
        </button>
      </nav>

      <!-- Quick Role Switcher khusus Mode Simulasi untuk mempermudah pengujian RBAC -->
      <div v-if="authStore.authMode === 'demo'" class="demo-switcher">
        <div class="nav-section-label">Uji Cepat Peran (Demo)</div>
        <div class="demo-role-pills">
          <button
            v-for="role in Object.values(ROLES)"
            :key="role.id"
            class="role-chip"
            :class="{ active: authStore.currentRole === role.id }"
            @click="handleQuickDemoSwitch(role.id)"
          >
            {{ role.id === 'admin' ? 'Admin' : role.id === 'analyst' ? 'Analyst' : 'Viewer' }}
          </button>
        </div>
      </div>

      <div class="sidebar-footer">
        <div class="user-card">
          <img
            v-if="authStore.user?.avatar_url"
            :src="authStore.user.avatar_url"
            alt="Avatar"
            class="user-avatar-img"
            referrerpolicy="no-referrer"
          />
          <div v-else class="user-avatar-fallback">{{ userInitials }}</div>
          <div class="user-meta">
            <div class="user-name">{{ authStore.user?.full_name || 'Pengguna' }}</div>
            <div class="user-email">{{ authStore.user?.email }}</div>
            <span class="badge" :class="authStore.roleInfo.badgeClass" style="margin-top: 4px">
              {{ authStore.roleInfo.label }}
            </span>
          </div>
        </div>
        <button class="btn btn-secondary logout-btn" @click="handleSignOut">
          <LogOut :size="15" />
          Keluar SSO
        </button>
      </div>
    </aside>

    <div v-if="mobileMenuOpen" class="mobile-overlay" @click="mobileMenuOpen = false"></div>

    <!-- Main Content Area -->
    <div class="main-column">
      <header class="topbar">
        <button class="btn-icon mobile-trigger" @click="mobileMenuOpen = true" aria-label="Buka menu">
          <Menu :size="19" />
        </button>
        <div class="topbar-title">{{ route.meta.title || 'SentinelGuard' }}</div>
        <div class="topbar-right">
          <span class="badge" :class="authStore.roleInfo.badgeClass">
            Role: {{ authStore.roleInfo.label }}
          </span>
        </div>
      </header>

      <main class="main-content">
        <slot />
      </main>
    </div>
  </div>
</template>

<style scoped>
.shell {
  display: flex;
  min-height: 100vh;
  background: var(--bg-app);
}

.sidebar {
  width: 268px;
  flex-shrink: 0;
  background: #0d1424;
  border-right: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  padding: 20px 16px;
  position: sticky;
  top: 0;
  height: 100vh;
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}

.brand-icon {
  width: 40px;
  height: 40px;
  border-radius: 11px;
  background: linear-gradient(135deg, #0ea5e9, #6366f1);
  display: flex;
  align-items: center;
  justify-content: center;
  color: #fff;
  box-shadow: 0 6px 18px rgba(14, 165, 233, 0.3);
}

.brand-name {
  font-weight: 700;
  font-size: 16px;
  letter-spacing: -0.02em;
}

.brand-sub {
  font-size: 11.5px;
  color: var(--text-muted);
}

.mobile-close {
  display: none;
  margin-left: auto;
}

.sso-pill {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 11px;
  border-radius: 9px;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 18px;
}

.sso-live {
  background: rgba(16, 185, 129, 0.12);
  color: #34d399;
  border: 1px solid rgba(16, 185, 129, 0.28);
}

.sso-demo {
  background: rgba(245, 158, 11, 0.12);
  color: #fbbf24;
  border: 1px solid rgba(245, 158, 11, 0.28);
}

.nav-section-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  padding: 0 10px;
  margin-bottom: 8px;
}

.nav-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1;
}

.nav-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-secondary);
  font-weight: 500;
  cursor: pointer;
  text-align: left;
  transition: all 0.15s ease;
}

.nav-item:hover {
  background: rgba(30, 41, 59, 0.65);
  color: var(--text-primary);
}

.nav-item.active {
  background: rgba(56, 189, 248, 0.13);
  border-color: rgba(56, 189, 248, 0.28);
  color: #7dd3fc;
}

.nav-item.locked {
  opacity: 0.55;
}

.nav-label {
  flex: 1;
}

.nav-pill {
  font-size: 11px;
  padding: 2px 7px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.15);
  color: var(--text-secondary);
}

.lock-icon {
  color: var(--text-muted);
}

.demo-switcher {
  padding: 12px 0;
  border-top: 1px solid var(--border-subtle);
  margin-bottom: 10px;
}

.demo-role-pills {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px;
}

.role-chip {
  padding: 6px 4px;
  font-size: 11.5px;
  font-weight: 600;
  border-radius: 7px;
  border: 1px solid var(--border-subtle);
  background: var(--bg-surface);
  color: var(--text-secondary);
  cursor: pointer;
  transition: all 0.15s ease;
}

.role-chip:hover {
  border-color: var(--border-strong);
  color: var(--text-primary);
}

.role-chip.active {
  background: rgba(56, 189, 248, 0.18);
  border-color: rgba(56, 189, 248, 0.45);
  color: #7dd3fc;
}

.sidebar-footer {
  border-top: 1px solid var(--border-subtle);
  padding-top: 14px;
}

.user-card {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
}

.user-avatar-img,
.user-avatar-fallback {
  width: 38px;
  height: 38px;
  border-radius: 10px;
  flex-shrink: 0;
}

.user-avatar-img {
  object-fit: cover;
  border: 1px solid var(--border-strong);
}

.user-avatar-fallback {
  background: linear-gradient(135deg, #334155, #1e293b);
  border: 1px solid var(--border-strong);
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 700;
  font-size: 13px;
  color: #e2e8f0;
}

.user-meta {
  min-width: 0;
  flex: 1;
}

.user-name {
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.user-email {
  font-size: 11.5px;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.logout-btn {
  width: 100%;
}

.main-column {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.topbar {
  height: 58px;
  border-bottom: 1px solid var(--border-subtle);
  background: rgba(13, 20, 36, 0.85);
  backdrop-filter: blur(8px);
  padding: 0 24px;
  display: flex;
  align-items: center;
  gap: 14px;
  position: sticky;
  top: 0;
  z-index: 20;
}

.mobile-trigger {
  display: none;
}

.topbar-title {
  font-weight: 600;
  font-size: 15px;
  color: var(--text-primary);
}

.topbar-right {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 10px;
}

.main-content {
  padding: 26px 28px 40px;
  max-width: 1340px;
  width: 100%;
  margin: 0 auto;
}

.mobile-overlay {
  display: none;
}

@media (max-width: 900px) {
  .sidebar {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    z-index: 60;
    transform: translateX(-100%);
    transition: transform 0.22s ease;
  }

  .sidebar.open {
    transform: translateX(0);
  }

  .mobile-close,
  .mobile-trigger {
    display: inline-flex;
  }

  .mobile-overlay {
    display: block;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.6);
    z-index: 50;
  }

  .main-content {
    padding: 18px 16px 32px;
  }
}
</style>
