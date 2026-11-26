import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '@/stores/authStore'
import { useRulesStore } from '@/stores/rulesStore'
import { useScannerStore } from '@/stores/scannerStore'

import LoginView from '@/views/LoginView.vue'
import AuthCallbackView from '@/views/AuthCallbackView.vue'
import DashboardView from '@/views/DashboardView.vue'
import ScannerView from '@/views/ScannerView.vue'
import RulesView from '@/views/RulesView.vue'
import AccessControlView from '@/views/AccessControlView.vue'
import UnauthorizedView from '@/views/UnauthorizedView.vue'

const routes = [
  {
    path: '/login',
    name: 'login',
    component: LoginView,
    meta: { public: true, title: 'Masuk SSO' }
  },
  {
    path: '/auth/callback',
    name: 'auth-callback',
    component: AuthCallbackView,
    meta: { public: true, title: 'Verifikasi Google SSO' }
  },
  {
    path: '/',
    name: 'dashboard',
    component: DashboardView,
    meta: { requiresAuth: true, permission: 'dashboard:view', title: 'Dashboard Keamanan' }
  },
  {
    path: '/scanner',
    name: 'scanner',
    component: ScannerView,
    meta: { requiresAuth: true, permission: 'scanner:run', title: 'Pendeteksi Malware' }
  },
  {
    path: '/rules',
    name: 'rules',
    component: RulesView,
    meta: { requiresAuth: true, permission: 'rules:view', title: 'Manajemen Rule-Base' }
  },
  {
    path: '/access-control',
    name: 'access-control',
    component: AccessControlView,
    meta: { requiresAuth: true, permission: 'rbac:view', title: 'Hak Akses (RBAC)' }
  },
  {
    path: '/unauthorized',
    name: 'unauthorized',
    component: UnauthorizedView,
    meta: { requiresAuth: true, title: 'Akses Ditolak' }
  },
  {
    path: '/:pathMatch(.*)*',
    redirect: '/'
  }
]

const router = createRouter({
  history: createWebHistory(),
  routes
})

let dataLoadedForSession = false

router.beforeEach(async (to) => {
  const authStore = useAuthStore()

  if (!authStore.initialized) {
    await authStore.initAuth()
  }

  if (to.name === 'auth-callback') {
    return true
  }

  if (to.meta.requiresAuth && !authStore.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }

  if (to.name === 'login' && authStore.isAuthenticated) {
    return { name: 'dashboard' }
  }

  if (authStore.isAuthenticated && !dataLoadedForSession) {
    dataLoadedForSession = true
    const rulesStore = useRulesStore()
    const scannerStore = useScannerStore()
    await Promise.all([rulesStore.loadRules(), scannerStore.loadHistory()])
  }

  if (!authStore.isAuthenticated) {
    dataLoadedForSession = false
  }

  if (to.meta.permission && !authStore.hasPermission(to.meta.permission)) {
    return {
      name: 'unauthorized',
      query: { required: to.meta.permission, from: to.fullPath }
    }
  }

  return true
})

router.afterEach((to) => {
  const pageTitle = to.meta?.title ? `${to.meta.title} — SentinelGuard` : 'SentinelGuard'
  document.title = pageTitle
})

export default router

