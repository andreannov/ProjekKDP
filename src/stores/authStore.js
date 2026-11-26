import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { supabase, isSupabaseConfigured, getOAuthRedirectUrl } from '@/lib/supabase'
import { DEFAULT_ROLE_PERMISSIONS, DEMO_USERS, ROLES } from '@/config/rbac'

const STORAGE_KEYS = {
  DEMO_USER: 'sg_demo_session_user',
  USERS: 'sg_demo_users_v1',
  MATRIX: 'sg_rbac_matrix_v1',
  AUDIT: 'sg_audit_logs_v1'
}

function loadJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key)
    return raw ? JSON.parse(raw) : fallback
  } catch {
    return fallback
  }
}

function saveJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    // Abaikan quota error
  }
}

export const useAuthStore = defineStore('auth', () => {
  const user = ref(null)
  const initialized = ref(false)
  const loading = ref(false)
  const authError = ref('')
  const authMode = ref(isSupabaseConfigured() ? 'supabase' : 'demo')

  const users = ref(loadJson(STORAGE_KEYS.USERS, DEMO_USERS))
  const rolePermissions = ref(loadJson(STORAGE_KEYS.MATRIX, DEFAULT_ROLE_PERMISSIONS))
  const auditLogs = ref(
    loadJson(STORAGE_KEYS.AUDIT, [
      {
        id: 'audit-init-1',
        actor_email: 'system@sentinel.local',
        actor_role: 'admin',
        action: 'SYSTEM_INIT',
        resource: 'Rule-Base & RBAC',
        details: 'Inisialisasi mesin deteksi malware dan matriks hak akses bawaan.',
        created_at: new Date(Date.now() - 1000 * 60 * 30).toISOString()
      }
    ])
  )

  let authSubscription = null

  const isAuthenticated = computed(() => Boolean(user.value))
  const currentRole = computed(() => user.value?.role || 'viewer')
  const roleInfo = computed(() => ROLES[currentRole.value] || ROLES.viewer)
  const supabaseReady = computed(() => isSupabaseConfigured())

  function hasPermission(permissionKey) {
    if (!user.value) return false
    if (user.value.role === 'admin') return true
    const allowed = rolePermissions.value[user.value.role] || []
    return allowed.includes(permissionKey)
  }

  async function logAudit(action, resource, details = '') {
    const entry = {
      id: `audit-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      actor_id: user.value?.id || null,
      actor_email: user.value?.email || 'anonymous',
      actor_role: user.value?.role || 'guest',
      action,
      resource,
      details,
      created_at: new Date().toISOString()
    }

    auditLogs.value = [entry, ...auditLogs.value].slice(0, 100)
    saveJson(STORAGE_KEYS.AUDIT, auditLogs.value)

    if (supabase && authMode.value === 'supabase' && user.value) {
      try {
        await supabase.from('audit_logs').insert({
          actor_id: user.value.id,
          actor_email: user.value.email,
          actor_role: user.value.role,
          action,
          resource,
          details
        })
      } catch (err) {
        console.warn('Gagal simpan audit log ke Supabase:', err)
      }
    }
  }

  async function syncSupabaseProfile(authUser) {
    if (!supabase || !authUser) return null

    const fallbackProfile = {
      id: authUser.id,
      email: authUser.email,
      full_name:
        authUser.user_metadata?.full_name ||
        authUser.user_metadata?.name ||
        authUser.email?.split('@')[0] ||
        'Pengguna Google',
      avatar_url: authUser.user_metadata?.avatar_url || authUser.user_metadata?.picture || '',
      role: 'viewer',
      provider: authUser.app_metadata?.provider || 'google',
      is_active: true,
      last_login_at: new Date().toISOString()
    }

    try {
      const { data, error } = await supabase
        .from('user_profiles')
        .select('*')
        .eq('id', authUser.id)
        .maybeSingle()

      if (error) {
        console.warn('Tabel user_profiles belum tersedia, menggunakan metadata Google:', error.message)
        return fallbackProfile
      }

      if (data) {
        return data
      }

      // Jika trigger belum membuat profil, buat profil baru
      const { count } = await supabase
        .from('user_profiles')
        .select('*', { count: 'exact', head: true })

      const newProfile = {
        ...fallbackProfile,
        role: count === 0 ? 'admin' : 'viewer'
      }

      const { data: inserted } = await supabase
        .from('user_profiles')
        .insert(newProfile)
        .select()
        .single()

      return inserted || newProfile
    } catch (err) {
      console.warn('Fallback ke metadata Google:', err)
      return fallbackProfile
    }
  }

  async function fetchUsers() {
    if (supabase && authMode.value === 'supabase') {
      try {
        const { data, error } = await supabase
          .from('user_profiles')
          .select('*')
          .order('created_at', { ascending: true })

        if (!error && Array.isArray(data) && data.length > 0) {
          users.value = data
          return
        }
      } catch (err) {
        console.warn('Gagal memuat user_profiles dari Supabase:', err)
      }
    }
    users.value = loadJson(STORAGE_KEYS.USERS, DEMO_USERS)
  }

  async function fetchAuditLogs() {
    if (supabase && authMode.value === 'supabase') {
      try {
        const { data, error } = await supabase
          .from('audit_logs')
          .select('*')
          .order('created_at', { ascending: false })
          .limit(80)

        if (!error && Array.isArray(data) && data.length > 0) {
          auditLogs.value = data
        }
      } catch (err) {
        console.warn('Gagal memuat audit_logs:', err)
      }
    }
  }

  async function initAuth() {
    if (initialized.value) return
    loading.value = true
    authError.value = ''

    try {
      if (supabase) {
        const {
          data: { session },
          error
        } = await supabase.auth.getSession()

        if (error) throw error

        if (session?.user) {
          authMode.value = 'supabase'
          user.value = await syncSupabaseProfile(session.user)
          await Promise.all([fetchUsers(), fetchAuditLogs()])
        }

        if (!authSubscription) {
          const { data } = supabase.auth.onAuthStateChange(async (event, sessionState) => {
            if (event === 'SIGNED_IN' && sessionState?.user) {
              authMode.value = 'supabase'
              user.value = await syncSupabaseProfile(sessionState.user)
              await Promise.all([fetchUsers(), fetchAuditLogs()])
              await logAudit('SSO_LOGIN', 'Google OAuth (Supabase)', `Login berhasil sebagai ${user.value.email}`)
            } else if (event === 'SIGNED_OUT') {
              if (authMode.value === 'supabase') {
                user.value = null
              }
            }
          })
          authSubscription = data.subscription
        }
      }

      // Cek sesi Demo jika tidak sedang login Supabase
      if (!user.value) {
        const savedDemo = loadJson(STORAGE_KEYS.DEMO_USER, null)
        if (savedDemo) {
          authMode.value = 'demo'
          const latestRecord = users.value.find((u) => u.id === savedDemo.id) || savedDemo
          user.value = latestRecord
        }
      }
    } catch (err) {
      authError.value = err?.message || 'Gagal menginisialisasi sesi SSO.'
    } finally {
      loading.value = false
      initialized.value = true
    }
  }

  async function signInWithGoogle() {
    authError.value = ''
    if (!supabase) {
      authError.value =
        'Konfigurasi Supabase (.env) belum diisi. Isi VITE_SUPABASE_URL dan VITE_SUPABASE_ANON_KEY atau gunakan Mode Simulasi SSO di bawah.'
      return false
    }

    loading.value = true
    try {
      const { error } = await supabase.auth.signInWithOAuth({
        provider: 'google',
        options: {
          redirectTo: getOAuthRedirectUrl(),
          queryParams: {
            access_type: 'offline',
            prompt: 'consent'
          }
        }
      })

      if (error) throw error
      return true
    } catch (err) {
      authError.value = err?.message || 'Gagal memulai login Google SSO.'
      return false
    } finally {
      loading.value = false
    }
  }

  async function signInDemo(roleId = 'admin') {
    authError.value = ''
    const targetUser =
      users.value.find((u) => u.role === roleId && u.is_active) ||
      DEMO_USERS.find((u) => u.role === roleId) ||
      DEMO_USERS[0]

    const sessionUser = {
      ...targetUser,
      last_login_at: new Date().toISOString()
    }

    authMode.value = 'demo'
    user.value = sessionUser
    saveJson(STORAGE_KEYS.DEMO_USER, sessionUser)

    // Update last_login_at di daftar user lokal
    users.value = users.value.map((u) =>
      u.id === sessionUser.id ? { ...u, last_login_at: sessionUser.last_login_at } : u
    )
    saveJson(STORAGE_KEYS.USERS, users.value)

    await logAudit(
      'SSO_DEMO_LOGIN',
      'Simulasi Google SSO',
      `Masuk sebagai ${sessionUser.full_name} (${sessionUser.role})`
    )
    return true
  }

  async function signOut() {
    const email = user.value?.email || ''
    await logAudit('SSO_LOGOUT', 'Sesi Autentikasi', `Keluar dari sesi ${email}`)

    if (supabase && authMode.value === 'supabase') {
      await supabase.auth.signOut()
    }

    localStorage.removeItem(STORAGE_KEYS.DEMO_USER)
    user.value = null
  }

  async function updateUserRole(userId, newRole) {
    if (!hasPermission('rbac:manage_users')) {
      throw new Error('Anda tidak memiliki hak akses untuk mengubah peran pengguna.')
    }
    const target = users.value.find((u) => u.id === userId)
    if (!target) return

    const oldRole = target.role
    users.value = users.value.map((u) =>
      u.id === userId ? { ...u, role: newRole, updated_at: new Date().toISOString() } : u
    )
    saveJson(STORAGE_KEYS.USERS, users.value)

    if (user.value?.id === userId) {
      user.value = { ...user.value, role: newRole }
      if (authMode.value === 'demo') saveJson(STORAGE_KEYS.DEMO_USER, user.value)
    }

    if (supabase && authMode.value === 'supabase') {
      const { error } = await supabase
        .from('user_profiles')
        .update({ role: newRole, updated_at: new Date().toISOString() })
        .eq('id', userId)
      if (error) throw error
    }

    await logAudit(
      'RBAC_ROLE_UPDATE',
      target.email,
      `Peran diubah dari "${oldRole}" menjadi "${newRole}"`
    )
  }

  async function toggleUserActive(userId) {
    if (!hasPermission('rbac:manage_users')) {
      throw new Error('Anda tidak memiliki hak akses untuk mengubah status pengguna.')
    }
    const target = users.value.find((u) => u.id === userId)
    if (!target || target.id === user.value?.id) return

    const nextActive = !target.is_active
    users.value = users.value.map((u) =>
      u.id === userId ? { ...u, is_active: nextActive } : u
    )
    saveJson(STORAGE_KEYS.USERS, users.value)

    if (supabase && authMode.value === 'supabase') {
      await supabase
        .from('user_profiles')
        .update({ is_active: nextActive, updated_at: new Date().toISOString() })
        .eq('id', userId)
    }

    await logAudit(
      'RBAC_STATUS_UPDATE',
      target.email,
      `Status akun diubah menjadi ${nextActive ? 'Aktif' : 'Nonaktif'}`
    )
  }

  async function toggleRolePermission(roleId, permKey) {
    if (!hasPermission('rbac:manage_matrix')) return
    if (roleId === 'admin') return // Admin selalu memiliki semua hak akses

    const current = new Set(rolePermissions.value[roleId] || [])
    const enabled = !current.has(permKey)
    if (enabled) {
      current.add(permKey)
    } else {
      current.delete(permKey)
    }

    rolePermissions.value = {
      ...rolePermissions.value,
      [roleId]: Array.from(current)
    }
    saveJson(STORAGE_KEYS.MATRIX, rolePermissions.value)

    await logAudit(
      'RBAC_MATRIX_UPDATE',
      `Role: ${roleId}`,
      `Izin "${permKey}" ${enabled ? 'diaktifkan' : 'dicabut'}`
    )
  }

  async function resetPermissionMatrix() {
    if (!hasPermission('rbac:manage_matrix')) return
    rolePermissions.value = JSON.parse(JSON.stringify(DEFAULT_ROLE_PERMISSIONS))
    saveJson(STORAGE_KEYS.MATRIX, rolePermissions.value)
    await logAudit('RBAC_MATRIX_RESET', 'Matriks Hak Akses', 'Matriks dikembalikan ke konfigurasi default.')
  }

  return {
    user,
    initialized,
    loading,
    authError,
    authMode,
    users,
    rolePermissions,
    auditLogs,
    isAuthenticated,
    currentRole,
    roleInfo,
    supabaseReady,
    hasPermission,
    initAuth,
    signInWithGoogle,
    signInDemo,
    signOut,
    fetchUsers,
    fetchAuditLogs,
    updateUserRole,
    toggleUserActive,
    toggleRolePermission,
    resetPermissionMatrix,
    logAudit
  }
})

