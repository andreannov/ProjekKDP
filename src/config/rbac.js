export const ROLES = {
  admin: {
    id: 'admin',
    label: 'Administrator',
    badgeClass: 'badge-admin',
    description:
      'Akses penuh ke seluruh sistem: manajemen pengguna, matriks hak akses, CRUD rule-base, pemindaian malware, dan audit log.'
  },
  analyst: {
    id: 'analyst',
    label: 'Security Analyst',
    badgeClass: 'badge-analyst',
    description:
      'Dapat memindai malware, melihat seluruh riwayat pemindaian, menambah & mengubah rule deteksi, serta meninjau audit log.'
  },
  viewer: {
    id: 'viewer',
    label: 'Viewer / Auditor',
    badgeClass: 'badge-viewer',
    description:
      'Dapat melihat ringkasan dashboard, menjalankan pemindaian malware, melihat riwayat pemindaian sendiri, dan membaca rule-base (read-only).'
  }
}

export const PERMISSIONS = [
  {
    key: 'dashboard:view',
    label: 'Lihat Dashboard',
    group: 'Umum',
    description: 'Melihat statistik ancaman, status SSO, dan ringkasan sistem.'
  },
  {
    key: 'scanner:run',
    label: 'Jalankan Pemindaian Malware',
    group: 'Pendeteksi Malware',
    description: 'Memindai berkas, skrip/payload, dan URL menggunakan mesin rule-base.'
  },
  {
    key: 'scanner:history_all',
    label: 'Lihat Semua Riwayat Scan',
    group: 'Pendeteksi Malware',
    description: 'Melihat riwayat pemindaian dari seluruh pengguna (bukan hanya milik sendiri).'
  },
  {
    key: 'rules:view',
    label: 'Lihat Rule-Base',
    group: 'Rule-Base Engine',
    description: 'Membaca daftar rule deteksi malware beserta konfigurasi skornya.'
  },
  {
    key: 'rules:create',
    label: 'Tambah Rule Baru',
    group: 'Rule-Base Engine',
    description: 'Membuat rule deteksi baru (regex, signature, heuristik, metadata).'
  },
  {
    key: 'rules:edit',
    label: 'Ubah & Toggle Rule',
    group: 'Rule-Base Engine',
    description: 'Mengedit pola, bobot, aksi, atau mengaktifkan/menonaktifkan rule.'
  },
  {
    key: 'rules:delete',
    label: 'Hapus Rule',
    group: 'Rule-Base Engine',
    description: 'Menghapus rule dari basis aturan secara permanen.'
  },
  {
    key: 'rbac:view',
    label: 'Lihat Halaman Hak Akses',
    group: 'Hak Akses (RBAC)',
    description: 'Melihat daftar pengguna terdaftar dan matriks hak akses per peran.'
  },
  {
    key: 'rbac:manage_users',
    label: 'Kelola Peran Pengguna',
    group: 'Hak Akses (RBAC)',
    description: 'Mengubah role pengguna (Admin / Analyst / Viewer) dan status aktif.'
  },
  {
    key: 'rbac:manage_matrix',
    label: 'Ubah Matriks Hak Akses',
    group: 'Hak Akses (RBAC)',
    description: 'Menyesuaikan izin (permission) untuk peran Security Analyst & Viewer.'
  },
  {
    key: 'audit:view',
    label: 'Lihat Audit Log',
    group: 'Keamanan & Audit',
    description: 'Memantau catatan aktivitas login SSO, pemindaian, dan perubahan aturan.'
  }
]

export const DEFAULT_ROLE_PERMISSIONS = {
  admin: PERMISSIONS.map((p) => p.key),
  analyst: [
    'dashboard:view',
    'scanner:run',
    'scanner:history_all',
    'rules:view',
    'rules:create',
    'rules:edit',
    'audit:view'
  ],
  viewer: ['dashboard:view', 'scanner:run', 'rules:view']
}

export const DEMO_USERS = [
  {
    id: 'demo-admin-001',
    email: 'admin.security@sentinel.local',
    full_name: 'Nadia Pratama (Admin)',
    avatar_url: '',
    role: 'admin',
    provider: 'google',
    is_active: true,
    last_login_at: new Date().toISOString()
  },
  {
    id: 'demo-analyst-002',
    email: 'analyst.soc@sentinel.local',
    full_name: 'Raka Mahendra (Analyst)',
    avatar_url: '',
    role: 'analyst',
    provider: 'google',
    is_active: true,
    last_login_at: new Date(Date.now() - 3600 * 1000 * 2).toISOString()
  },
  {
    id: 'demo-viewer-003',
    email: 'viewer.audit@sentinel.local',
    full_name: 'Dina Kusuma (Viewer)',
    avatar_url: '',
    role: 'viewer',
    provider: 'google',
    is_active: true,
    last_login_at: new Date(Date.now() - 3600 * 1000 * 14).toISOString()
  }
]

