# SentinelGuard — Aplikasi Web Pendeteksi Malware, Google SSO (Supabase), RBAC & Rule-Base

**SentinelGuard** adalah aplikasi web keamanan siber berbasis **Vue 3** yang mengintegrasikan **Single Sign-On (SSO) Google melalui Supabase**, **mesin pendeteksi malware berbasis aturan (Rule-Base)**, **manajemen hak akses berbasis peran (RBAC + PostgreSQL RLS)**, serta **penyimpanan riwayat pemindaian multi-pengguna secara real-time**.

---

## Teknologi yang Digunakan

- **Frontend:** Vue 3 (Composition API), Vite 6, Vue Router 4, Pinia 3
- **Ikon & UI:** Lucide Vue Next, CSS Modern Dark Console
- **Autentikasi & Database:** Supabase Auth (**Google OAuth SSO**), PostgreSQL, Row Level Security (RLS), Supabase Realtime
- **Analisis Malware:** Web Crypto API (`SHA-256`), perhitungan Entropi Shannon, inspeksi Magic Bytes/Header, Regex & Heuristic Rule Engine

---

## Fitur Utama

### 1. Single Sign-On (SSO) — Supabase + Google OAuth
- Login menggunakan kredensial **Google** melalui `supabase.auth.signInWithOAuth({ provider: 'google' })`.
- Penanganan callback OAuth pada rute `/auth/callback` dan sinkronisasi otomatis profil ke tabel `public.user_profiles`.
- Dilengkapi **Mode Simulasi SSO** agar aplikasi tetap dapat dicoba secara lokal untuk seluruh peran (*Administrator*, *Security Analyst*, *Viewer*) sebelum `.env` diisi.

### 2. Pendeteksi Malware Multi-Lapis & Riwayat Tersimpan
- Mendukung 3 mode pemindaian: **Unggah Berkas (Drag & Drop)**, **Skrip / Payload**, dan **URL**.
- Analisis forensik real-time: sidik jari **SHA-256**, **Entropi Shannon**, deteksi **Magic Bytes Spoofing** (`MZ`/PE, `ELF`, `#!`), **Double Extension Spoofing**, signature **EICAR**, serta pola skrip & phishing.
- Setiap hasil pemindaian otomatis tersimpan ke tabel `public.scan_logs` di Supabase lengkap dengan **Supabase Realtime**:
  - **Administrator** & **Security Analyst** dapat melihat seluruh riwayat file yang diunggah oleh pengguna lain, menyaring berdasarkan pengunggah/tipe/status, dan mengekspor laporan ke **CSV**.
  - **Viewer** hanya dapat melihat riwayat pemindaian milik akunnya sendiri.

### 3. Mesin Rule-Base Dinamis
- CRUD penuh untuk aturan deteksi malware dengan 8 tipe kondisi:
  `regex`, `contains`, `hash_match`, `extension`, `double_extension`, `entropy_gt`, `magic_mismatch`, dan `file_size_gt`.
- Toggle aktif/nonaktif per rule, pengaturan tingkat keparahan (`low`, `medium`, `high`, `critical`), bobot skor risiko (`1–100`), dan rekomendasi aksi (`log`, `alert`, `quarantine`, `block`).
- **Live Rule Tester** langsung di dalam modal editor untuk menguji pola sebelum disimpan, serta fitur **Ekspor / Impor JSON**.

### 4. Hak Akses (Role-Based Access Control / RBAC)
- Ditegakkan secara berlapis pada **Vue Router Guard**, custom directive `v-permission`, **Matriks Hak Akses interaktif**, serta **Row Level Security (RLS)** di database PostgreSQL Supabase.
- Mencatat aktivitas penting (login SSO, pemindaian malware, perubahan rule, dan perubahan peran) pada **Audit Log**.

---

## Struktur Proyek

```text
├── index.html
├── package.json
├── vite.config.js
├── .env.example                 # Template environment variables Supabase
├── supabase/
│   └── schema.sql               # Skema tabel, trigger Google SSO, RLS & Realtime
├── test-samples/                # File uji simulasi aman (bukan malware asli)
│   ├── tagihan_palsu.pdf.ps1
│   ├── dropper_simulasi.js
│   ├── laporan_spoofed.pdf
│   └── dokumen_aman.txt
└── src/
    ├── main.js                  # Entry point Vue, Pinia, Router & directive v-permission
    ├── App.vue
    ├── assets/main.css          # Tema dan komponen styling global
    ├── lib/supabase.js          # Inisialisasi Supabase Client & OAuth redirect URL
    ├── config/rbac.js           # Definisi 3 role & 11 permission RBAC
    ├── directives/permission.js # Custom Vue directive v-permission
    ├── engine/
    │   ├── defaultRules.js      # 10 rule deteksi bawaan & sampel payload cepat
    │   └── ruleEngine.js        # Mesin evaluasi Rule-Base, SHA-256, Entropy & Magic Bytes
    ├── stores/
    │   ├── authStore.js         # State Google SSO, profil user, RBAC & Audit Log
    │   ├── rulesStore.js        # State CRUD Rule-Base (Supabase + fallback lokal)
    │   └── scannerStore.js      # State pemindaian, riwayat Supabase & Realtime
    ├── router/index.js          # Definisi rute & Navigation Guard berbasis RBAC
    ├── components/AppShell.vue  # Layout sidebar, topbar & indikator status SSO
    └── views/
        ├── LoginView.vue        # Halaman login Google SSO & simulasi peran
        ├── AuthCallbackView.vue # Penangan redirect callback Google OAuth
        ├── DashboardView.vue    # Ringkasan statistik, scan terbaru & izin aktif
        ├── ScannerView.vue      # Pendeteksi malware & tabel riwayat multi-pengguna
        ├── RulesView.vue        # Manajemen Rule-Base + Live Rule Tester
        ├── AccessControlView.vue# Manajemen pengguna SSO, Matriks RBAC & Audit Log
        └── UnauthorizedView.vue # Halaman Akses Ditolak (403)
```

---

## Cara Instalasi & Menjalankan Lokal

### Prasyarat
- **Node.js** versi 18 atau lebih baru (disarankan v20/v22)
- **npm**
- Akun **Supabase** & **Google Cloud Console** (untuk Google SSO produksi)

### Langkah Menjalankan
```bash
# 1. Install seluruh dependensi
npm install

# 2. Salin konfigurasi environment
cp .env.example .env

# 3. Jalankan server pengembangan
npm run dev
```

Akses aplikasi melalui browser di `http://localhost:5173`.

### Build Produksi
```bash
npm run build
npm run preview
```

---

## Panduan Konfigurasi Google SSO dengan Supabase

### 1. Siapkan Database di Supabase
1. Buat proyek baru di [Supabase Dashboard](https://supabase.com/dashboard).
2. Buka menu **SQL Editor**, salin seluruh isi file [`supabase/schema.sql`](supabase/schema.sql), lalu klik **Run**.
3. Script ini akan membuat 4 tabel (`user_profiles`, `detection_rules`, `scan_logs`, `audit_logs`), mengaktifkan **RLS**, mengaktifkan **Realtime** pada `scan_logs`, dan memasang trigger `handle_new_user()` (pengguna pertama yang login via Google otomatis menjadi `admin`, pengguna berikutnya menjadi `viewer`).

### 2. Buat Kredensial OAuth di Google Cloud Console
1. Buka [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Klik **Create Credentials → OAuth client ID → Web application**.
3. Pada bagian **Authorized redirect URIs**, tambahkan:
   ```text
   https://<PROJECT-REF-SUPABASE-ANDA>.supabase.co/auth/v1/callback
   ```
4. Simpan **Client ID** dan **Client Secret**.

### 3. Aktifkan Provider Google di Supabase
1. Di Supabase Dashboard, buka **Authentication → Providers → Google**.
2. Aktifkan **Enable Sign in with Google**, lalu masukkan **Client ID** dan **Client Secret** dari Google Cloud Console.
3. Buka **Authentication → URL Configuration**:
   - **Site URL:** `http://localhost:5173`
   - **Redirect URLs:** tambahkan `http://localhost:5173/auth/callback`

### 4. Isi File `.env`
Buka **Supabase → Project Settings → API**, salin **Project URL** dan **anon public key** ke file `.env`:

```env
VITE_SUPABASE_URL=https://xxxxxxxxxxxx.supabase.co
VITE_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6...
```

Restart server dengan `npm run dev`. Pada halaman login, indikator akan berubah menjadi **Supabase SSO Terhubung**.

---

## Role & Matriks Hak Akses (RBAC)

Aplikasi memiliki **3 peran utama**:

| Role | ID | Hak Akses Utama |
| :--- | :--- | :--- |
| **Administrator** | `admin` | Akses penuh (11/11 izin): Dashboard, Scanner, lihat & hapus semua riwayat scan seluruh pengguna, CRUD & hapus Rule-Base, kelola peran pengguna, ubah Matriks RBAC, dan Audit Log. |
| **Security Analyst** | `analyst` | 7/11 izin: Dashboard, Scanner, lihat & ekspor CSV semua riwayat scan seluruh pengguna, lihat/tambah/ubah/toggle Rule-Base, dan Audit Log. |
| **Viewer / Auditor** | `viewer` | 3/11 izin: Dashboard, jalankan Scanner, melihat riwayat scan milik sendiri saja, dan melihat Rule-Base (*read-only*). |

### Cara Menaikkan Role Pengguna
- **Via Aplikasi (oleh Admin):** Buka menu **Hak Akses (RBAC) → Pengguna SSO**, lalu ubah dropdown peran pengguna yang diinginkan.
- **Via Supabase SQL Editor** (jika akun Anda sendiri masih `viewer`):
  ```sql
  update public.user_profiles
  set role = 'admin', updated_at = now()
  where email = 'email-anda@gmail.com';
  ```
  Setelah itu refresh browser Anda.

---

## Daftar Rule-Base Bawaan & Panduan Pengujian

### Rule Bawaan (`src/engine/defaultRules.js`)
| Kode | Nama Rule | Tipe Kondisi | Severity | Bobot |
| :--- | :--- | :--- | :--- | :---: |
| `SIG-001` | EICAR Standard Anti-Virus Test Signature | `contains` | Critical | +100 |
| `SIG-002` | Known Malware SHA-256 Blocklist (EICAR) | `hash_match` | Critical | +100 |
| `SCR-101` | Obfuscated PowerShell Execution | `regex` | High | +55 |
| `SCR-102` | JavaScript Dynamic Eval / Base64 Dropper | `regex` | High | +45 |
| `SCR-103` | Reverse Shell / Remote Code Execution Payload | `regex` | Critical | +70 |
| `META-201` | Double Extension File Spoofing | `double_extension` | High | +60 |
| `META-202` | High-Risk Executable File Extension | `extension` | Medium | +30 |
| `HEU-301` | File Header / Magic Bytes Spoofing | `magic_mismatch` | Critical | +75 |
| `HEU-302` | High Shannon Entropy (Packed / Encrypted) | `entropy_gt` | Medium | +28 |
| `URL-401` | Suspicious Phishing / Credential Harvesting URL | `regex` | High | +50 |

### Uji Upload Berkas (Folder `test-samples/`)
Seluruh berkas di folder `test-samples/` **100% aman (bukan malware asli)** dan dapat langsung diunggah pada tab **Pindai Berkas**:
- `test-samples/tagihan_palsu.pdf.ps1` → **Kritis (`100/100`)** — memicu `SCR-101`, `META-201`, `META-202`, `URL-401`
- `test-samples/dropper_simulasi.js` → **Kritis (`95/100`)** — memicu `SCR-102`, `URL-401`
- `test-samples/laporan_spoofed.pdf` → **Kritis (`75/100`)** — memicu `HEU-301` (header `MZ` di dalam file `.pdf`)
- `test-samples/dokumen_aman.txt` → **Aman (`0/100`)** — kontrol pembanding bersih

### Uji URL (Tab **Pindai URL**)
- `http://secure-verify-google-login.xyz/auth/session` → **Berbahaya (`50/100`, `URL-401`)**
- `https://xn--gogle-login-9pa.com/verify` → **Berbahaya (`50/100`, `URL-401`)**
- `http://198.51.100.25/download/invoice.pdf.exe` → **Kritis (`100/100`, `URL-401`, `META-201`, `META-202`)**
- `https://vuejs.org/guide/introduction.html` → **Aman (`0/100`)**

---

## Lisensi
Proyek ini dibuat untuk keperluan pembelajaran, prototipe keamanan aplikasi web, dan demonstrasi integrasi Vue.js + Supabase SSO + RBAC + Rule-Base.
