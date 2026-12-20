<div dir="rtl">

# KeepConnect Pro (KpC Pro) — نسخه v1.0.14

> **[English Documentation (README.md)](README.md)**

درود بر مردم شریف و صبور ایران

با کسب اجازه و تشکر از **pattNG** و **CluvexStudio** و بقیه رفقایی که کمک کردن

---

### معرفی پروژه
**KeepConnect Pro (KpC Pro)** یک کلاینت VPN، پروکسی و ابزار پیشرفته دور زدن فیلترینگ چند‌هسته‌ای (Multi-Core) برای اندروید است که با **Kotlin** و **Jetpack Compose** و تم اختصاصی سه‌بعدی **KeepTheme** طراحی شده است.

---

### هسته‌های اتصال (Multi-Core Architecture)
- **Xray-core** — پشتیبانی از VLESS، VMess، Trojan، Reality، XHTTP، gRPC، WS، Fragment و Mux
- **V2Fly Core (v5)** — هسته استاندارد V2Ray نسخه ۵
- **Sing-box Hybrid** — پشتیبانی از Hysteria2، TUIC، ShadowTLS، WireGuard و Reality
- **Aether Engine** — هسته پرسرعت مبتنی بر Rust (پشتیبانی از WARP / MASQUE و IPv4/IPv6)
- **AmneziaWG / WireGuard** — تونل WireGuard با مبهم‌سازی پکت (`Jc / Jmin / Jmax / S1 / S2 / H1-H4`)
- **OpenVPN** — کلاینت `.ovpn` (TCP/UDP) با دور زدن DPI
- **Tor + Lyrebird** — پشتیبانی از Pluggable Transports (`obfs4`, `webtunnel`, `snowflake`)
- **Psiphon Chain** — هسته داخلی Psiphon همراه با لیست سرور داخلی
- **DNS Tunnel & DPI Bypass** — پشتیبانی از MasterDNS، StormDNS، DoH/DoT و قطعه‌بندی TLS
- **SSH Tunnel** — تونل دینامیک SOCKS5 با JSch

### سرویس‌های رایگان داخلی (Built-in Free VPNs)
- **Firefox VPN (Mozilla FPN)** — نمایش گرافیکی حجم باقی‌مانده لحظه‌ای، تشخیص دقیق شهر و سرور بدون تکرار
- **Opera Free VPN** — ثبت‌نام و احراز هویت Digest همراه با Anti-DPI TLS Fragmentation و DoH
- **Riseup VPN** — دریافت گواهی Anti-DPI و ذخیره لیست سرورها برای استفاده سریع

---

### امکانات کلیدی
- **تم اختصاصی KeepTheme و رابط کاربری سه‌بعدی:** دکمه اتصال گرافیکی Flower of Life، صفحه تنظیمات سه‌بعدی (`Settings3DScreen`)، اسلایدر تعاملی MTU و نوتیفیکیشن سه‌بعدی
- **مرکز اسکنرهای پیشرفته (7-in-1 Scanner Hub):** اسکنر IP تمیز IPv4/IPv6، اسکنر حرفه‌ای SNI (Reality و Bug-Host)، اسکنر پورت و TLS/ECH، اسکنر DNS، اسکنر WARP و تست سرعت حرفه‌ای
- **ابزارهای شبکه و حریم خصوصی:** فیلتر برنامه‌ها (Split Tunneling)، مسیریابی هوشمند GeoIP/GeoSite، اشتراک‌گذاری VPN روی Wi-Fi (HTTP/SOCKS5)، شبیه‌ساز GPS، کاشی‌های سریع (Quick Settings Tiles) و ترمینال داخلی KeepTerminal
- **بهینه‌سازی سرعت و باتری:** اجرای غیرمسدودکننده هنگام شروع، سوییچ سریع بین کانفیگ‌ها بدون باقی ماندن هسته‌های قبلی، و توقف کامل انیمیشن‌های GPU در پس‌زمینه و حالت صفحه خاموش
- **بک‌اند Cloudflare Worker:** مدیریت اشتراک‌ها و API امن در مسیر `cloudflare-worker/`

---

### لایسنس (License)
این پروژه تحت مجوز **GNU General Public License v3.0 (GPL-3.0)** منتشر شده است — جزئیات بیشتر در فایل [LICENSE](LICENSE).

</div>
