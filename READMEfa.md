<div dir="rtl">

<p align="center">
  <img src="docs/logo.png" alt="لوگوی KeepConnect Pro" width="128" />
</p>

<h1 align="center">KeepConnect Pro (KpC Pro) — نسخه v1.1.4</h1>

<p align="center">
  <a href="README.md"><b>English Documentation (README.md)</b></a> •
  <a href="https://github.com/KeepC-Pro/KeepConnect-Pro/releases/latest"><b>دانلود آخرین نسخه امضاشده (APK)</b></a> •
  <a href="https://github.com/KeepC-Pro/KeepConnect-Pro/actions"><b>بیلد خودکار GitHub Actions</b></a>
</p>

درود بر مردم شریف و صبور ایران

با کسب اجازه و تشکر از **pattNG** و **CluvexStudio** و بقیه رفقایی که کمک کردن

---

### تصاویر محیط برنامه

| تنظیمات و کنترل هسته | سرویس‌های رایگان و تونل‌ها (Psiphon • WARP • Firefox • Riseup • SSH) |
| :---: | :---: |
| <img src="docs/screenshots/settings.jpg" alt="تنظیمات" width="280" /> | <img src="docs/screenshots/services.jpg" alt="سرویس‌های رایگان" width="280" /> |

---

### هسته‌های اتصال (Multi-Core Architecture)
- **Xray-core** — پشتیبانی از VLESS، VMess، Trojan، Reality، XHTTP، gRPC، WS، Fragment و Mux
- **V2Fly Core (v5)** — هسته استاندارد V2Ray نسخه ۵
- **Sing-box Hybrid** — پشتیبانی از Hysteria2، TUIC، ShadowTLS، WireGuard و Reality
- **Aether Engine** — هسته پرسرعت مبتنی بر Rust (پشتیبانی از Cloudflare WARP / MASQUE H2 و H3 QUIC و IPv4/IPv6)
- **Psiphon Core** — هسته بومی سایفون (`libpsiphon-tunnel-core.so`) با لیست سرور داخلی امضاشده و زنجیره‌سازی با MASQUE
- **AmneziaWG / WireGuard** — تونل WireGuard با مبهم‌سازی پکت (`Jc / Jmin / Jmax / S1 / S2 / H1-H4`)
- **OpenVPN** — کلاینت `.ovpn` (TCP/UDP) با دور زدن DPI
- **Tor + Lyrebird** — پشتیبانی از Pluggable Transports (`obfs4`, `webtunnel`, `snowflake`) و دریافت پل Moat
- **DNS Tunnel & DPI Bypass** — پشتیبانی از MasterDNS، StormDNS، DoH/DoT و قطعه‌بندی TLS
- **SSH Tunnel** — تونل دینامیک SOCKS5 با JSch (رمز عبور و کلید PEM)

### سرویس‌های رایگان داخلی (Built-in Free VPNs)
- **سایفون (Psiphon)** — انتخاب کشور، پروتکل‌های OSSH / Fronted-Meek / QUIC، لیست سرور آفلاین و زنجیره MASQUE
- **کلودفلر WARP و MASQUE** — ثبت کلید رایگان تک‌کلیکی، اسکنر اندپوینت داخلی، پشتیبانی از MASQUE H2 / H3 و WARP-in-WARP
- **Firefox VPN (Mozilla FPN)** — نمایش حجم مصرفی، انتخاب شهر و پل HTTP/2 و HTTP/1.1
- **Riseup VPN** — دریافت گواهی Anti-DPI و ذخیره دائمی لیست سرورها

### ویژگی‌های جدید نسخه v1.1.4
- **سازگاری کامل با اندروید ۱۴ تا ۱۷**: آزادسازی امن و فوری TUN (کاملاً سازگار با `fdsan` اندروید و رفع مشکل کرش هنگام اتصال و باز نشدن همراه بانک‌ها پس از قطع VPN)
- **کنسول زنده DogLog**: نمایش لحظه‌ای رویدادها، خطاها و تست مستقیم هر کانفیگ با آیکون اختصاصی سگ
- **هاب یکپارچه سرویس‌های رایگان**: سایفون، کلودفلر WARP/MASQUE، فایرفاکس VPN، رایزآپ و SSH یکجا در بخش Free VPN Services & Tunnels
- **آیکون و شورتکات‌های جدید KC**: آیکون اپلیکیشن، شورتکات‌های لانچر اندروید، چرخش پیوسته ۳۶۰ درجه Flower of Life و تایل‌های Quick Settings یکپارچه
- **بیلد و ریلیز خودکار با GitHub Actions**: تمام نسخه‌های امضاشده (`arm64-v8a`، `armeabi-v7a`، `x86`، `x86_64`، `universal` و `fdroid`) به‌صورت مستقیم توسط GitHub Actions ساخته و منتشر می‌شوند.

---

### لایسنس (License)
این پروژه تحت مجوز **GNU General Public License v3.0 (GPL-3.0)** منتشر شده است — جزئیات بیشتر در فایل [LICENSE](LICENSE).

</div>
