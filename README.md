# DotProxy — единое Android-приложение (телефоны + Android TV) для YouTube и Telegram

Локальное Android-приложение **без root**, объединяющее:
- **Встроенный `tg-ws-proxy` (Go):** прозрачный перехват трафика Telegram через `VpnService` (разбор MTProto obfuscated2 + туннелирование в `wss://kws*.web.telegram.org/apiws` + опциональный фолбэк на Cloudflare Worker) — **без ручной настройки прокси в Telegram**.
- **Нативный `byedpi` (`ciadpi`):** локальный DPI-обход для YouTube + автоматический сброс QUIC (`UDP/443`) + опциональный резервный прокси (`SOCKS5` / `HTTPS` / `VLESS-WS`), если у конкретного провайдера локальный DPI не пробивает YouTube.
- **Умный сплит-туннель:** перехватываются только целевые приложения (YouTube, SmartTube, клиенты Telegram, браузеры). Банки, Госуслуги и остальные приложения идут напрямую мимо VPN.
- **Полный автомат для взрослых пользователей:**
  - Главный экран с 1 большой кнопкой **Включить / Выключить**, индикаторами `YouTube` и `Telegram` и кнопкой **«Починить»**.
  - Реальная проверка связности (`youtube.com` + `i.ytimg.com` + `googlevideo.com` + `Telegram WS`).
  - Кэширование рабочего профиля отдельно под каждую сеть (домашний Wi-Fi / мобильный оператор).
  - Фоновый Watchdog (самовосстановление при сбоях) и автозапуск при загрузке телефона/ТВ.
  - Тихое обновление базы стратегий (`strategies.json`) и встроенное обновление APK с GitHub Releases.
  - Скрытый **«Режим эксперта»** — открывается **5 нажатиями** на логотип `DotProxy` или версию приложения.
- **Дизайн в стиле `dotify.fun`:** OLED-чёрный фон (`#000000`), стеклянные pill-капсулы и лёгкий 60fps Canvas с плавающими пульсирующими квадратами/кругами, реагирующими на статус и переключение Вкл/Выкл. Полная поддержка пульта Android TV (D-Pad).

## Сборка APK (автоматически через GitHub Actions)

1. Создайте репозиторий на GitHub и отправьте туда этот проект:
   ```bash
   git add .
   git commit -m "Initial DotProxy implementation"
   git remote add origin https://github.com/<USER>/<REPO>.git
   git push -u origin main
   ```
2. Откройте вкладку **Actions** в GitHub — workflow [`.github/workflows/build.yml`](.github/workflows/build.yml) автоматически:
   - скачает исходники `hufrea/byedpi`,
   - соберёт Go-ядро (`core.aar` через `gomobile`) для `arm64-v8a` и `armeabi-v7a`,
   - соберёт единый APK (для Android 7.0+ телефонов и Android TV),
   - прикрепит APK в **Artifacts** (а при пуше тега `v1.0.0` — создаст **GitHub Release** для автообновления внутри приложения).
3. В скрытом «Режиме эксперта» укажите свой `<USER>/<REPO>` (и URL `strategies.json`), чтобы телефоны и телевизоры семьи сами получали свежие стратегии и обновления APK.
