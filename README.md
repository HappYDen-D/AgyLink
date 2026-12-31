# AgyLink (Rust / Windows)

Открытое нативное Windows-приложение на Rust (`egui / glow` + системный трей), которое решает обе проблемы запуска **Antigravity** (CLI, Manager, IDE, Extension) без системного VPN, без прав администратора и без установки самоподписанных CA-сертификатов:

1. **Локальный гейт `not available in your location`:** безопасные проверенные x64-патчи (`agy.exe` CLI **1.6.0** — оба гейта `handleAuthResult.func1` и `checkConsumerPlanEligibility`, `language_server.exe`, `main.js`) с проверкой уникальности в исполняемых PE-секциях, верифицированным бэкапом `.agybak` и откатом в один клик.
2. **Сетевой гейт `403 / FAILED_PRECONDITION: User location is not supported`:** встроенный локальный селективный HTTP CONNECT-прокси (`127.0.0.1:53129`) + обратимое переименование `https_proxy` → `AG_LS_PROXY` в бинарниках Antigravity. Системный `HTTPS_PROXY` не трогается (`git`, браузеры и `npm` работают как обычно).

## Как работает «поставил и пользуешься» без покупки хостинга

- Через зарубежный выход идут **только** AI-домены Antigravity (`cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `aicode.googleapis.com`, `generativelanguage.googleapis.com`, `cloudaicompanion.googleapis.com`); вход в Google / OAuth и всё остальное — напрямую `DIRECT`.
- Из коробки встроен боевой пул из **24 независимых AI SmartDNS / SNI-узлов** (в приоритете чистые полные `4/4` узлы `pereval-1..5`, `xbox-dns.ru`, `magicdns-1/2`, `dns-ai.ru`, `comss.one`, `astracat.ru`; в резерве `bezmezhau-1/2`, `webshift`, `malw.link`, `malw-2/3` + 7 отдельных EU/US подсетей `geohide`) с поддержкой шифрованных **DoH (HTTP/2)**, **DoT (TLS:853)**, **UDP:53** и прямого **SNI-фоллбэка**. Каждый узел проверяется параллельно по всем 4 ключевым доменам (`cloudcode-pa`, `daily-cloudcode-pa`, `aicode`, `generativelanguage`) с настоящим TLS + `HEAD /` HTTP-ответом и **негативным кэшированием per-host**: однохостовый или битый узел никогда не получит чужой домен.
- **4-уровневый failover (если один канал или порт недоступен — автоматически работает следующий):**
  1. **Список своих прокси / SNI (высший приоритет):** можно вписать сразу несколько адресов через запятую (`http://`, `https://` с TLS до самого прокси, `socks5h://`, `socks4a://`, `sni://IP:443`) — при отказе первого прокси автоматически переключится на резервный.
  2. **Пул из 24 независимых SmartDNS / SNI-узлов + автообновление из GitHub / jsDelivr:** в фоне подтягиваются свежие списки IP из `ImMALWARE/dns.malw.link` (с резервным зеркалом `cdn.jsdelivr.net`); в настройках можно подключить свой `providers.json` или добавить свои `https://`, `tls://`, `IPv4` и `sni://IP` адреса.
  3. **Автопоиск локального VPN / прокси (20 портов):** если на ПК уже запущен системный прокси Windows, переменные среды `HTTPS_PROXY`/`ALL_PROXY` или локальный клиент (v2rayN, Hiddify, Nekoray, NekoBox/Sing-Box, Clash/Mihomo, Cloudflare WARP `40000`, Shadowsocks/Outline, Privoxy, v2rayA, Tor / Tor Browser), AgyLink проверяет его до Google AI и держит как автоматический резерв (при отключении VPN протухший порт сбрасывается сразу).
  4. **Экстренный резерв — открытые зарубежные прокси на разных портах (`80`, `3128`, `8080`, `8007`, `1080`, `10996`, `40011` и др.):** когда SmartDNS и локальный VPN недоступны (или по кнопке **«Найти открытые прокси»** / `agy-link.exe --check --emergency`), AgyLink подтягивает ежечасные списки (`monosans/proxy-list` + `proxifly` с зеркалами `cdn.jsdelivr.net`) и проверяет каждый прокси настоящим сертификатом Google + `HEAD /`.
- **Устойчивость к блокировкам, DPI и сбоям Windows 11:**
  - **Прозрачный TLS `ClientHello` failover (без MITM):** если первый узел оборвал TLS-рукопожатие (`EOF`/RST, таймаут `ServerHello` или TLS Alert `0x15 0x03`), AgyLink незаметно для Antigravity переигрывает исходный `ClientHello` на следующий здоровый узел (до 4 попыток на одно соединение).
  - **Happy Eyeballs (staggered parallel dial):** если основной узел завис на ТСПУ дольше 1.2 с, резервные узлы подключаются параллельно — переключение происходит за ~1.2 с вместо 5–15 с.
  - **Прямой запуск Antigravity с `AG_LS_PROXY`:** кнопка **«▶ Открыть Antigravity» / «↻ Перезапустить Antigravity»** запускает `Antigravity.exe` напрямую с прокинутой переменной `AG_LS_PROXY`, минуя кэш Проводника Windows 11 (`WM_SETTINGCHANGE`).
  - **Опциональная Анти-DPI фрагментация TLS ClientHello** (`Узлы → Дополнительно`): разбивает первый ClientHello на 2+3+остаток байта без прав администратора и драйверов.
  - **Failover по логам Antigravity + постоянный лог `%APPDATA%\AgyLink\agylink.log`:** фоновый tail-монитор отслеживает логи `language_server` / `ls-main.log` / `cli-*.log`, штрафует узел (включая `emergency:` и `local_vpn`) при отказе региона, рвёт keep-alive сокеты и закрепляет (`★`) узлы, через которые модель реально ответила. Все события прокси дублируются в ротируемый файл `agylink.log` (до 256 КБ, без секретов), доступный кнопкой **«Файл лога»**.
- **Интерфейс Switchboard и маскот Agy:** компактный двухколоночный дашборд без зависаний окна (слева — статус туннеля с сегментированными шкалами, сетка 2×2 клиентов и 4-уровневая страховка; справа — прозрачная **Agy** с 10 живыми позами, репликами и KPI-плитками), плюс мгновенное переключение на минималистичный режим кнопкой `★ / ◎` в шапке.
- **Watchdog обновлений Antigravity:** работает даже когда AgyLink свёрнут в системный трей. Если автообновление Antigravity перезаписало бинарник, AgyLink предупреждает в окне и автоматически переприменяет патч, как только клиент закрыт.
- Для диагностики и запуска из терминала есть CLI-флаги: `agy-link.exe --check` и `agy-link.exe --run -- agy ...`.

## Сборка

```powershell
cd agy-unlocker-rs
cargo test
cargo build --release
```

Готовый автономный бинарник появится по пути `target\release\agy-link.exe`.

## Использование

1. Запустите `agy-link.exe` (права администратора не нужны).
2. Закройте Antigravity (или нажмите **«Закрыть и применить»** прямо в окне).
3. Нажмите **«Включить всё»** — приложение пропатчит найденные клиенты, выставит пользовательскую переменную `AG_LS_PROXY`, поднимет локальный прокси и проверит бесплатные маршруты.
4. Запустите Antigravity / `agy`. При закрытии окна AgyLink сворачивается в системный трей.
5. Кнопка **«Отключить и откатить»** полностью возвращает оригинальные файлы из `.agybak`, удаляет `AG_LS_PROXY` и останавливает прокси.

## Опционально: свой микро-SNI-прокси на 3 домена (15 строк `nginx`)

Если у вас уже есть зарубежный сервер и хочется полностью не зависеть от публичных SmartDNS, достаточно модуля `nginx` `stream` с `ssl_preread` (TLS не расшифровывается, посторонний трафик блокируется белым списком):

```nginx
stream {
    map $ssl_preread_server_name $ag_backend {
        cloudcode-pa.googleapis.com       cloudcode-pa.googleapis.com:443;
        daily-cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com:443;
        aicode.googleapis.com             aicode.googleapis.com:443;
        default                           127.0.0.1:9;
    }

    server {
        listen 443;
        resolver 1.1.1.1 valid=300s ipv6=off;
        ssl_preread on;
        proxy_pass $ag_backend;
    }
}
```

После этого в поле **«Свой прокси или SNI»** в AgyLink достаточно вписать `sni://<IP_СЕРВЕРА>:443`.
