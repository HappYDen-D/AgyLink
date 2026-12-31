<div align="center">

<a href="https://github.com/HappYDen-D/AgyLink/releases/latest">
  <img src="assets/github/banner.png" alt="AgyLink — Route Switchboard for Antigravity" width="100%" />
</a>

<br />

<p>
  <b>🇷🇺 Русский</b> &nbsp;·&nbsp; <a href="README.en.md">🇬🇧 English</a>
</p>

<p>
  <a href="https://github.com/HappYDen-D/AgyLink/releases/latest"><img src="https://img.shields.io/github/v/release/HappYDen-D/AgyLink?style=for-the-badge&color=20df9f&labelColor=10141b&label=RELEASE" alt="Release" /></a>
  <a href="https://github.com/HappYDen-D/AgyLink/releases"><img src="https://img.shields.io/github/downloads/HappYDen-D/AgyLink/total?style=for-the-badge&color=38bdf8&labelColor=10141b&label=DOWNLOADS" alt="Downloads" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-e11d48?style=for-the-badge&labelColor=10141b&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Windows-x64-cbd5e1?style=for-the-badge&labelColor=10141b&logo=windows&logoColor=white" alt="Windows x64" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/HappYDen-D/AgyLink?style=for-the-badge&color=20df9f&labelColor=10141b" alt="MIT License" /></a>
</p>

<h3>
  Поставил, нажал одну кнопку — и Antigravity работает без системного VPN.
</h3>

<p>
  Нативное Windows-приложение на <b>Rust</b> (<code>egui / glow</code> + системный трей), которое снимает обе региональные блокировки <b>Antigravity</b> (CLI 1.6.0, Manager, IDE, VS Code Extension)<br />
  — без прав администратора, без покупки хостинга и без подмены TLS-сертификатов.
</p>

<p>
  <a href="https://github.com/HappYDen-D/AgyLink/releases/latest/download/agy-link.exe">
    <img src="https://img.shields.io/badge/%E2%AC%87%20%D0%A1%D0%9A%D0%90%D0%A7%D0%90%D0%A2%D0%AC%20AGY--LINK.EXE%20(v0.3.1)-20df9f?style=for-the-badge&labelColor=0a0d12" alt="Скачать agy-link.exe" height="36" />
  </a>
</p>

</div>

---

## 🖥 Интерфейс Route Switchboard

<div align="center">
  <img src="assets/github/preview_ui.png" alt="AgyLink v0.3.0 — Route Switchboard UI" width="100%" />
  <br />
  <sub>Главный экран <b>v0.3.0</b>: сегментированные шкалы здоровья пула и клиентов, сетка приложений 2×2, 4-уровневая страховка с 24 интерактивными узлами и живой компаньон Agy.</sub>
</div>

---

## 🎯 Какие 2 проблемы решает AgyLink

| Проблема | Что происходит в Antigravity | Как решает AgyLink |
| :--- | :--- | :--- |
| **1. Локальный экран региона** | `Your current account is not eligible for Antigravity, because it is not currently available in your location` | Безопасные проверенные x64-патчи (`agy.exe` **CLI 1.6.0** — оба гейта `handleAuthResult.func1` + `checkConsumerPlanEligibility`, `language_server.exe`, `main.js`) с уникальной проверкой в исполняемых PE-секциях, бэкапом `.agybak` и откатом в 1 клик. |
| **2. Сетевой отказ API (`403`)** | `FAILED_PRECONDITION: User location is not supported` на запросах к моделям | Локальный селективный HTTP `CONNECT` прокси (`127.0.0.1:53129`) + обратимое переименование `https_proxy` → `AG_LS_PROXY` внутри бинарников. В зарубежный шлюз уходят **только 5 AI-доменов Google**; OAuth-логины, браузер, `git` и остальная ОС работают напрямую (`DIRECT`). |

---

## ⚡ 4-уровневая страховка (автопереключение без разрыва сессии)

Весь трафик `Antigravity` / `agy` приходит в локальный прокси `127.0.0.1:53129`: обычные сайты, OAuth, GitHub и MCP сразу идут **напрямую (`DIRECT`)**, а 5 AI-доменов Google проходят через `GateDialer` с прозрачным **TLS `ClientHello` Replay** (до 4 попыток, **0 MITM**):

| Уровень | Канал выхода | Протоколы и проверка | Когда срабатывает |
| :---: | :--- | :--- | :--- |
| **01** | **Свои прокси / SNI** | `http://`, `https://` (TLS), `socks5h://`, `socks4a://`, `sni://` (списком через запятую) | Всегда в приоритете, если указаны пользователем на вкладке **«Узлы»** |
| **02** | **24 SmartDNS / SNI-узла** | DoH · DoT · UDP · прямой SNI · проверка `[4/4]` per-host с настоящим Google TLS | Основной бесплатный пул из коробки + автообновление списков через GitHub / jsDelivr |
| **03** | **Локальный VPN (автопоиск)** | Автоскан 20 портов (`v2rayN`, `Hiddify`, `Nekobox`, `Clash`, `WARP`, `Tor`) | Автоматически подхватывается как резерв, если на ПК запущен локальный VPN-клиент |
| **04** | **Экстренные открытые порты** | Зарубежные HTTP / SOCKS5 / SOCKS4a на портах `80`, `3128`, `8080`, `1080` с проверкой Google TLS | Включается сам (или кнопкой **«↻ Найти порты»**), если SmartDNS и локальный VPN недоступны |

---

## ✨ Ключевые возможности

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🌐 24 независимых SmartDNS / SNI-узла [4/4]</h4>
      <ul>
        <li>Из коробки встроен пул чистых узлов (<code>pereval-1..5</code>, <code>xbox-dns.ru</code>, <code>magicdns-1/2</code>, <code>dns-ai.ru</code>, <code>comss.one</code>, <code>astracat.ru</code> + резервный флот <code>bezmezhau</code>, <code>webshift</code>, <code>malw</code>, 7 подсетей <code>geohide</code>).</li>
        <li>Каждый узел проверяется параллельно сразу по <b>4 AI-доменам</b> с настоящим Google TLS + <code>HEAD /</code> HTTP-ответом.</li>
        <li><b>Негативный кэш per-host:</b> однохостовый или битый узел никогда не получит чужой домен.</li>
        <li>Автообновление списков через GitHub Raw + резервные зеркала <code>cdn.jsdelivr.net</code>.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🛡 Анти-DPI и прозрачный TLS-реплей</h4>
      <ul>
        <li><b>TLS ClientHello Failover (0 MITM):</b> при <code>EOF</code>/RST, таймауте <code>ServerHello</code> или TLS Alert <code>0x15 0x03</code> прокси незаметно переигрывает исходный <code>ClientHello</code> на следующий здоровый узел.</li>
        <li><b>Happy Eyeballs (1.2 с):</b> если основной узел завис на ТСПУ, резервные подключаются параллельно.</li>
        <li><b>Опциональная фрагментация ClientHello</b> (<code>2 + 3 + rest</code>) без драйверов и прав админа.</li>
        <li><b>Failover по логам Antigravity:</b> при отказе региона узел штрафуется, старые keep-alive туннели рвутся, а рабочие узлы закрепляются (<code>★</code>).</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>🧩 Безопасный патчер + Watchdog обновлений</h4>
      <ul>
        <li>Поддерживает <b>Antigravity CLI 1.6.0</b> (<code>agy.exe</code>), <b>Manager</b> (<code>language_server.exe</code>), <b>IDE</b> (<code>main.js</code>) и <b>VS Code Extension</b>.</li>
        <li>Верифицированный бэкап <code>.agybak</code>, проверка уникальности сигнатур в исполняемых PE-секциях, <code>fsync</code> и полный откат в один клик.</li>
        <li>Фоновый <b>Watchdog</b> (работает даже в трее): если Antigravity обновился, предупреждает и сам восстанавливает патчи после закрытия клиента.</li>
        <li>Кнопка <b>▶ Antigravity</b> запускает клиент напрямую с <code>AG_LS_PROXY</code> в обход кэша Проводника Windows 11.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🎛 Route Switchboard UI & Компаньон Agy</h4>
      <ul>
        <li>Двухколоночный матовый дашборд: сегментированные шкалы здоровья пула и клиентов, сетка 2×2 приложений, 4-уровневая полоса страховки и живой терминал логов.</li>
        <li><b>10 прозрачных поз Agy</b> с реакциями на подключение, ответ ИИ, смену узла, защитный барьер, обновление и сон.</li>
        <li>Мгновенное переключение на строгий минималистичный режим кнопкой <code>★ / ◎</code> в шапке.</li>
        <li>Постоянный ротируемый лог <code>%APPDATA%\AgyLink\agylink.log</code> (до 256 КБ, без секретов).</li>
      </ul>
    </td>
  </tr>
</table>

---

## ✦ Живой компаньон Agy (10 состояний)

<div align="center">
  <img src="assets/github/mascot_strip.png" alt="AgyLink Mascot States — Standby, Active, Barrier, Hot Switch" width="100%" />
  <br />
  <sub>Не хочется аниме-панель? Один клик по кнопке <code>◎</code> в правом верхнем углу переключает интерфейс в строгий минималистичный Switchboard.</sub>
</div>

---

## 🚀 Быстрый старт (30 секунд)

1. Скачай готовый автономный **[agy-link.exe](https://github.com/HappYDen-D/AgyLink/releases/latest/download/agy-link.exe)** (права администратора и установка не нужны).
2. Запусти `agy-link.exe` и нажми **⚡ ВКЛЮЧИТЬ** (если Antigravity открыт — кнопка сама закроет его и пропатчит).
3. Нажми **▶ Antigravity** в верхней панели (или открой новый терминал для `agy`) — готово!

> **Нужно всё вернуть назад?** Нажми **■ ОТКЛЮЧИТЬ** — AgyLink восстановит оригинальные файлы 1-в-1 из `.agybak`, удалит `AG_LS_PROXY` и остановит прокси.

### Горячие клавиши и CLI-режим

```powershell
# Диагностика клиентов и всех 24 SmartDNS / локального VPN без запуска GUI
.\agy-link.exe --check

# То же самое + поиск живых зарубежных прокси на открытых портах (Tier 4)
.\agy-link.exe --check --emergency

# Разовый запуск любой команды через временный прокси (без патча и правки реестра)
.\agy-link.exe --run -- agy
```

| Сочетание | Действие |
| :--- | :--- |
| `Ctrl + R` | Перепроверить пул узлов и клиенты |
| `Ctrl + Shift + R` | Мгновенно сменить активный узел и сбросить старые сокеты |
| `Ctrl + 1` / `2` / `3` | Переключение вкладок `ОБЗОР` / `УЗЛЫ` / `ЛОГ` |
| `Ctrl + Q` | Полностью закрыть AgyLink и остановить прокси (даже при включённом «В трей») |

---

## 🔧 Технические детали и для продвинутых

<details>
<summary><b>Какие домены маршрутизируются (белый список)</b></summary>
<br />

Через зарубежный шлюз идут **только** эти 5 AI-доменов Antigravity:
- `cloudcode-pa.googleapis.com`
- `daily-cloudcode-pa.googleapis.com`
- `aicode.googleapis.com`
- `generativelanguage.googleapis.com`
- `cloudaicompanion.googleapis.com`

Всё остальное (`accounts.google.com`, `oauth2.googleapis.com`, GitHub, MCP-серверы, браузеры, системный трафик) идёт строго **напрямую (`DIRECT`)**. Системный `HTTPS_PROXY` в Windows никогда не изменяется.

</details>

<details>
<summary><b>Поддерживаемые схемы своих прокси (Tier 1) и DNS</b></summary>
<br />

В поле **«Свои прокси или SNI»** можно указать сразу несколько адресов через запятую (с автоматическим failover):
- `http://user:pass@host:8080`
- `https://user:pass@host:8443` *(TLS-туннель до самого прокси)*
- `socks5h://127.0.0.1:10808` *(удалённый DNS-резолв)*
- `socks4a://1.2.3.4:1080`
- `sni://1.2.3.4:443` *(прямой SNI-шлюз)*

В поле **«Свои SmartDNS»** поддерживаются `https://.../dns-query` (DoH), `tls://host:853` (DoT), `IPv4:53` (UDP), `sni://IP`, а также удалённый JSON-фид (`providers.example.json`).

</details>

<details>
<summary><b>Свой микро-SNI-шлюз на 15 строк nginx (опционально)</b></summary>
<br />

Если у тебя есть свой зарубежный VPS и хочется 100% независимости от публичных пулов — достаточно `nginx` с модулем `stream` + `ssl_preread` (TLS не расшифровывается, посторонний трафик режется белым списком):

```nginx
stream {
    map $ssl_preread_server_name $ag_backend {
        cloudcode-pa.googleapis.com       cloudcode-pa.googleapis.com:443;
        daily-cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com:443;
        aicode.googleapis.com             aicode.googleapis.com:443;
        generativelanguage.googleapis.com generativelanguage.googleapis.com:443;
        cloudaicompanion.googleapis.com   cloudaicompanion.googleapis.com:443;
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

После этого впиши `sni://<IP_СЕРВЕРА>:443` в поле своих прокси в AgyLink.

</details>

<details>
<summary><b>Сборка из исходников (Rust)</b></summary>
<br />

```powershell
git clone https://github.com/HappYDen-D/AgyLink.git
cd AgyLink
cargo test
cargo build --release
```

Готовый автономный бинарник: `target\release\agy-link.exe` (0 внешних DLL, статический запуск).

</details>

<details>
<summary><b>Приватность и безопасность</b></summary>
<br />

- **Ноль MITM:** AgyLink не генерирует и не ставит никаких корневых CA-сертификатов. Весь TLS идёт end-to-end напрямую к серверам Google.
- **Ноль телеметрии:** приложение ничего не отправляет разработчику; все настройки и ротируемый лог (`agylink.log`, без токенов и паролей) хранятся локально в `%APPDATA%\AgyLink\`.
- **100% открытый исходный код:** все бинарные сигнатуры и замены полностью прозрачны в [`src/patcher.rs`](src/patcher.rs) и проверяются юнит-тестами (`cargo test`).

</details>

---

<div align="center">
  <sub>Сделано на Rust · Распространяется под лицензией <a href="LICENSE">MIT</a> · Если проект выручил — поставь ⭐</sub>
</div>
