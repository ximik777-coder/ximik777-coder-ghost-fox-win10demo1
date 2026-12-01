# Ghost Fox — портативный стелс-браузер для Windows 10/11 x64

Запуск одним двойным кликом по **`kenny.exe`**: без установки в реестр, без прав
администратора, без драйверов ядра и без консольных окон. Всё живёт в одной папке.

## Как это устроено

```
GHOST_FOX_WIN\
├── kenny.exe          нативный лаунчер-контроллер (чистый C, WinAPI + WinSock2)
├── core\              портативный LibreWolf (Gecko) + стартовая страница «Матрица»
├── profile\           профиль Gecko: user.js, compatibility.ini, userChrome.css, uBlock
├── dpi\               user-space туннель: xray.exe / sing-box.exe + mob1.json / mob2.json
├── src\               исходники на C
└── scripts\           build.sh (кросс-сборка mingw), setup_deps.sh (скачивание зависимостей)
```

- **kenny.exe** поднимает локальный HTTP API управления (`127.0.0.1:18080..18099`),
  встроенный SOCKS5-роутер для браузера (порт 1080 → бэкенд по режиму), управляет
  фоновым туннелем `xray.exe` (VLESS Reality, TLS 1.3) через `CREATE_NO_WINDOW`.
- Все дочерние процессы связаны **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`);
  корректно обрабатывается внутренний рестарт Gecko — лаунчер опрашивает
  `ActiveProcesses`, а не PID первого процесса. Закрыл браузер — все процессы убиты.
- **Zero Trace**: перед стартом и на выходе удаляется `parent.lock` и затираются
  кэши сессии (cache2, startupCache, crashes, minidumps, datareporting и др.).
- **Режимы**: `MOB1` (основной VLESS Reality), `MOB2` (быстрый, под 4K), `WIFI`
  (внешний SOCKS5-мост Happ / v2rayN / v2rayNG, по умолчанию `127.0.0.1:1080`),
  `OFF` (прямое соединение). Переключение на лету, без перезапуска браузера.
- **Матрица** (`core/matrix.html`): canvas-дождь, пульт режимов, строка поиска с
  приватными движками (DuckDuckGo / Startpage / Brave / SearXNG), чистка UTM-хвостов,
  радар пинга, импорт `vless://` в один клик и **Panic Mode** (тройной клик по
  логотипу → зачистка + маскировка под `404 Not Found (nginx)`).

## Быстрый старт

1. Положи LibreWolf Portable в `core\`, `xray.exe` — в `dpi\`, uBlock `.xpi` — в
   `profile\extensions\uBlock0@raymondhill.net.xpi` (или запусти `scripts/setup_deps.sh` в WSL2).
2. Двойной клик по `kenny.exe`.
3. На странице «Матрица» вставь свой `vless://` ключ → **IMPORT** → выбери режим.

Подробности — в [INSTALL.txt](INSTALL.txt).

## Сборка из исходников (WSL2)

```bash
sudo apt install -y mingw-w64
cd /mnt/d/GHOST_FOX_WIN
bash scripts/setup_deps.sh   # зависимости (опционально)
bash scripts/build.sh        # kenny.exe без единого предупреждения (-Wall -Wextra -Werror)
```

## API управления (только 127.0.0.1)

| Метод | Путь | Описание |
|---|---|---|
| GET | `/status` | режим, порты, статус туннеля, пинг, движок, WIFI-мост |
| POST/GET | `/mode?set=MOB1\|MOB2\|WIFI\|OFF` | переключение режима (`&host=IP&port=N` для WIFI) |
| POST | `/import` | тело = `vless://...`, парсинг на C → `dpi/mob1.json`, `dpi/mob2.json` |
| GET/DELETE | `/config` | статус ключа / стереть ключ и конфиги |

## Безопасность и правовой дисклеймер

Никаких драйверов ядра (WinDivert / Zapret / GoodbyeDPI), никакого `requireAdministrator`.
Инструмент предназначен для приватности и обхода цензуры в рамках действующего
законодательства вашей страны. Ответственность за использование — на пользователе.
