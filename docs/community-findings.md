# Исследования WhiteMAX и подтверждения R3

Источник: https://github.com/WhiteMAX-Mod/whitemaxmod/issues/38 (23.08.2026), относится к более старым версиям; это гипотезы для проверки. Не копировались чужие исходники или патчи.

## Подтверждено на оригинале 26.43.0

- DEX1: `Lm9b;.b(Ljava/lang/String;)Ljava/lang/String;` @ `0x111d5c` — XOR-декодер. Первые 4 байта — ключ; затем XOR с байтами ключа в обратном порядке, циклически. 122 непосредственно подтверждённых ссылок на декодируемые строки (см. JSON). Остальные возможны, сканер не является анализатором потоков данных.
- DEX1: `AccountInitializer.d` @ `0x1dd1a8`: отдельно вызываемая инициализация DPS, читает boolean-конфигурацию, строит `Laz6$a`, передаёт application, callbacks и выделенный executor. Вызывается `Lh6;.d` @ `0x33ecbc`. Патч не отключает весь AccountInitializer.
- DEX3: `DpsInitProvider.onCreate` @ `0x5342d4`: резервная инициализация, читает метаданные и ресурсный флаг. Provider в исходном манифесте disabled; добавлена защитная заглушка.
- DEX1: `Lomn;.a` @ `0x111468` — сериализация snapshots с clientTs, appVersion, ip, connectionType, operator, vpn, deviceId, uid, hosts, status; `URL.openConnection` и POST/gzip в `Lk2o;`. Конфигурационные ключи reportHosts, selfIpDetectionDomains, reachabilityHosts, sampleRate и другие. Не перехваченный запрос.
- DEX1: `Laz6;.P` @ `0x328bc4` — формирование/отправка пакета отчётов через `Lomn;.a`; заглушка только research, так как функция также обрабатывает файлы и состояние сессии.
- DEX1: `Lxxi;.d` @ `0x3b0590`: шесть внешних IP-echo URL; в том же методе `0x3b05ac` обнаружена закодированная строка `https://trace-flow.ru`. Последняя классифицирована как URL-кандидат, поскольку сканер не доказал поток значения до сетевого вызова. Никаких запросов к сервисам не выполняли.
- DEX1: `Lcyn;.a` — строки tun, ppp, tap, ipsec; `Lb4o;.d` — рефлексивные NetworkInterface/ConnectivityManager/NetworkCapabilities API. Это индикаторы определения сетевого окружения, не доказательство обхода VPN.
- DEX1: `Lwc6;.a` — deviceUniqueId, android_id; `Lwc6;.b` — SHA-256. Нужен отдельный анализ fallback-идентификатора и потоков данных.
- Локальные имена: dps_config.bin, dps_dont_report.bin, dps_log_entries.bin, dps_session.lock, dps_session.bin, dps_session.bin.tmp.

Не установлены: реальная частота отправки, действующая конфигурация сервера, прохождение трафика мимо VPN, фактическое содержимое отправленного запроса, полный список путей активации SDK. Не утверждаем намерение деанонимизации или вредоносность на основании строк.

## Регрессионные сигналы сообщества

| Ссылка | Сигнал | Проверка |
|---|---|---|
| https://github.com/WhiteMAX-Mod/whitemaxmod/issues/3 | Цифровой ID | UI/QR/идентификация; не блокировать домены по имени |
| https://github.com/WhiteMAX-Mod/whitemaxmod/issues/26 | Падение при отправке | Текст, вложения, разные чаты |
| https://github.com/WhiteMAX-Mod/whitemaxmod/issues/30 | Установка Android 16 | Подпись, ABI, выравнивание |
| https://github.com/WhiteMAX-Mod/whitemaxmod/issues/35 | Встроенный браузер | WebView/мини-приложения |
| https://github.com/WhiteMAX-Mod/whitemaxmod/issues/40 | QR | Создание QR/цифровой ID |
| https://github.com/WhiteMAX-Mod/whitemaxmod/releases | Возврат инициализации CallAnalyticsSender/UploadService ради стабильности; возврат Firebase для push | Не удалять сервисы и transport; тестировать отдельно |
| https://github.com/WhiteMAX-Mod/whitemax/issues/2 | Сетевые подключения | Не смешивать штатное обнаружение смены сети и диагностику |

Внешние сообщения не доказывают причину ошибки или воспроизводимость на нашей версии. Остаточные задачи: call uploader, notification stats, native, perf, внутренний протокол, контакты/датчики, безопасный WebView. Не блокировать IP-echo домены глобально по этому отчёту; они могут использоваться другими приложениями.
