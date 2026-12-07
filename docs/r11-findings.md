# MAX 26.43.0 (6941) — R11, статический предрелизный аудит

Исходник `MAX (1).apk`, SHA-256 `4773087c0410cbbe58350b0099882ffbaa5cc0cd257a12c38a81e9d806a55629`. CDN повторно не разрешается по DNS. Android SDK/ADB/эмулятор/KVM недоступны. Ни один P0 не принят для production. Исследование не доказывает вредоносность оригинала и не гарантирует прекращения телеметрии.

## Новые доказательства

### CCT / ML
- `classes2.dex Lwxo.get` (0x836728) создаёт фабричные транспорты с `FIREBASE_ML_SDK`, json/proto. `Layo.<init>` и `Lg9p.<init>` создают ленивые экземпляры фабрики. Сами `Layo.a(Le3h;)V` (0x8369e4) и `Lg9p.a(Lyk;)V` (0x84d8e8) сериализуют события и вызывают `Locl.a(Lyr0;)V` по адресам 0x836af0, 0x84d950, 0x84d996. `Locl.a` передаёт Runnable в Executor (0x71b906). Это доказательство пути постановки событий, не доказательство конкретного отправленного пакета.
- `Ljxh.a` содержит schema migrations `events`, `event_metadata`, `event_payloads`, `transport_contexts`, `log_event_dropped`, `global_log_event_state`. `Lhl7.get` содержит имя `com.google.android.datatransport.events`. `Lgsh.F` читает `pseudonymous_id`, `product_id`, `experiment_ids_clear_blob`, `experiment_ids_encrypted_blob`, `experiment_ids_encrypted_list_blob` и остальные данные очереди. Наличие полей не доказывает их заполнение.
- `Ljcl.a` удаляет события с `num_attempts >= 16`. `Ldbn.Q` планирует JobScheduler; `Lotb.p` обрабатывает batch, генерирует `GDT_CLIENT_METRICS`, вызывает `Lup.l`, и планирует повторные попытки/транзакции. Не заглушать общий scheduler, transport, SQLite или фиктивно подтверждать отправку. Для Production требуется безопасная обработка ранее накопленных записей и отдельная политика диагностических событий.
- Research: новые точечные правила `cct.ml_logger_a`, `cct.ml_logger_b` (ранний void-return только в указанных лог-сериализаторах). Манифест не изменён. ML inference/модельные функции не изменены непосредственно. Runtime-эффект не проверен.

### OneLog, видеотелеметрия
- Файловый маршрут: `Lgt4.i` (0x1d0e98) -> `Lgvl.a` (0x46a700) -> `Lbtd.<init>` (0x46a724) -> `Ldt.d` (0x46a72a). `Lbtd.f` читает файл и сериализует log.externalLog.upload. `Lym5.b` вызывает `Lpu.f` при сериализации. Вызов виртуальный; конкретный путь по объекту запроса уточнён. `Lgt4.i` уже заглушён правилом `onelog.upload`.
- Отдельный маршрут: `Lgvo.l`, `Lgvo.p`, `Lgvo.q` создают события `play`, `watch_coverage_live`, `watch_coverage_record`, передают `Ltr2` в Executor; `Ltr2.run` (0x1a5430, 0x1a5436) создаёт `Lctd` с `log.externalLog` и передаёт в `Ldt.d`. `Lgvo.a` формирует поля `vid`, `vsid`, `cdn_host`, `quality`, `place`, `in_history`, `offline`, `from_downloads`, `event_number` и др. Это самостоятельный кандидат на остаточную передачу, покрытие предыдущими правилами не доказано. Общие `Ltr2.run` и `Ldt.d` не трогать. Нужно изолировать специализированный producer и проверить callbacks, а также работу видеоплеера.
- `Lt0b.e` (CallsApiDebug) сериализует параметры запроса в StringWriter перед log; `Lt0b.b/f` работают с ответом, поэтому нельзя выключать их целиком. Удалённая выгрузка конкретного содержимого этих журналов не доказана.

### Updater
- `Lfif.<init>` содержит шаблон CDN `https://download.cdn.oneme.ru/android/patch/%vendor%/%abi%/%version%/%file%`. `Layg.d/i` различают PATCHED/FULL, могут переключиться с инкрементального сценария на полный. `Lkv.v` вызывает setAppPackageName и createSession; `Lov.a` requestUserPreapproval, `Lmv.v` commit. `Lov.d` имеет запасной путь установки через URI. Наличие полноценной отдельной проверки подписи скачанного артефакта до передачи Android Installer не установлено. Android-проверку подписей не ослаблять; оригинальный APK, подписанный другим ключом, нельзя устанавливать поверх нашей версии штатным способом.
- `Loai.g` содержит SELF_SERVICE и формирует reason/source/targetVersionCode/duration/installerStatus/initiator/lastProgress/resultCode/appType/errorDesc/targetVersionName/installDuration. Вызывает Lln6.b и Loza.i; данная цепочка покрыта существующими правилами на последующих точках, поэтому не изменяли updater и не добавляли избыточный патч.

### MobileID / WebView
- `Lh9n.toString` содержит requestId/url; `Le9n.f` десериализует приватный запрос и создаёт `Lpgk`. `Lpgk.y/D` содержат user_refused_provide_phone_number, cancelled и no_cellular; `Lpgk.z` получает тело ответа через специальный клиент, кодирует Base64, формирует ответ с HTTP-статусом и заголовками. Наличие отказов не доказывает обязательность согласия. Не проверены origin/полномочия, редиректы и фактическая маршрутизация. Никаких изменений сетевых ограничений.
- `res/raw/webview_share.js`: проверяет наличие WebViewHandler, передаёт url/title/text и байты первого файла при размере строго меньше 3 MiB. Сам JS не проверяет достоверный пользовательский жест/origin; это обязанность native handler. Отдельно проверять native consent, mixed content и ограничение доступа к данным. Не отключать весь мост.

### JNI
- На всех четырёх ABI 163 из 237 объявлений сопоставлены по JNI-экспорту. Дополнительно найдены кандидаты по тройкам указателей имя/дескриптор/исполняемый адрес в REL/RELA: ARM64 и x86-64 — 67, ARM32 и x86 — 69. Не сопоставлено этим методом 7/5/5/7 соответственно. Среди оставшихся — LZ4 и QR. Сопоставление таблиц не подтверждает принадлежность классу или выполнение RegisterNatives. Возможны одинаковые имена/дескрипторы у разных классов, динамические таблицы и косвенные вызовы. Не утверждаем полную семантику кода. Нативные библиотеки не менялись.

## Проверки и решение
- Повторная инвентаризация: 108431 методов, 798719 прямых инструкций invoke, 409 выбранных методов в followup.json, 1000 в methods.json (пересекающиеся выборки). 176 строковых ссылок по пяти темам, 117 API-ссылок в followup.json. Не счётчики фактических запросов.
- 50/50 unit tests, 48/48 статическая проверка Research, 31/31 Daily. Сборка Research SHA-256 `126a6b169b40781fa355a6800be04c91935e15f5acf68ceefea4035878ade42a`. APK unsigned, ART, реальный push, звонки, медиа, обновление и трафик не проверены.
- Статический реестр: `remediation-r11.tsv` — 11 P0, 9 P1, 1 P2; все production_accepted=no. Ни одна лабораторная заглушка не равна доказанному отключению подсистемы. Полное восстановление RPC, native indirect dispatch, runtime/server flags и реального трафика по-прежнему необходимо. Не удалять код физически до подтверждения достижимости и регрессий.

## Воспроизведение
Из каталога R11 audit, передав абсолютный путь к репозиторию R10/R11 и оригинальному APK:
`python followup.py REPO APK OUTPUT_DIR`
`python trace.py REPO APK OUTPUT_DIR`
`python jni_map.py APK R8_AUDIT_DIR OUTPUT_DIR`
`python specialized.py REPO APK OUTPUT_DIR`
Все сканеры работают read-only относительно APK. JNI-сканер сверяет SHA-256 библиотек с R8. Для него нужен readelf.
