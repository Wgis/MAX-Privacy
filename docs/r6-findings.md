# R6: исправление структурного дефекта и лабораторная приёмка

Исходник: MAX 26.43.0 (6941), `4773087c0410cbbe58350b0099882ffbaa5cc0cd257a12c38a81e9d806a55629`. CDN в этой среде снова не разрешается по DNS; актуальность версии на сервере не установлена.

## Исправление DEX

R5 затирал целые инструкции в префиксе, но мог оставить `move-result*` сразу после заменённого invoke. Спецификация Dalvik требует непосредственной смежности с соответствующим вызовом: https://source.android.com/docs/core/runtime/dalvik-bytecode. У старого Daily выявлено 6 нарушений, Research — 9. У R6 после расширения префикса и повторного контроля границ переходов/try-catch — 0 в каждом наборе выбранных методов. Правила не добавлены, пересчитаны байты 9 привязок (6 Daily). Это не ART-верификация или доказательство, что старые APK реально падали. Старые кандидаты заменить R6 для лабораторных тестов.

## Протокол

`classes3.dex Lvw8;.<init>(BLjava/lang/String;)V`, code_item 0x248f20, содержит отдельные ветви `vchat.getConversationParams` и `vchat.getLogUploadUrl`; последняя формирует параметры `conversationId`, `webrtcPlatform=ANDROID`, `type` из `STATS.toLowerCase(...)`. Обе ветви представлены в общей корутине `Lbfh;.v`, code_item 0x38451c, с двумя вызовами конструктора и `Luf9;.d`. Поэтому нельзя отключать целиком конструктор, корутину или транспорт. Не доказано, что URL реально получен или данные выгружены.

`classes3.dex Lbtd;.f(La2;)V`, code_item 0x2f1e08, формирует `data`, `application`, `platform`, `items`; использует FileInputStream, InputStreamReader, `La2;.h`, добавляет служебное событие `log.externalLog.upload`, сериализует его через `Levo;.a`. Прямого HTTP вызова в этом методе не выявлено. Требуется исследовать виртуальную диспетчеризацию и место передачи сериализованного тела; не блокировать общий сериализатор. Отчёт `reports/r6-protocol-dispatch.json` содержит точные ссылки.

## Лабораторные инструменты

- `scripts/bytecode_audit.py` — ограниченная проверка смежности и границ, встроена в verify. Старая сборка должна отклоняться.
- `scripts/android_smoke.py` — только чистый выделенный эмулятор; установка, запрос ART compile verify, два холодных запуска, проверка главного процесса, crash-буфер, удаление установленного APK. Проверяет только старт без аккаунта, не все классы, ANR, все возможности, приватность или отсутствие ошибок. Не экспортирует raw logcat. Эмулятор должен быть без личных данных; приложение может выходить в сеть.
- Workflow build теперь требует smoke jobs Android 15/16 (API 35/36, x86_64) до допуска к защищённому этапу подписи. Одноразовый ключ smoke не совпадает с релизным: подписанный финальный APK необходимо тестировать отдельно. Github Actions не запускались в текущей среде.
- `scripts/release_gate.py` — полнота вручную проверенных свидетельств, привязанных к точному SHA-256 исходника и подписанного кандидата. Не проверяет истинность утверждений проверяющего, криптоподпись или права сам по себе. Публикация остаётся черновиком, gate локальный, не автоматическая публикация.
- `scripts/network_compare.py` — офлайн-сравнение видимых DNS/SNI имён, не перехват TLS и не блокировщик. На выделенном лабораторном устройстве с синтетическими данными получить два сопоставимых захвата по одному сценарию. Например локально:

```bash
tshark -r original.pcapng -Y 'dns.qry.name || tls.handshake.extensions_server_name' -T fields -E separator=/t -e dns.qry.name -e tls.handshake.extensions_server_name > original.tsv
tshark -r candidate.pcapng -Y 'dns.qry.name || tls.handshake.extensions_server_name' -T fields -E separator=/t -e dns.qry.name -e tls.handshake.extensions_server_name > candidate.tsv
python3 scripts/network_compare.py original.tsv candidate.tsv --out network-review.json
```

Сопоставить результаты с AppOps, локальными очередями и действиями пользователя. Не передавать сырые захваты, токены или переписку в CI. Домены могут быть общими; зашифрованные DNS/ECH/основной протокол остаются непрозрачными. Нет совпадений ≠ нет телеметрии.

## Приёмка

После подписи постоянным ключом и проверки `apksigner`, `zipalign`, `verify_signed_content`:

```bash
python3 scripts/release_gate.py template original.apk MAX-Privacy.apk --version 26.43.0 --report acceptance.json
# Выполнить реальные проверки, заполнить reviewer, reviewed_at с timezone, status и evidence [{file,sha256}].
python3 scripts/release_gate.py verify original.apk MAX-Privacy.apk --version 26.43.0 --report acceptance.json --evidence-dir private-evidence
```

Все 17 пунктов должны быть подтверждены. Не сохранять персональные данные в репозитории. При любом pending/fail не публиковать stable. Права на распространение оригинального приложения обязательны. Сохранены все 58 разрешений; доступы вне функциональных сценариев ещё не доказаны безопасными.
