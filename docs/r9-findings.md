# MAX 26.43.0 — R9: углублённый аудит и экспериментальные исправления

Исходный APK: MAX (1).apk, SHA-256 `4773087c0410cbbe58350b0099882ffbaa5cc0cd257a12c38a81e9d806a55629`. Совпадает с lockfile R7. CDN: curl вернул ошибку 6 (DNS); актуальность версии не подтверждена. Android SDK/ADB/эмулятор/KVM недоступны. Приложение не запускалось. Подпись оригинала в этой ревизии отдельно не перепроверялась; хеш совпал с ранее проверенным файлом.

## Результаты

* ARM32: 13 библиотек, 3353/3353 релокаций R_ARM_JUMP_SLOT сопоставлены с PLT через декодирование GOT-адреса. 29397 совпадений прямых переходов с восстановленными адресами. Не полный граф и не доказательство отсутствия косвенных вызовов.
* ARM64: 111 выбранных вызовов dlopen/dlsym в трёх библиотеках из отчёта R8; 105 локальных кандидатов строковых аргументов (ADRP+ADD/ADR), 6 не разрешены данным алгоритмом. Это не межпроцедурный анализ. NNAPI, shared memory, Lottie, WebRTC. SL_ANeuralNetworksDiagnostic_registerCallbacks: libEnhancementLibShared.so 0x463ac0; внешний экспорт не установлен. android_setsocknetwork и setNetworkForSocket: libjingle_peerconnection_so.so 0x6ebf64, 0x6ebfbc; не доказательство обхода VPN.
* DEX: 108431 методов, 23 целевых метода, 235 уникальных лексических кандидатов конфигурации/протокола и 261 ссылка. Не полный реестр команд или живой серверной конфигурации.
* Статистика протокола: Lt8e.<init> (classes.dex 0x2b56d0) account_stat_prefs/session.opcode_stats; La10.Q (0x3cb31c) сохранение opcode stats; Lo8c.v (classes2.dex 0x5911c8) смешанная корутина, статистика объёма/числа операций; Lln6.b вызван в 0x591c06. Не доказана конечная отправка. Не патчить общую корутину.
* FCM: FirebaseMessagingService.b calls Llro.d at 0x5442b6 and then reads extras at 0x5442bc (classes.dex). Llro.d produces FCM_CLIENT_EVENT_LOGGING and campaign event; Llro.e produces Scion event. Llro.a is also called by FirebaseMessaging.j, which relates to notification proxy/delegation, so gate not patched. Lsi0.c writes export_to_big_query from runtime Boolean at 0x24fcc8 (classes2.dex). No claim that current server enables it.
* AndroidPerf.trackFcp (Lk0n.trackFcp) produces an event fcp; patch only this method, not entire bridge.

## Changes (Research only)

| Rule | DEX | Method | Patch position | Original → new |
|---|---|---|---|---|
| fcm.delivery_metrics | classes2.dex | Llro;.d (Intent)V | 0x827830 | 08011600 → 0e000000 |
| fcm.scion_events | classes2.dex | Llro;.e (String,Bundle)V | 0x827ca8 | 1a00e821 → 0e000000 |
| webview.fcp_metrics | classes3.dex | Lk0n;.trackFcp(J)V | 0x4a6804 | 54221b3a → 0e000000 |

44 Research rules, 31 Daily unchanged from R6/R7. APK candidate unsigned, SHA-256 `af0bb7230d08e1f08d4964455529e3d371bea87521585ea57ee8ffc9bdf63cf3`. All 45 unit tests passed (including 2 new catalog assertions; not runtime tests). Engine verification of 44 rules passed; selected methods instruction adjacency/target boundary audit 0 issues; only three DEX entries changed, all other member contents, manifest and native libraries identical, ZIP CRC passes. No new patch to authentication, security checks, TLS, network policy or permissions. No physical deletion. No stability claim. Existing inherited patches require runtime validation, not individually certified by this revision.

## Release gate

All 21 R8 directions retained in remediation-r9.tsv. No P0/P1 direction accepted as production-ready. Two experimental fixes; other investigations partial/open. Before publishing, test signed candidate on real ARM64 Android and emulator, with authorized test account, push, calls, media, miniapps, location, NFC, update, TLS invalid-cert rejection, untrusted IPC tests, power/network transitions, and controlled DNS/connection and app-side event observations. Server-owned settings and actual payload behavior cannot be conclusively inferred from APK. Do not equate absence of network domain with absence of telemetry. Do not disable auth or security mechanisms to pass tests.

## Reproduction

Use R9 repository as REPO and original APK as APK. `python3 focus.py "$REPO" "$APK" .`; `python3 arm32_plt.py "$APK" arm32-plt.json`; `python3 a64_loader_literals.py "$APK" r8-arm64-disassembly-input.json a64-loader-literals.json`. Requires Python, readelf and llvm-objdump for native analysis. From repository: `python3 -m unittest discover -s tests -v`; `python3 engine.py build "$APK" research-r9.apk --version 26.43.0 --profile research --ledger research-r9.json`; `python3 scripts/bytecode_audit.py research-r9.apk --version 26.43.0 --profile research --out r9-bytecode.json`. Outputs must not already exist. CI not executed remotely.
