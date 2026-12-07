# R4 — focused review of residual telemetry

Source: exact approved MAX 26.43.0 (6941), local MAX (1).apk. CDN DNS failed. Reports are static and not proof of actual transfer.

## Findings and decisions

- Call analytics: classes2.dex `Lss1;.v` code item `0x2b5458` contains a `Ljo1;` construction at `0x2b550e`, followed by `Luf9;.d`. `Ljo1;.<init>` classes3.dex `0x18fb38` names `vchat.clientStats`. `Ljo1;.j` serializes platform, app_version, sdk_type, sdk_version, version and items. `Llvl;.b` calls `Llvl;.a` and `Llvl;.c`, includes atomic locking, retry handling and completion callbacks. `Le56;.c` handles extraction failures and cleanup. Do not stub the whole dispatcher `Lss1;.v`: it also processes contacts, mentions, and call audio events. Do not invent a successful upload result or suppress retries blindly.
- Performance: classes2.dex `Lrw;.run` `0x2212f4` contains Tracer cache file rotation `perf-old.bin` / `perf-current.bin` as well as AndroidX locale metadata logic. It invokes `Luye;.a` at `0x2213fe`, the latter is `0x613110` and iterates items, opens FileOutputStream / BufferedOutputStream / DataOutputStream, serializes and closes. Only one direct DEX caller observed. `perf.file_write` suppresses this specific writer in Research only; file rotation, other collectors and database records may remain. No proof of network upload of these files. Runtime behavior unknown.
- Manual heap dump: classes2.dex `Lk18;.v` `0x4891b0` includes dumpHprofData at `0x489b22` but also integrity-related log messages, hold-state synchronization, ringtone and other functional operations. No whole-method patch. A manual export chosen by the user is not the same as background exfiltration.
- Notifications: 21 methods matching selected analytics indicators, including insert/select/update/delete of FCM, call and message tracker entries. No blanket DB or notification worker suppression. Need trace specific producers/consumers and check delivery receipts and deduplication.
- DPS startup: re-read direct calls of both R3 startup methods. Both invoke the dedicated DPS builder; no unrelated functional calls identified. Moved their rule labels to `static_only` so Daily retains both. This is not a runtime safety approval. Report dispatch remains experimental.
- Native ARM64: 13 libraries, import/printable string inventory only. libmax.so direct imported watched functions include dlopen, dlsym, fopen, __android_log_print; SVG strings and compiler URL are not telemetry destinations. WebRTC has normal network APIs; no proof of independent telemetry from imports. No native patch.

## R4 guardrails
- Reject experimental rules in Daily, shared code-item addresses, synchronized methods (both access flags).
- Monitor runs new sink and native inventory scripts; candidate mappings remain review-only. No publishing or device execution performed.
- Daily output identical to R3 by SHA-256. Research adds one experimental writer suppression. All permissions and manifest unchanged; no changes to authentication, security checks, or network routing.
