# API runtime SQLite maintenance

The API runtime pins Alpine v3.24/main x86_64 sqlite-libs 3.54.1-r2. The Temurin JRE and existing application JAR/health probe remain the inputs in backend/Dockerfile. The offline maintenance layer checks the exact APK and Alpine signature with the original image trust keys. Actual build and scan results must verify the resulting role.

SQLite is declared under the Alpine package license identifier blessing. Preserve the verbatim upstream LICENSE.md from sqlite-src-3540100.zip and the exact Alpine recipe and all source members enumerated in api-runtime-sqlite-lock.json. Official source: https://github.com/alpinelinux/aports/tree/c8c8b7b2a136ace03f105eb46d0004b03bf2a18c/main/sqlite. Retain inherited notices and corresponding sources. The exact package is separately prepared from already verified public material if present; a fresh runner may acquire the exact locked official URL only if absent.
