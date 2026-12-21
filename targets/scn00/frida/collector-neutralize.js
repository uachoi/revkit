/*
 * collector-neutralize.js — scn00 런타임 RASP 우회 (Frida 16.2.1)
 * ---------------------------------------------------------------------------
 * 대상: libscn00monitor.so (증거수집형 RASP — 로컬 차단 분기 없음).
 * 전략: 탐지 "분기"가 없으므로 뒤집을 게 없다. 대신 **증거 수집기(collector)가
 *   빈 결과를 반환**하게 만들면 해당 경로가 flag '0'(clean) 로 취급된다.
 *   ❗ 이 경로는 HMAC 키가 필요 없다. (키 위조 경로는 report-forge.js.)
 *
 * ⚠️ 커버리지 한계(노트 §5·§6 실측): JNI export `nativeRootEvidence`/`nativeFridaEvidence`/
 *   `nativeDebuggerEvidence` 는 **Java fallback(`nativeDetects*`) + 독립 getter 경로** 전용이다.
 *   권위 있는 서명 리포트 디스패처 `nativeSignedReport`(0x1031cc)는 이 JNI export 가 아니라
 *   **내부 `detect_*_evidence`(0x1026xx 등)를 직접 호출**하므로, 이 스크립트로는 서명 claim 자체를
 *   clean 으로 못 만든다. **claim 통과(F34~F38 전면 우회)는 report-forge.js(키 위조)로 해야 한다.**
 *   이 스크립트의 역할 = Java 미러·독립 getter 경로 무력화 + 내부 detector 오프셋 훅의 사전 관측.
 *
 * 쌍 처리 필수: 네이티브 collector export 와 Java appLayerDetects* 가 1:1 미러다.
 *   한쪽만 막으면 다른 경로로 재탐지(FN). 둘 다 clean 으로.
 *
 * 매핑(가설→확정 후보): RES-ROOT-01/02 · RES-FRIDA(HOOK)-01 · RES-DBG-01/02 ·
 *   RES-EMU-01 · RES-INTEG-01/02(F38 서명 getter 위장).
 * 근거 노트: notes/native/libscn00monitor.so.md, notes/java_analysis.md §2·§5·§6·§9.
 *
 * 실행(기본): frida -U -f kr.co.eqst.pay.s00.localapi -l targets/scn00/frida/collector-neutralize.js
 * 실행(폴백): frida-server & (기기, 16.2.1) → frida -U -n "<앱이름>" -l .../collector-neutralize.js
 * ---------------------------------------------------------------------------
 */

'use strict';

var TARGET_SO  = 'libscn00monitor.so';
var JNI_PREFIX = 'Java_kr_co_eqst_pay_s00_Scn00MonitorModule_';
var JAVA_CLASS = 'kr.co.eqst.pay.s00.Scn00MonitorModule';
// F38 변조판정에서 비교되는 정식 서명 해시 (java_analysis.md §4). signingCertSha256()를 이 값으로 위장.
var OFFICIAL_CERT_SHA256 = 'fac61745dc0903786fb9ede62a962b399f7348f0bb6f899b8332667591033b9c';
var VERBOSE = true;

// 네이티브 증거 수집기(evidence collector): 반환 jstring 을 빈 문자열로.
// 풀 JNI export (scn00 smoke.js 에서 [JNI-full] resolve 실증).
var NATIVE_COLLECTORS = [
  'nativeRootEvidence',       // 0x00102d3c → FUN_00102d8c (su/magisk/test-keys)
  'nativeFridaEvidence',      // 0x001025f0 → FUN_00102640 (maps/thread/27042-3)
  'nativeDebuggerEvidence'    // 0x00102bbc → FUN_00102c0c (TracerPid)
];

// Java 미러 탐지 메서드: 반환을 clean 값으로. (java_analysis.md §9)
var JAVA_DETECTORS = [
  { method: 'appLayerDetectsRoot',     ret: false },
  { method: 'appLayerDetectsFrida',    ret: false },
  { method: 'appLayerDetectsDebugger', ret: false },
  { method: 'appLayerDetectsTamper',   ret: false },   // F38 변조판정
  { method: 'looksLikeEmulator',       ret: false }    // RES-EMU-01
];

// F38 APK 서명 자체검증 위장: signingCertSha256() → 정식 해시 반환하면 tamper 판정 음성.
var SIGNING_SPOOF = [
  { method: 'signingCertSha256', ret: OFFICIAL_CERT_SHA256 }
];

function log(m) { if (VERBOSE) console.log('[neutralize] ' + m); }

function installNativeHooks() {
  NATIVE_COLLECTORS.forEach(function (shortName) {
    var full = JNI_PREFIX + shortName;
    var p = Module.findExportByName(TARGET_SO, full);
    if (p === null) p = Module.findExportByName(TARGET_SO, shortName);
    if (p === null) { log('✗ native export 미발견: ' + shortName); return; }
    Interceptor.attach(p, {
      onLeave: function (retval) {
        // JNI jstring 반환 → 새 빈 jstring 으로 교체(수집 증거 무력화).
        try {
          var env = Java.vm.tryGetEnv();
          if (env !== null) { retval.replace(env.newStringUtf('')); }
          else { retval.replace(Memory.allocUtf8String('')); }
          log('  ← ' + shortName + ' 반환 비움(clean)');
        } catch (e) { log('  clean 오류 ' + shortName + ': ' + e); }
      }
    });
    log('✓ hooked native collector ' + shortName + ' @ ' + p);
  });
}

function installJavaHooks() {
  if (!Java.available) { log('Java VM 불가'); return; }
  Java.perform(function () {
    var C;
    try { C = Java.use(JAVA_CLASS); }
    catch (e) { log('class 미해결(로드 전일 수 있음) — 재시도 필요: ' + e); return; }
    JAVA_DETECTORS.concat(SIGNING_SPOOF).forEach(function (d) {
      try {
        C[d.method].overloads.forEach(function (ov) {
          ov.implementation = function () {
            log('  Java ' + d.method + '() -> ' + d.ret);
            return d.ret;
          };
        });
        log('✓ hooked Java ' + d.method);
      } catch (e) { log('✗ Java hook 오류 ' + d.method + ': ' + e); }
    });
  });
}

(function main() {
  log('=== scn00 collector 무력화 시작 (키 불필요 런타임 우회) ===');
  installJavaHooks();

  if (Module.findBaseAddress(TARGET_SO) !== null) { installNativeHooks(); return; }

  var armed = false;
  ['android_dlopen_ext', 'dlopen'].forEach(function (sym) {
    var p = Module.findExportByName(null, sym);
    if (p === null) return;
    Interceptor.attach(p, {
      onEnter: function (a) {
        try { var s = a[0].readUtf8String(); this.hit = (s && s.indexOf(TARGET_SO) !== -1); }
        catch (e) { this.hit = false; }
      },
      onLeave: function () {
        if (this.hit && !armed && Module.findBaseAddress(TARGET_SO) !== null) {
          armed = true; log(TARGET_SO + ' 로드 포착 — native 후킹 설치'); installNativeHooks();
        }
      }
    });
  });
  log(TARGET_SO + ' 미로드 — dlopen 선점 대기');
})();
