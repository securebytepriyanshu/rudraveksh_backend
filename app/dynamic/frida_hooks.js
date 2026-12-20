'use strict';
/* RUDRAVEKSH runtime API hooks (Frida < 17, Java bridge built in). Every hit is sent to Python. */
var MAX_LEN = 300;
var installed = 0;

function str(v) {
  try {
    if (v === null || v === undefined) return 'null';
    var s = '' + v;
    return s.length > MAX_LEN ? s.substring(0, MAX_LEN) + '...' : s;
  } catch (e) { return '<unprintable>'; }
}

function hook(cls, method, cat) {
  var C;
  try { C = Java.use(cls); } catch (e) { return; }
  var m = C[method];
  if (!m || !m.overloads) return;
  var short = cls.split('.').pop();
  m.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var a = [];
      for (var i = 0; i < arguments.length; i++) a.push(str(arguments[i]));
      try { send({ cat: cat, api: short + '.' + method, args: a }); } catch (e) {}
      return ov.apply(this, arguments);
    };
    installed++;
  });
}

var TARGETS = [
  ['java.lang.Runtime', 'exec', 'process'],
  ['java.lang.ProcessBuilder', 'start', 'process'],
  ['dalvik.system.DexClassLoader', '$init', 'dynamic_code'],
  ['dalvik.system.InMemoryDexClassLoader', '$init', 'dynamic_code'],
  ['java.lang.System', 'load', 'native_code'],
  ['java.lang.System', 'loadLibrary', 'native_code'],
  ['javax.crypto.Cipher', 'getInstance', 'crypto'],
  ['javax.crypto.Cipher', 'doFinal', 'crypto'],
  ['javax.crypto.spec.SecretKeySpec', '$init', 'crypto'],
  ['java.security.MessageDigest', 'getInstance', 'crypto'],
  ['android.util.Base64', 'decode', 'encoding'],
  ['java.net.URL', '$init', 'network'],
  ['java.net.Socket', 'connect', 'network'],
  ['java.net.InetAddress', 'getByName', 'network'],
  ['okhttp3.OkHttpClient', 'newCall', 'network'],
  ['android.webkit.WebView', 'loadUrl', 'webview'],
  ['android.webkit.WebView', 'loadData', 'webview'],
  ['android.webkit.WebView', 'evaluateJavascript', 'webview'],
  ['android.webkit.WebView', 'addJavascriptInterface', 'webview'],
  ['android.telephony.SmsManager', 'sendTextMessage', 'sms'],
  ['android.telephony.SmsManager', 'sendMultipartTextMessage', 'sms'],
  ['android.telephony.SmsManager', 'sendDataMessage', 'sms'],
  ['android.telephony.TelephonyManager', 'getDeviceId', 'telephony'],
  ['android.telephony.TelephonyManager', 'getImei', 'telephony'],
  ['android.telephony.TelephonyManager', 'getSubscriberId', 'telephony'],
  ['android.telephony.TelephonyManager', 'getLine1Number', 'telephony'],
  ['android.telephony.TelephonyManager', 'getSimSerialNumber', 'telephony'],
  ['android.content.ContentResolver', 'query', 'content'],
  ['android.content.ContentResolver', 'insert', 'content'],
  ['android.content.ContentResolver', 'delete', 'content'],
  ['android.location.LocationManager', 'requestLocationUpdates', 'location'],
  ['android.location.LocationManager', 'getLastKnownLocation', 'location'],
  ['android.hardware.Camera', 'open', 'camera'],
  ['android.media.MediaRecorder', 'start', 'microphone'],
  ['android.media.AudioRecord', 'startRecording', 'microphone'],
  ['android.accounts.AccountManager', 'getAccounts', 'accounts'],
  ['android.content.ClipboardManager', 'getPrimaryClip', 'clipboard'],
  ['android.content.ClipboardManager', 'setPrimaryClip', 'clipboard'],
  ['android.app.ApplicationPackageManager', 'setComponentEnabledSetting', 'package_mgmt'],
  ['android.app.ApplicationPackageManager', 'getInstalledPackages', 'package_mgmt'],
  ['android.app.ApplicationPackageManager', 'getInstalledApplications', 'package_mgmt'],
  ['android.app.AlarmManager', 'set', 'persistence'],
  ['android.app.AlarmManager', 'setExact', 'persistence'],
  ['android.app.AlarmManager', 'setRepeating', 'persistence'],
  ['android.app.AlarmManager', 'setInexactRepeating', 'persistence'],
  ['android.app.AlarmManager', 'setExactAndAllowWhileIdle', 'persistence'],
  ['android.app.JobSchedulerImpl', 'schedule', 'persistence'],
  ['android.app.ContextImpl', 'startService', 'service'],
  ['android.app.ContextImpl', 'startForegroundService', 'service'],
  ['android.app.admin.DevicePolicyManager', 'lockNow', 'device_admin'],
  ['android.app.admin.DevicePolicyManager', 'wipeData', 'device_admin'],
  ['android.app.admin.DevicePolicyManager', 'resetPassword', 'device_admin'],
  ['android.accessibilityservice.AccessibilityService', 'performGlobalAction', 'accessibility'],
  ['android.view.accessibility.AccessibilityNodeInfo', 'performAction', 'accessibility'],
  ['android.os.Debug', 'isDebuggerConnected', 'anti_analysis'],
  ['java.io.FileOutputStream', '$init', 'file_write'],
  ['android.provider.Settings$Secure', 'getString', 'device_info']
];

Java.perform(function () {
  TARGETS.forEach(function (t) { try { hook(t[0], t[1], t[2]); } catch (e) {} });
  send({ meta: 'hooks_installed', count: installed });
});
