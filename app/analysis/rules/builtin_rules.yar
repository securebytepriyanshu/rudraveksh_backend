rule dex_loader_dropper {
  meta:
    description = "Loads and decrypts extra code at runtime (dropper pattern)"
    severity = "high"
    points = 12
    confidence = 75
    category = "dropper"
    tactic = "execution"
  strings:
    $loader1 = "Ldalvik/system/DexClassLoader;"
    $loader2 = "Ldalvik/system/InMemoryDexClassLoader;"
    $file1 = ".dex"
    $file2 = ".apk"
    $file3 = ".jar"
    $crypto = "Ljavax/crypto/Cipher;"
  condition:
    any of ($loader*) and any of ($file*) and $crypto
}

rule sms_interceptor {
  meta:
    description = "Intercepts incoming SMS and forwards or hides them"
    severity = "high"
    points = 12
    confidence = 75
    category = "sms"
    tactic = "collection"
  strings:
    $recv = "android.provider.Telephony.SMS_RECEIVED"
    $parse = "getMessagesFromIntent"
    $hide = "abortBroadcast"
    $send = "sendTextMessage"
    $c2 = "api.telegram.org"
  condition:
    $recv and $parse and ($hide or $send or $c2)
}

rule notification_listener_abuse {
  meta:
    description = "Reads or dismisses notifications, a way to steal one-time codes"
    severity = "medium"
    points = 6
    confidence = 55
    category = "sms"
    tactic = "credential-access"
  strings:
    $svc = "Landroid/service/notification/NotificationListenerService;"
    $posted = "onNotificationPosted"
    $cancel = "cancelNotification"
    $otp = /\b(otp|verification code|one.time (pass|code))\b/i
  condition:
    $svc and $posted and ($cancel or $otp)
}

rule accessibility_abuse {
  meta:
    description = "Reads other apps' screens and performs taps (overlay-fraud pattern)"
    severity = "medium"
    points = 8
    confidence = 55
    category = "screen-control"
    tactic = "collection"
  strings:
    $svc = "Landroid/accessibilityservice/AccessibilityService;"
    $root = "getRootInActiveWindow"
    $act1 = "performGlobalAction"
    $act2 = "dispatchGesture"
    $act3 = "ACTION_SET_TEXT"
    $act4 = "ACTION_CLICK"
  condition:
    $svc and $root and any of ($act*)
}

rule overlay_phishing {
  meta:
    description = "Shows web content over other apps and handles passwords"
    severity = "medium"
    points = 8
    confidence = 55
    category = "screen-control"
    tactic = "credential-access"
  strings:
    $ov1 = "TYPE_APPLICATION_OVERLAY"
    $ov2 = "canDrawOverlays"
    $ov3 = "SYSTEM_ALERT_WINDOW"
    $web = "loadUrl"
    $pw = "password" nocase
  condition:
    any of ($ov*) and $web and $pw
}

rule screen_capture_rat {
  meta:
    description = "Records the screen and streams it over a socket (remote-access pattern)"
    severity = "medium"
    points = 7
    confidence = 50
    category = "spyware"
    tactic = "collection"
  strings:
    $mp = "MediaProjection"
    $vd = "createVirtualDisplay"
    $ir = "Landroid/media/ImageReader;"
    $s1 = "Ljava/net/Socket;"
    $s2 = "WebSocket"
  condition:
    $mp and $vd and $ir and any of ($s*)
}

rule call_recorder_spyware {
  meta:
    description = "Records phone calls and reacts to call events"
    severity = "high"
    points = 10
    confidence = 65
    category = "spyware"
    tactic = "collection"
  strings:
    $rec = "Landroid/media/MediaRecorder;"
    $src1 = "VOICE_CALL"
    $src2 = "VOICE_UPLINK"
    $src3 = "VOICE_DOWNLINK"
    $trg1 = "android.intent.action.NEW_OUTGOING_CALL"
    $trg2 = "android.intent.action.PHONE_STATE"
  condition:
    $rec and any of ($src*) and any of ($trg*)
}

rule data_harvesting {
  meta:
    description = "Reads SMS, contacts or call log and has network code to send it"
    severity = "medium"
    points = 6
    confidence = 45
    category = "spyware"
    tactic = "collection"
  strings:
    $sms = "content://sms"
    $contacts = "content://com.android.contacts"
    $cc = "ContactsContract"
    $calls = "content://call_log"
    $net1 = "okhttp3"
    $net2 = "Ljava/net/HttpURLConnection;"
    $net3 = "Ljava/net/Socket;"
    $net4 = "api.telegram.org"
  condition:
    2 of ($sms, $contacts, $cc, $calls) and any of ($net*)
}

rule file_encryptor_ransom {
  meta:
    description = "Encrypts files and mentions ransom"
    severity = "critical"
    points = 20
    confidence = 80
    category = "ransomware"
    tactic = "impact"
  strings:
    $crypto = "Ljavax/crypto/Cipher;"
    $walk = "listFiles"
    $ransom1 = /ransom/i
    $ransom2 = "your files" nocase
    $ransom3 = ".locked"
    $ransom4 = /(decrypt|restore) your (files|data)/i
  condition:
    $crypto and $walk and any of ($ransom*)
}

rule device_admin_lock {
  meta:
    description = "Uses device-admin powers to lock or wipe the phone"
    severity = "high"
    points = 12
    confidence = 70
    category = "ransomware"
    tactic = "impact"
  strings:
    $dpm = "Landroid/app/admin/DevicePolicyManager;"
    $lock = "lockNow"
    $reset = "resetPassword"
    $wipe = "wipeData"
  condition:
    $dpm and any of ($lock, $reset, $wipe)
}

rule crypto_miner {
  meta:
    description = "Contains coin-mining software markers"
    severity = "high"
    points = 12
    confidence = 80
    category = "miner"
    tactic = "impact"
  strings:
    $a = "stratum+tcp://"
    $b = "stratum+ssl://"
    $c = "xmrig" nocase
    $d = "coinhive" nocase
    $e = "cryptonight" nocase
  condition:
    any of them
}

rule crypto_clipboard_hijacker {
  meta:
    description = "Watches the clipboard and holds wallet addresses (address-swapping pattern)"
    severity = "medium"
    points = 8
    confidence = 55
    category = "fraud"
    tactic = "impact"
  strings:
    $clip1 = "Landroid/content/ClipboardManager;"
    $clip2 = "setPrimaryClip"
    $btc = /\b(bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/
    $eth = /\b0x[a-fA-F0-9]{40}\b/
  condition:
    $clip1 and $clip2 and any of ($btc, $eth)
}

rule telegram_exfiltration {
  meta:
    description = "Sends data through the Telegram bot API"
    severity = "high"
    points = 12
    confidence = 75
    category = "exfiltration"
    tactic = "exfiltration"
  strings:
    $a = "api.telegram.org/bot"
    $b = "sendMessage"
    $c = "sendDocument"
    $d = "sendPhoto"
  condition:
    $a and any of ($b, $c, $d)
}

rule chat_webhook_exfiltration {
  meta:
    description = "Posts data to a Discord or Slack webhook"
    severity = "high"
    points = 10
    confidence = 65
    category = "exfiltration"
    tactic = "exfiltration"
  strings:
    $hook1 = "discord.com/api/webhooks"
    $hook2 = "discordapp.com/api/webhooks"
    $hook3 = "hooks.slack.com/services"
    $net1 = "okhttp3"
    $net2 = "Ljava/net/HttpURLConnection;"
    $net3 = "Ljava/io/OutputStream;"
  condition:
    any of ($hook*) and any of ($net*)
}

rule persistence_icon_hiding {
  meta:
    description = "Hides its own icon and restarts itself at boot"
    severity = "medium"
    points = 5
    confidence = 55
    category = "persistence"
    tactic = "defense-evasion"
  strings:
    $set = "setComponentEnabledSetting"
    $off = "COMPONENT_ENABLED_STATE_DISABLED"
    $boot = "android.intent.action.BOOT_COMPLETED"
    $bat = "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"
  condition:
    $set and $off and ($boot or $bat)
}

rule package_installer_abuse {
  meta:
    description = "Downloads and installs other apps"
    severity = "medium"
    points = 5
    confidence = 45
    category = "dropper"
    tactic = "execution"
  strings:
    $perm = "REQUEST_INSTALL_PACKAGES"
    $mime = "application/vnd.android.package-archive"
    $pi = "Landroid/content/pm/PackageInstaller;"
    $dl1 = "DownloadManager"
    $dl2 = "Ljava/net/HttpURLConnection;"
    $dl3 = "okhttp3"
  condition:
    $perm and ($mime or $pi) and any of ($dl*)
}

rule root_shell_commands {
  meta:
    description = "Runs shell or root commands that change system settings"
    severity = "medium"
    points = 5
    confidence = 45
    category = "privilege"
    tactic = "privilege-escalation"
  strings:
    $rt = "Ljava/lang/Runtime;"
    $su1 = "su -c"
    $su2 = "/system/xbin/su"
    $cmd1 = "chmod 777"
    $cmd2 = "mount -o remount"
    $cmd3 = "pm grant"
    $cmd4 = "settings put secure"
  condition:
    $rt and any of ($su*) and any of ($cmd*)
}

rule anti_analysis_checks {
  meta:
    description = "Checks for emulators, debuggers, root or hooking tools"
    severity = "low"
    points = 3
    confidence = 45
    category = "evasion"
    tactic = "defense-evasion"
  strings:
    $a = "goldfish"
    $b = "ro.kernel.qemu"
    $c = "Genymotion"
    $d = "isDebuggerConnected"
    $e = "/system/bin/su"
    $f = "com.topjohnwu.magisk"
    $g = "test-keys"
    $h = "frida" nocase
    $i = "xposed" nocase
    $j = "generic_x86"
  condition:
    4 of them
}

rule known_packers {
  meta:
    description = "Uses a commercial packer or code protector (also used by legitimate apps)"
    severity = "low"
    points = 2
    confidence = 60
    category = "evasion"
    tactic = "defense-evasion"
  strings:
    $a = "libjiagu"
    $b = "libDexHelper"
    $c = "libsecexe"
    $d = "libprotectClass"
    $e = "libegis"
    $f = "libnqshield"
    $g = "libbaiduprotect"
    $h = "ijiami" nocase
  condition:
    any of them
}

rule hardcoded_secrets {
  meta:
    description = "Hard-coded credentials or private keys (values are masked in the report)"
    severity = "medium"
    points = 5
    confidence = 50
    category = "secrets"
    tactic = "credential-access"
    secret = true
  strings:
    $aws = /AKIA[0-9A-Z]{16}/
    $pem1 = "-----BEGIN PRIVATE KEY-----"
    $pem2 = "-----BEGIN RSA PRIVATE KEY-----"
    $tg = /[0-9]{8,10}:[A-Za-z0-9_-]{35}/
    $slack = /xox[abprs]-[A-Za-z0-9-]{10,48}/
    $gh = /ghp_[A-Za-z0-9]{36}/
  condition:
    any of them
}
