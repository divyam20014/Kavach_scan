"""iOS rules (Swift and Objective-C, plus Info.plist): local storage, keychain, transport, web views, local authentication.

Same contract as ``rules.py``: data only, a positive and a negative fixture for every rule, run through the real engine by
the rule lab. Findings are `needs_review` where the risk depends on what the value is."""

from __future__ import annotations

from app.codeguard.rules import Rule, _fx

_IOS = ("swift", "objective-c")
_M1 = ("A02:2021-Cryptographic Failures",)
_M2 = ("A05:2021-Security Misconfiguration",)
_M3 = ("A07:2021-Identification and Authentication Failures",)
_M4 = ("A03:2021-Injection",)
_SENS = r"(?i:pass(?:word|wd)?|pwd|\bpin\b|cvv|card|token|secret|ssn|credential|balance|api_?key|otp)"

IOS_RULES: tuple[Rule, ...] = (
    Rule("CG-IOS-001", "Sensitive value stored in UserDefaults",
         "UserDefaults is an unencrypted plist inside the app container: it is included in unencrypted backups and readable on a "
         "jailbroken device, so passwords, card data and tokens do not belong there.",
         "sensitive_data", "high", "probable", _IOS, "regex", (312, 922), _M1,
         "Store secrets in the Keychain (kSecAttrAccessibleWhenUnlockedThisDeviceOnly) and keep only non-sensitive preferences in UserDefaults.",
         (_fx("A.m", '[defaults setObject:self.cardNumber forKey:@"cardNumber"];\n', True),
          _fx("A.swift", 'UserDefaults.standard.set(token, forKey: "authToken")\n', True),
          _fx("A.swift", 'UserDefaults.standard.set(true, forKey: "darkMode")\n', False)),
         pattern=rf"(?:\[\s*\w*(?i:defaults)\s+setObject:[^\n]*{_SENS}[^\n]*forKey:|[uU]ser[dD]efaults(?:\.standard)?\.set\([^\n]*{_SENS}|"
                 rf"\.set\([^\n,]+,\s*forKey:\s*@?\"[^\"]*{_SENS})"),
    Rule("CG-IOS-002", "Keychain item readable while the device is locked",
         "kSecAttrAccessibleAlways (and its ThisDeviceOnly form) lets any process on an unlocked-or-locked device read the item, "
         "including from a backup or after a reboot; it is deprecated for that reason.",
         "cryptography", "high", "probable", _IOS, "regex", (922, 311), _M1,
         "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or ...AfterFirstUnlockThisDeviceOnly when background access is needed).",
         (_fx("K.swift", "query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways\n", True),
          _fx("K.m", "[q setObject:(id)kSecAttrAccessibleAlwaysThisDeviceOnly forKey:(id)kSecAttrAccessible];\n", True),
          _fx("K.swift", "query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly\n", False)),
         pattern=r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b"),
    Rule("CG-IOS-003", "App Transport Security disabled",
         "NSAllowsArbitraryLoads removes the HTTPS requirement for every connection the app makes, so traffic can be read and "
         "changed on the network.",
         "configuration", "high", "probable", ("config",), "regex", (319,), _M2,
         "Remove NSAllowsArbitraryLoads and add narrow NSExceptionDomains entries only where a legacy server cannot be upgraded.",
         (_fx("Info.plist", "<key>NSAppTransportSecurity</key>\n<dict>\n<key>NSAllowsArbitraryLoads</key>\n<true/>\n</dict>\n", True),
          _fx("Info.plist", "<key>NSAppTransportSecurity</key>\n<dict>\n<key>NSAllowsArbitraryLoads</key>\n<false/>\n</dict>\n", False)),
         pattern=r"<key>NSAllowsArbitraryLoads(?:InWebContent|ForMedia)?</key>", require_file=r"NSAllowsArbitraryLoads\w*</key>\s*<true\s*/>",
         files=r"\.plist$"),
    Rule("CG-IOS-004", "Server certificate is not validated",
         "Accepting any certificate (or any trust object) for a TLS challenge lets a network attacker present their own "
         "certificate and read or change the traffic.",
         "cryptography", "high", "probable", _IOS, "regex", (295,), _M1,
         "Evaluate the server trust (SecTrustEvaluateWithError) and compare it with a pinned certificate or public key before "
         "calling the completion handler with .useCredential.",
         (_fx("N.m", "manager.securityPolicy.allowInvalidCertificates = YES;\n", True),
          _fx("N.swift", "completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))\n", True),
          _fx("N.swift", "completionHandler(.performDefaultHandling, nil)\n", False)),
         pattern=r"allowInvalidCertificates\s*=\s*(?:YES|true)|validatesDomainName\s*=\s*(?:NO|false)|"
                 r"\.useCredential\s*,\s*URLCredential\(\s*trust:\s*[\w.!]*serverTrust|credentialForTrust:\s*[\w.]*serverTrust"),
    Rule("CG-IOS-005", "UIWebView in use",
         "UIWebView is deprecated and rejected by the App Store: it shares cookies and cache with the app, has no process "
         "isolation and runs injected JavaScript with the app's privileges.",
         "injection", "medium", "probable", _IOS, "regex", (749,), _M4,
         "Move to WKWebView with JavaScript and file access limited to what the page needs.",
         (_fx("W.m", "UIWebView *web = [[UIWebView alloc] init];\n", True),
          _fx("W.swift", "let web = UIWebView()\n", True),
          _fx("W.swift", "let web = WKWebView()\n", False)),
         pattern=r"\bUIWebView\b(?!Delegate)"),
    Rule("CG-IOS-006", "WKWebView allows file access from file URLs",
         "allowFileAccessFromFileURLs and allowUniversalAccessFromFileURLs let a page loaded from disk read other local files and "
         "send them to any origin.",
         "injection", "high", "probable", _IOS, "regex", (200, 749), _M4,
         "Do not set these preferences; serve local content through a custom scheme handler instead.",
         (_fx("W.swift", 'config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")\n', True),
          _fx("W.m", '[config.preferences setValue:@YES forKey:@"allowUniversalAccessFromFileURLs"];\n', True),
          _fx("W.swift", 'config.preferences.javaScriptEnabled = true\n', False)),
         pattern=r"""(?:allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)["']?\s*\)?"""
                 r"""(?=[^\n]*(?:true|YES|\$YES|forKey)|)""", require_file=r"setValue"),
    Rule("CG-IOS-007", "Local authentication result trusted inside the process",
         "evaluatePolicy answers yes or no to the app itself; code that gates access on that answer alone can be bypassed with "
         "a runtime hook. A secret protected by a biometry-bound Keychain access control cannot.",
         "authentication", "medium", "needs_review", _IOS, "regex", (287, 305), _M3,
         "Protect the secret with SecAccessControlCreateWithFlags(.biometryCurrentSet) so the Keychain, not the app, enforces the check.",
         (_fx("L.swift", "context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: r) { ok, _ in }\n", True),
          _fx("L.m", "[context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics localizedReason:r reply:^(BOOL ok, NSError *e) {}];\n", True),
          _fx("L.swift", "context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: r) { ok, _ in }\nlet ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)\n", False)),
         pattern=r"\bevaluatePolicy\s*[:(]", unless_file=r"SecAccessControlCreateWithFlags|kSecAccessControl|kSecUseAuthenticationUI"),
    Rule("CG-IOS-008", "Sensitive data copied to the general pasteboard",
         "Any app can read the general pasteboard (and iOS shows when it does so), so a password, card number or token copied "
         "there is exposed.",
         "sensitive_data", "medium", "needs_review", _IOS, "regex", (200, 927), _M1,
         "Use a named, local-only pasteboard with an expiry, or do not offer copy for secrets.",
         (_fx("P.m", "[UIPasteboard generalPasteboard].string = self.passwordField.text;\n", True),
          _fx("P.swift", "UIPasteboard.general.string = account.token\n", True),
          _fx("P.swift", "UIPasteboard.general.string = shareLink\n", False)),
         pattern=rf"(?:\[UIPasteboard generalPasteboard\]\.string|UIPasteboard\.general\.string|generalPasteboard\]\s+setString:)\s*=?[^\n]*{_SENS}"),
    Rule("CG-IOS-009", "Weak hash or cipher from CommonCrypto",
         "MD5 and SHA-1 are collision-broken, and DES, 3DES and ECB mode do not protect data; they are not acceptable for "
         "passwords, signatures or confidentiality.",
         "cryptography", "medium", "probable", _IOS, "regex", (327, 328), _M1,
         "Use SHA-256 or better (CC_SHA256 / CryptoKit SHA256), AES-GCM (CryptoKit) and a password KDF (PBKDF2 with many iterations, scrypt or argon2).",
         (_fx("C.m", "CC_MD5(data.bytes, (CC_LONG)data.length, md);\n", True),
          _fx("C.swift", "CC_SHA1(bytes, CC_LONG(count), &digest)\n", True),
          _fx("C.swift", "kCCAlgorithmDES\n", True),
          _fx("C.m", "CC_SHA256(data.bytes, (CC_LONG)data.length, md);\n", False)),
         pattern=r"(?<![\w/])(?:CC_MD5|CC_SHA1|CC_MD4|CC_MD2)\s*\(|\bkCCAlgorithm(?:DES|3DES|RC2|RC4)\b|\bkCCOptionECBMode\b|\bInsecure\.(?:MD5|SHA1)\b"),
    Rule("CG-IOS-010", "File written without data protection",
         "NSFileProtectionNone (and writing with the without-protection option) leaves the file readable while the device is "
         "locked and in backups made before first unlock.",
         "sensitive_data", "medium", "probable", _IOS, "regex", (922,), _M1,
         "Use NSFileProtectionComplete (or CompleteUnlessOpen) and keep secrets in the Keychain.",
         (_fx("F.m", "attrs = @{NSFileProtectionKey: NSFileProtectionNone};\n", True),
          _fx("F.swift", "try data.write(to: url, options: .noFileProtection)\n", True),
          _fx("F.swift", "try data.write(to: url, options: .completeFileProtection)\n", False)),
         pattern=r"\bNSFileProtectionNone\b|\.noFileProtection\b|NSDataWritingWithoutFileProtection|FileProtectionType\.none"),
    Rule("CG-IOS-011", "Cleartext HTTP URL",
         "A URL with the http scheme sends the request and its response in the clear; ATS blocks it unless an exception was added.",
         "configuration", "low", "needs_review", _IOS, "regex", (319,), _M2,
         "Use https:// for every endpoint the app contacts.",
         (_fx("U.swift", 'let url = URL(string: "http://api.example.com/login")!\n', True),
          _fx("U.m", '[NSURL URLWithString:@"http://api.example.com/v1"];\n', True),
          _fx("U.swift", 'let url = URL(string: "http://localhost:8080/health")!\n', False),
          _fx("U.swift", 'let url = URL(string: "https://api.example.com/login")!\n', False)),
         pattern=r"""(?:URL\(string:\s*|URLWithString:\s*@?|NSURL\s*\(string:\s*)"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])"""),
    Rule("CG-IOS-012", "Custom URL scheme handler acts on the whole URL",
         "A handler registered for a custom scheme receives URLs from any app or web page; using its host, path or query to "
         "choose an action, a file or a page without validation lets another app drive this one.",
         "authorization", "medium", "needs_review", _IOS, "regex", (939, 20), _M4,
         "Allow-list the hosts and actions the handler accepts, ignore everything else, and never load or open a URL taken "
         "from the link without checking its scheme and host.",
         (_fx("D.swift", "func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {\n", True),
          _fx("D.m", "- (BOOL)application:(UIApplication *)application handleOpenURL:(NSURL *)url {\n", True),
          _fx("D.swift", "func application(_ app: UIApplication, didFinishLaunchingWithOptions o: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {\n", False)),
         pattern=r"func\s+application\s*\(\s*_[^)]*\bopen\s+url\b|-\s*\(BOOL\)\s*application:[^\n]*(?:openURL|handleOpenURL):|"
                 r"func\s+scene\s*\([^)]*openURLContexts"),
)
