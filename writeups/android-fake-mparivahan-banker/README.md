# Fake mParivahan: Taking Apart an Android UPI and Card Stealer

## TL;DR

I analysed an Android app that pretends to be the Indian government's mParivahan traffic-challan app. It asks for a Rs 1 "verification fee", captures the victim's UPI PIN and card details, fakes payment failures so they enter more, then shows "success" and opens the real government site. The APK is malformed in ways that crashed apktool and left jadx with a blank manifest, so most of the static work came from reading raw strings. I then ran it in a VM with fake data and caught it sending the UPI PIN and card details in Burp.

This app **impersonates** mParivahan. The real app and government site are not involved.

| | |
| --- | --- |
| Package | `com.veltrix.documents` |
| SHA-256 | `7166d58431e89d7db1ba039acf2d6d89834a331f2af08c38b23eb692f7f465dc` |
| Source | MalwareBazaar |
| Version | 1.0 (versionCode 2), minSdk 23, targetSdk 36 |
| Rule | [YARA](../../rules/yara/android_fake_mparivahan_veltrix.yar) |

## How sure am I?

I kept what I saw happen apart from what I only read in the code.

| Behaviour | Evidence |
| --- | --- |
| Sends UPI PIN to its server | **Observed** in Burp |
| Sends card number, expiry, CVV and name | **Observed** in Burp |
| Fakes payment failures, then success | **Observed**, with no reply from its server |
| Sends device details about once a minute | **Observed** in Burp |
| Asks for notification access | **Observed** on screen |
| Registers with a live Firebase project | **Observed**, HTTP 200 |
| Opens a Firestore `Listen` channel | **Observed**, HTTP 200 |
| Uploads old and new SMS | Code only |
| Sends SMS chosen by the server | Code only |
| Sets up call forwarding | Code only |
| Fetches replacement server addresses | Code only |

## Lab setup

| Component | What I used |
| --- | --- |
| Isolation | VMware VM with snapshots |
| Device | MEmu, Android 9 (API 28), rooted |
| Static | jadx, apktool 2.11.1, small Python string extractors |
| Network | Burp Suite with its CA in the system certificate store |

## Static analysis

### Gotcha 1: the APK breaks the tools

- apktool crashed while decoding `resources.arsc` (`ArrayIndexOutOfBoundsException`).
- The ZIP contains junk entry names such as `////.xml`.
- jadx showed an empty `AndroidManifest.xml`.
- Function bodies failed to decompile. In one class, `FirebaseRepo`, all 583 failures came from the same kind of instruction, which claimed to be hundreds of millions of bytes long in a DEX of about 10 MB.

Android still installed and ran it. That points to deliberate anti-analysis: junk the phone tolerates but strict parsers do not. I did not patch it out, so the function bodies remain unread.

### Gotcha 2: broken structure, readable strings

A damaged manifest still contains its strings, and a DEX stores text separately from its functions. Pulling strings straight from the bytes gave me the permissions, component names and server addresses.

The names told most of the story: `UpIPinActivity`, `WrongUpiPinActivity`, `CardFailedActivity`, `SmsReceiver`, `MyNotificationListener`, `BootReceiver`.

### The API survived

Interfaces have no function bodies to break, so the Retrofit API definition decompiled cleanly:

| Endpoint | Purpose, from its fields |
| --- | --- |
| `POST data/payments` | Card number, expiry, CVV, name, phone, vehicle, UPI PIN, plus PIN 1 and PIN 2 |
| `POST data/sms/batch/historical` | Existing SMS |
| `POST data/sms/batch/new` | New SMS |
| `POST data/emails/batch` | A list of strings, probably email addresses |
| `GET devices/call_forwarding` | Receives a `forward_number` |
| `POST outbox/pull` | Receives a `number` and `text` to send |
| `POST presence/beat` | Device details and status |
| `GET panel/config` | Receives a primary server address and `backups` |

Requests carry `X-Customer-ID`, and device reports carry a `spreaderCode`. That hints at a service with several customers and distributors, but it is my guess from the names.

## Running it

### 1. The lure

![Fake mParivahan home page](images/01-fake-home.png)

A tricolour strip, "Ministry of Road Transport & Highways", "Secured by NIC" and a pre-ticked consent box. It asks for a mobile and vehicle number, then a "refundable" Rs 1 fee. The rupee is bait.

### 2. The UPI PIN

![Fake payment menu](images/06-payment-menu.png)

The payment menu borrows trust from names people already use: BHIM, Google Pay, PhonePe, Paytm, banks and card networks. "SSL Secured", "Certified" and "PCI DSS" are just labels the app draws. They prove nothing.

![Fake UPI PIN screen](images/02-fake-upi-pin.png)

A fake UPI keypad goes straight to asking for the PIN, without asking for a UPI ID first. It even shows the warning "Never enter your UPI PIN to receive money". The PIN goes to the server:

![UPI PIN in Burp](images/03-upi-pin-request.png)

### 3. The fake failure

![Fake payment failure](images/04-fake-failure.png)

It blames an "Incorrect UPI PIN". Its server's domain did not resolve, so nothing could have checked that PIN. After repeated failures the UPI options are greyed out and the victim is pushed towards a card.

### 4. The card

![Fake card form](images/07-fake-card-form.png)

The card form is polished: it fills in a live card preview as you type and shows the card network's logo. The number above is made up and fails the card checksum, so it is not a real card. Pressing "Pay" sends everything to the scammer:

![Card details in Burp](images/05-card-request.png)

The number in this request is the public Visa test card. The card also "failed" until the third attempt, then the app showed success and opened the real eChallan site. A field in the code, `SUCCESS_ON_ATTEMPT`, fits this exactly, although I could not read its value.

### 5. The device report

![Device report and Firestore request in Burp](images/08-device-beat-and-firestore.png)

While the victim is typing, the app reports on the phone about once a minute: model, Android version, phone number, SIM and carrier details, local IP address, install time and whether the phone is rooted.

This lets the operator see which victims are online and which SIM they use. That is useful for a stealer that also has code for sending SMS and forwarding calls. The odd battery value and mismatched carrier come from the emulator.

The next line in the same capture matters more. The request to `nexus-panel[.]in` failed with `unknown host`, but a Firestore `Listen` request returned HTTP 200. `Listen` is how an app receives live updates from a Firestore database, so the backup channel was still reachable while the main server was down.

### 6. The live piece

`nexus-panel[.]in` did not resolve during my test, but its Firebase side was alive. As well as the Firestore request above, an installation request to `ghostx-panel` returned HTTP 200 on 27 Dec 2026 at 22:20 GMT. Log strings such as `syncBaseUrl: URL from Firestore` suggest the operator can use it to hand out a new server address, so blocking one domain may not be enough. I reported the project to Google on 28 Dec 2026.

## Detection

### YARA

The [rule](../../rules/yara/android_fake_mparivahan_veltrix.yar) works on extracted DEX files, because strings inside an APK are compressed:

```bash
unzip -p sample.apk classes3.dex > classes3.dex
yara android_fake_mparivahan_veltrix.yar classes3.dex
```

One branch ignores the package name and domain, so a simple rebrand should still match. **It has only been tested on synthetic files built from this sample's strings, not on a clean-app corpus.**

### Network

- DNS or TLS SNI for `nexus-panel[.]in`
- `POST` to `/api/presence/beat` or `/api/data/payments` with both `X-Customer-Id` and `X-Device-Id` headers
- Repeated beats about 60 seconds apart

### The redirect gives victims away

The app opens the real government site in a WebView, and Android adds this header:

```
X-Requested-With: com.veltrix.documents
```

The site's owners could search their own logs for it to find infected phones. It only works if that header is logged and the package name stays the same.

## Indicators

| Type | Value |
| --- | --- |
| Domain | `nexus-panel[.]in` |
| Firebase project | `ghostx-panel` (407145950785) |
| Firebase database | `ghostx-panel-default-rtdb.firebaseio[.]com` |
| Firebase storage | `ghostx-panel.firebasestorage[.]app` |
| Signing certificate SHA-1 | `927CA44949D7788AA86F9D7F04D7FDACECD1DFB9` |
| Log tags | `NEXUS_FCM`, `NEXUS_OUTBOX`, `NEXUS_LIFECYCLE`, `NEXUS_SMS_SENT` |

`echallan.parivahan.gov.in` also appears in the app. It is the **real** government site and must not be blocked.

## ATT&CK for Mobile

| Technique | Name | Evidence |
| --- | --- | --- |
| T1655.001 | Masquerading: Match Legitimate Name or Location | Observed |
| T1417.002 | Input Capture: GUI Input Capture | Observed |
| T1426 | System Information Discovery | Observed |
| T1437.001 | Application Layer Protocol: Web Protocols | Observed |
| T1646 | Exfiltration Over C2 Channel | Attempted, observed |
| T1517 | Access Notifications | Access requested |
| T1636.004 | Protected User Data: SMS Messages | Code only |
| T1582 | SMS Control | Code only |
| T1616 | Call Control | Code only |

## Blind spots

- **Function bodies are unread.** I know the API's fields, not every condition around them.
- **No SMS theft seen.** The permissions were already granted, most likely by MEmu itself. A normal phone would prompt the user.
- **No replies from the main server.** I never saw commands such as call forwarding.
- **Firestore replies not decoded.** The `Listen` request succeeded, but I did not analyse what came back.
- **An unexplained icon.** The icon appeared after install and later vanished. No component had been disabled and no launcher entry was declared, so MEmu may be the cause.
- **Burp does not see everything.** Traffic that ignores the proxy would be missed.

## Lessons learned

1. When a parser crashes, the crash is a finding. Go down to the bytes.
2. A name is a clue, not proof. I kept "read in the code" and "saw it happen" apart.
3. Emulators lie. MEmu granted permissions a real phone would have asked about.
4. Check isolation, do not assume it. My VM still had internet access during part of the test, which is how the Firebase request got out. I only ever used fake data.
5. A dead server is not a dead campaign. The Firebase project was still up.
