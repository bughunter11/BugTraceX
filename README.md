<div align="center">

<img src="docs/logo.png" alt="BugTraceX" width="120" />

# BugTraceX

**Network recon toolkit for Android** — host scanning, CIDR sweeps, header analysis and subdomain discovery, in a liquid-glass Material 3 UI.

![Version](https://img.shields.io/badge/version-1.2.0-6C1A8C)
![Android](https://img.shields.io/badge/Android-7.0%2B-3DDC84?logo=android&logoColor=white)
![Kotlin](https://img.shields.io/badge/Kotlin-2.0.0-7F52FF?logo=kotlin&logoColor=white)
![Jetpack Compose](https://img.shields.io/badge/Jetpack%20Compose-Material%203-4285F4?logo=jetpackcompose&logoColor=white)

[**Download latest APK**](https://github.com/bughunter11/BugTraceX/releases/latest) · [Report a bug](https://github.com/bughunter11/BugTraceX/issues)

</div>

> **Note:** this repository used to hold the Termux/Python version of BugTraceX. It now contains the full Android app. The old script is still available on the [`legacy-termux`](https://github.com/bughunter11/BugTraceX/tree/legacy-termux) branch.

---

## Screenshots

| Home | Host Scanner | CIDR Scanner |
|:---:|:---:|:---:|
| <img src="docs/01_home.png" width="230" /> | <img src="docs/02_host_scanner.png" width="230" /> | <img src="docs/03_cidr_scanner.png" width="230" /> |

| Host Checker | Subfinder | Scan History |
|:---:|:---:|:---:|
| <img src="docs/04_host_checker.png" width="230" /> | <img src="docs/05_subfinder.png" width="230" /> | <img src="docs/06_history.png" width="230" /> |

| Settings | Themes & Accents | In-app Update |
|:---:|:---:|:---:|
| <img src="docs/07_settings.png" width="230" /> | <img src="docs/08_themes.png" width="230" /> | <img src="docs/09_update.png" width="230" /> |

---

## Features

### Tools

| Tool | What it does |
|---|---|
| **Host Scanner** | Scans domains/IPs for status code, server type, CDN / WAF and real IP. Configurable port, threads, timeout, HTTP method (default `HEAD`) and a "skip text" filter. Pause, resume and stop at any time. |
| **CIDR Scanner** | Sweeps IP ranges (e.g. `192.168.1.0/24`) with the same engine. Includes a random public-range generator that skips private, loopback, multicast and reserved blocks. |
| **Host Checker** | Inspects a single host in four modes: **Header**, **SNI Info**, **IP Address** and **CDN Finder**. Supports HEAD / GET / POST / PUT / DELETE / OPTIONS / TRACE / PATCH / CONNECT, force-HTTP, hide-host and multi-IP resolve. |
| **Subfinder** | Subdomain enumeration over 9 built-in sources — crt.sh, HackerTarget, AlienVault, AnubisDB, BufferOver, RapidDNS, ThreatCrowd, URLScan and Wayback — plus your own custom sources via a URL pattern with `%s` as the domain placeholder. Multi-domain, multi-threaded, with per-source rate gates and retry on 429 / 5xx. |

### Results & data

- **Scan History** — every session is stored locally (Room database) and can be reopened from Session Details.
- **Favorites** — star the results you want to keep.
- **Export** — CSV or JSON, saved to `Download/BugTraceX/results/`.
- **CDN database** — fingerprints for Cloudflare, Akamai, CloudFront, Fastly, Google, Azure, Imperva, Sucuri, StackPath, Netlify, Vercel and many more, plus server detection (Nginx, Apache, LiteSpeed, IIS, Caddy, Varnish, HAProxy, …).
- **Foreground service** — long scans keep running with the screen off, with a notification showing progress.

### Design

- **Liquid glass UI** — transparent screens, frosted cards and a softly flowing glass background.
- **Material 3 theming** — System / Light / Dark, 8 accent colors (Purple, Blue, Indigo, Teal, Green, Orange, Red, Pink) and optional wallpaper-based dynamic color on Android 12+.
- **20 languages** — English, Arabic, Bengali, German, Spanish, French, Hindi, Indonesian, Japanese, Korean, Marathi, Portuguese, Russian, Swahili, Tamil, Telugu, Turkish, Urdu, Vietnamese and Chinese, switchable per-app from Settings.

### In-app updates

BugTraceX checks [GitHub Releases](https://github.com/bughunter11/BugTraceX/releases), shows what's new, downloads the APK, verifies it and opens the installer.

- Resumable downloads (HTTP Range) with speed and ETA
- Optional SHA-256 check from the release notes
- "Skip this version" and background download
- ETag caching so update checks don't eat into the GitHub API limit
- "What's new" screen shown once after an update

### App Logger

Crashes and errors are captured on-device and can be viewed from **Settings → App Logger**.

---

## Download & install

1. Open the [latest release](https://github.com/bughunter11/BugTraceX/releases/latest).
2. Download `BugTraceX-<version>.apk`.
3. Install it (allow "Install unknown apps" for your browser/file manager if Android asks).
4. Future updates arrive inside the app (**Settings → About → Check for updates**).

**Requirements:** Android 7.0 (API 24) or newer.

---

## Permissions

| Permission | Why |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | Scanning and update checks |
| `FOREGROUND_SERVICE` (`dataSync`, `specialUse`) | Keep long scans alive |
| `POST_NOTIFICATIONS` | Scan progress notification |
| `WAKE_LOCK`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` | Stop Android from killing scans in the background |
| Storage / media permissions | Save exports to `Download/BugTraceX` |
| `REQUEST_INSTALL_PACKAGES` | Install updates downloaded in-app |

---

## Responsible use

BugTraceX is built for network diagnostics, learning and authorized security testing. **Only scan systems you own or have explicit permission to test.** The author is not responsible for misuse.

Host Checker deliberately accepts self-signed and invalid TLS certificates so you can inspect any host's raw responses — don't use it to send sensitive data.

---

## Credits

Made by **RAJ_MAKER** · [@bughunter11](https://github.com/bughunter11)
