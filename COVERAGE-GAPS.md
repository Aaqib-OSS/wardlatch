# Wardlatch coverage gaps

In-class fixes that no incident names yet and no decline covers — the output of the coverage sweep ([docs/COVERAGE-PROTOCOL.md](docs/COVERAGE-PROTOCOL.md)). This committed file is a snapshot; the always-current list is in each [Coverage sweep](../../actions/workflows/coverage-sweep.yml) run — its job summary and the `COVERAGE-GAPS.md` artifact. A gap is settled by an incident that names it, or a one-line decline in `scripts/coverage/declined.json`. The sweep files no GitHub issues, and its token is read-only.

Snapshot read 2026-12-22T01:27:40Z; window from 2026-06-11. 163 individual gaps, plus 79 Ubuntu-only, plus 100 malicious-package records.

## Items

| Key | Classes | Component | Impact | Fixed in | Source |
| --- | --- | --- | --- | --- | --- |
| CVE-2026-112420 | identity, privacy | Photos Storage | An app may be able to access sensitive user data | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-114007 | identity, privacy | Local Authentication | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132358 | identity, privacy | Wallpaper | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132443 | identity, privacy | iCloud | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132445 | identity, privacy | Game Center | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132448 | identity | Bluetooth | An app may gain unauthorized access to Bluetooth | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132452 | identity, privacy | WebKit Process Model | Processing maliciously crafted web content may disclose sensitive user information | macOS Golden Gate 27.3; Safari 27.3 | apple-macos |
| CVE-2026-145386 | identity, privacy | AppKit | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-112458 | equivalence, sandbox | Printing | A malicious app may be able to break out of its sandbox | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112589 | equivalence, privilege | StorageKit | An app may be able to gain root privileges | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-113884 | equivalence | Bluetooth | An attacker in physical proximity may be able to read unauthorized files | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-113885 | equivalence, privilege | Time Machine | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132306 | equivalence | AirPort | An app may be able to overwrite arbitrary files | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132331 | equivalence, privilege | sysdiagnose | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4 | apple-macos |
| CVE-2026-132337 | equivalence, sandbox | Audio | An app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132370 | equivalence, code-signing | LaunchServices | An app may be able to bypass Gatekeeper checks | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132382 | equivalence, privilege | Siri | An app may be able to modify protected parts of the file system | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132429 | equivalence, privilege | Crash Reporter | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132453 | equivalence | rsync | A remote attacker may be able to overwrite existing files | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132473 | equivalence | OpenSSH | A remote attacker may be able to cause arbitrary code execution | macOS Golden Gate 27.3 | apple-macos |
| CVE-2022-0342 | exploited | Zyxel Multiple Firewalls | Zyxel Multiple Firewalls Improper Authentication Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2022-26771 | exploited | Apple Multiple Products | Apple Multiple Products Out-of-Bounds Write Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2022-32793 | exploited | Apple Multiple Products | Apple Multiple Products Out-of-Bounds Write Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2023-45648 | exploited | Apache Tomcat | Apache Tomcat Improper Input Validation Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2024-25608 | exploited | Liferay Portal and DXP | Liferay Portal and DXP Open Redirect Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2024-3157 | exploited | Google Chromium | Google Chromium Out-of-Bounds Write Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2024-37152 | exploited | Argo Project Argo CD | Argo Project Argo CD Improper Authentication Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2024-38474 | exploited | Apache HTTP Server | Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-29927 | exploited | Vercel Next.js | Vercel Next.js Improper Authorization Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-4123 | exploited | Grafana Grafana | Grafana Cross-Site Scripting and Open Redirect Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-4388 | exploited | Liferay Portal and DXP | Liferay Portal and DXP Cross-Site Scripting Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-4576 | exploited | Liferay Portal and DXP | Liferay Portal and DXP Cross-Site Scripting Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-46337 | exploited | ADOdb ADOdb | ADOdb SQL Injection Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2025-54249 | exploited | Adobe Experience Manager | Adobe Experience Manager Server-Side Request Forgery Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-112431 | privilege | SharedFileList | An app may be able to gain root privileges | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112436 | sandbox | LaunchServices | An app may be able to break out of its sandbox | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112439 | privilege | AirPlay | An app may be able to gain root privileges | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112445 | privilege | libxpc | An app may be able to gain root privileges | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112448 | privacy | Mail | An app may be able to access sensitive user data | macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112460 | privacy | Maps | An app may be able to access sensitive user data | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112574 | sandbox | Wallet | A malicious app may be able to break out of its sandbox | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-112578 | privilege | IOKit | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-112674 | privilege | Power Services | An app may be able to gain root privileges | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-113887 | privacy | Notes | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-113894 | privacy | Photos Storage | An app may be able to access sensitive user data | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-113917 | privilege | Performance Trace | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-113929 | privilege | syslog | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-113930 | trust | CFNetwork | An app may be able to modify system trust settings | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-113980 | code-signing | Installer | An app may bypass Gatekeeper checks | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-113993 | privacy | NSOpenPanel | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-113996 | privilege | Setup Assistant | An app may be able to gain root privileges | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-114002 | privilege | PackageKit | An app may be able to modify protected parts of the file system | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-114013 | sandbox | SMB | An app may be able to break out of its sandbox | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-114016 | privacy | Storage | An app may be able to access user-sensitive data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-114017 | privilege | LoginWindow | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-114027 | code-signing | libxpc | An app may bypass Gatekeeper checks | macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-120017 | exploited | SAP NetWeaver AS ABAP and ABAP Platform | SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-123903 | exploited | Broadcom VMware vCenter Server | Broadcom VMware vCenter Server Improper Authentication Vulnerability (CISA KEV, 2026-12-15) | — | cisa-kev |
| CVE-2026-131524 | exploited | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-132288 | code-signing | SMB | An app may bypass Gatekeeper checks | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132289 | code-signing | DesktopServices | A maliciously crafted ZIP archive may bypass Gatekeeper checks | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132298 | code-signing | DesktopServices | An app may bypass Gatekeeper checks | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132301 | privacy | Music | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132304 | sandbox | CFNetwork | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132307 | sandbox | AppleDouble | An app may be able to break out of its sandbox | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132308 | privacy | Foundation | An app may be able to access protected user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132320 | privilege | PackageKit | An app may be able to modify protected parts of the file system | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132335 | sandbox | Spotlight | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132338 | privacy | Mail | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132342 | sandbox | NSOpenPanel | An app may be able to read and write files outside of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132346 | privacy | Spotlight | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132353 | privacy | NSOpenPanel | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132354 | privilege | Disk Utility | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132356 | privilege | DiskArbitration | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132357 | privilege | HFS | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132360 | privilege | Spotlight | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132362 | sandbox | Image Capture | An app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132369 | privilege | AppleMobileFileIntegrity | An app may be able to gain elevated privileges | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132374 | code-signing | Safari Downloads | An app may bypass Gatekeeper checks | macOS Golden Gate 27.3; Safari 27.3 | apple-macos |
| CVE-2026-132387 | privacy | mBoot | An attacker with physical access to a locked device may be able to view sensitive user information | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4; macOS Golden Gate 27.2 | apple-macos |
| CVE-2026-132402 | privacy | Storage | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132407 | privacy | Siri | An app may be able to access protected user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132409 | privilege | Kernel | An app may be able to gain root privileges | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132410 | sandbox | Analytics | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132414 | code-signing | Compression | An archive may be able to bypass Gatekeeper | macOS Golden Gate 27.3; macOS Tahoe 26.7.4 | apple-macos |
| CVE-2026-132420 | privacy | Spotlight | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132430 | privilege | Software Update | An app may be able to modify protected parts of the file system | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132437 | privacy | Photos Storage | An app may be able to bypass certain Privacy preferences | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132441 | privacy | Game Center | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132456 | privacy | Focus | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132457 | privacy | Crash Reporter | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132458 | privacy | Notifications | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132464 | privilege | Bluetooth | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4 | apple-macos |
| CVE-2026-132466 | sandbox | FaceTime | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132480 | trust | LibreSSL | An attacker in a privileged network position may intercept SSL/TLS connections | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132484 | code-signing | CoreServices | An app may bypass Gatekeeper checks | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132486 | sandbox | libxpc | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-132488 | privacy | Shortcuts | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-132510 | privacy | FaceTime | An app may be able to access sensitive user data | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-133146 | exploited | Ping Identity PingAM | Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability (CISA KEV, 2026-12-17) | — | cisa-kev |
| CVE-2026-142119 | exploited | ONLYOFFICE Workspace | ONLYOFFICE Workspace Insufficient Verification of Data Authenticity Vulnerability (CISA KEV, 2026-12-15) | — | cisa-kev |
| CVE-2026-142383 | exploited | Fortinet FortiWeb | Fortinet FortiWeb Path Traversal Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-145381 | privilege | Remote Management | An app may be able to gain root privileges | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-145383 | privacy | Wi-Fi | An app may be able to read sensitive location information | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-145385 | sandbox | Apple Software Restore | A malicious app may be able to break out of its sandbox | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-145406 | privacy | WebKit | An app may be able to read sensitive location information | macOS Golden Gate 27.3; Safari 27.3 | apple-macos |
| CVE-2026-145411 | sandbox | MediaRemote | A sandboxed app may be able to access the System Keychain | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-145416 | sandbox | WebKit | Maliciously crafted web content may violate iframe sandboxing policy | macOS Golden Gate 27.3; Safari 27.3 | apple-macos |
| CVE-2026-145417 | privacy | Spotlight | An app may be able to access sensitive user data | macOS Golden Gate 27.3; macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-145419 | privacy | Accounts | An app may be able to access sensitive user data | macOS Tahoe 26.7.4; macOS Sequoia 15.8.4 | apple-macos |
| CVE-2026-145439 | privacy | CoreSpeech | An app may be able to bypass Privacy preferences | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-145442 | code-signing | Security | An app may bypass Gatekeeper checks | macOS Golden Gate 27.3 | apple-macos |
| CVE-2026-145705 | exploited | Microsoft Windows | Microsoft Windows Out-of-bounds Read Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-146857 | exploited | Mitel MiCollab | Mitel MiCollab SQL Injection Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-146859 | exploited | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-146868 | exploited | Mitel MiCollab and MiVoice | Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous Type Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-146879 | exploited | Mitel MiCollab | Mitel MiCollab Use of Hard-coded Credentials Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-146888 | exploited | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-151084 | server | GitLab CE/EE | GitLab rates it critical: This release addresses the security issue CVE-2026-151084 , a vulnerability | — | gitlab-releases |
| CVE-2026-151754 | exploited | Barracuda Networks Email Security Gateway (ESG) | Barracuda Email Security Gateway OS Command Injection Vulnerability (CISA KEV, 2026-12-17) | — | cisa-kev |
| CVE-2026-152070 | exploited | Acronis Acronis Backup | Acronis Backup Improper Authorization Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-152079 | exploited | Acronis Acronis Backup | Acronis Backup OS Command Injection Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-153100 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153102 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153115 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153117 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153119 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153124 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153134 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153172 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153207 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153226 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153227 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153241 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153260 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153268 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153270 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153280 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153281 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153284 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153285 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153299 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153315 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-153324 | browser | Google Chrome | Google rates it critical; fixed in 159.0.8154.107 | — | chrome-releases |
| CVE-2026-154269 | exploited | Drupal Core | Drupal Core Missing Authorization Vulnerability (CISA KEV, 2026-12-17) | — | cisa-kev |
| CVE-2026-155111 | exploited | Mitel MiCollab | Mitel MiCollab Initialization of a Resource with an Insecure Default Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-155112 | exploited | Mitel MiCollab | Mitel MiCollab OS Command Injection Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-155117 | exploited | Mitel MiCollab | Mitel MiCollab Untrusted Search Path Vulnerability (CISA KEV, 2026-12-18) | — | cisa-kev |
| CVE-2026-155242 | browser | Google Chrome | Google rates it critical; fixed in 156.0.8078.159, 159.0.8154.112 | — | chrome-releases |
| CVE-2026-41225 | exploited | F5 BIG-IP | F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-58072 | exploited | Veeam Service Provider Console | Veeam Service Provider Console Path Traversal Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-58073 | exploited | Veeam Service Provider Console | Veeam Service Provider Console Authentication Bypass Using an Alternate Path or Channel Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| CVE-2026-65386 | privacy | Audio | An app may be able to access sensitive user data | macOS Sequoia 15.8.4; macOS Golden Gate 27.2; macOS Tahoe 26.7.2 | apple-macos |
| CVE-2026-86934 | exploited | Claris FileMaker Server | Claris FileMaker Server Authorization Bypass Through User-Controlled Key Vulnerability (CISA KEV, 2026-12-16) | — | cisa-kev |
| GHSA-8294-qrgq-r2pw | dependency | npm @convex-dev/auth | GitHub rates it critical | — | osv-ghsa |
| GHSA-872q-cxrp-279p | dependency | PyPI snowflake-snowpark-python | GitHub rates it critical (CVE-2026-15062) | — | osv-ghsa |
| GHSA-8rrr-xx35-4q6h | dependency | PyPI mcp-remote | GitHub rates it critical (CVE-2026-51994) | — | osv-ghsa |
| GHSA-qc22-rmgc-vg94 | dependency, exploited | PyPI monailabel | GitHub rates it critical, in CISA's catalog (CVE-2026-133968) | — | osv-ghsa |
| GHSA-v5f6-vr9p-5pr6 | dependency | npm @convex-dev/auth | GitHub rates it critical | — | osv-ghsa |
| GHSA-x24x-6cph-g679 | dependency | PyPI orjson | GitHub rates it critical (CVE-2026-120506) | — | osv-ghsa |
| GHSA-x786-6gw9-p85p | dependency | npm node | GitHub rates it critical (CVE-2026-143945) | — | osv-ghsa |
| GHSA-xv5j-cwgj-22r4 | dependency | npm @circleci/mcp-server-circleci | GitHub rates it critical (CVE-2026-95858) | — | osv-ghsa |
| GHSA-xxrm-3f86-v97j | dependency, exploited | npm hfs | GitHub rates it critical, in CISA's catalog (CVE-2026-61500) | — | osv-ghsa |

## Ubuntu-only

79 items in Ubuntu's records not yet named by the linux-kernel / ubuntu-packages incidents. Settled by `node scripts/coverage/refresh.mjs --keep-ubuntu-zip /tmp/ubuntu.zip` then `node scripts/coverage/ubuntu-data.mjs --zip /tmp/ubuntu.zip`.

- CVE-2026-145923: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145924: Ubuntu linux (Ubuntu priority critical)
- CVE-2026-145925: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145926: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145927: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145930: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145931: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145951: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145963: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145964: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145967: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145989: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145992: Ubuntu linux (Ubuntu priority high)
- CVE-2026-145997: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146010: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146014: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146021: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146025: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146027: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146036: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146038: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146045: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146050: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146055: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146061: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146062: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146063: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146066: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146074: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146079: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146082: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146083: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146090: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146100: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146105: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146107: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146116: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146117: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146123: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146131: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146132: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146140: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146141: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146147: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146151: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146152: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146153: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146163: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146166: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146167: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146174: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146177: Ubuntu linux (Ubuntu priority critical)
- CVE-2026-146178: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146179: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146180: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146182: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146183: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146184: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146186: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146195: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146197: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146199: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146206: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146209: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146212: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146213: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146217: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146218: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146221: Ubuntu linux (Ubuntu priority critical)
- CVE-2026-146224: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146226: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146227: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146231: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146232: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146233: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146234: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146235: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146236: Ubuntu linux (Ubuntu priority high)
- CVE-2026-146237: Ubuntu linux (Ubuntu priority high)

## Malicious packages

100 records in OSV's malicious-package data not yet named. Settled by `node scripts/coverage/refresh.mjs` then `node scripts/coverage/malicious-incident.mjs`.

- MAL-2026-21821: npm log-input
- MAL-2026-21822: npm @danielparker04051997/glow-tele
- MAL-2026-21823: npm glow-vaults-sdk
- MAL-2026-21824: npm @habibicox10/zapo-id
- MAL-2026-21825: npm @rizzkezi/baileys
- MAL-2026-21826: npm arslanmd-baileys
- MAL-2026-21827: npm danzvip
- MAL-2026-21828: npm @dead.internet.company/hal-assistant
- MAL-2026-21829: npm @gwnshop/zapo
- MAL-2026-21830: npm @l4sagna/hal-assistant
- MAL-2026-21831: npm @uniclipboard/cli-linux-x64
- MAL-2026-21832: npm dsh-qx-purge
- MAL-2026-21833: npm @compmd/lsp-darwin-arm64
- MAL-2026-21834: npm @danielparker04051997/zzqxv-new-pkg-1796884949
- MAL-2026-21835: npm @zzqxv1796902590/zzqxv-after_-1796905108
- MAL-2026-21836: npm @zzqxv1796902590/zzqxv-all_pa-1796905108
- MAL-2026-21837: npm @zzqxv1796902590/zzqxv-m1796905010
- MAL-2026-21838: npm @zzqxv1796902590/zzqxv-probe-1796902591
- MAL-2026-21839: npm @fcamt/fca
- MAL-2026-21840: npm fca-mmtat
- MAL-2026-21841: npm fca-mt
- MAL-2026-21842: npm myxl-core
- MAL-2026-21843: npm zca-mt
- MAL-2026-21844: npm @artzen/uibox
- MAL-2026-21845: npm @dongdev/fca-unofficial
- MAL-2026-21846: npm @nakanoxd/baileys-test
- MAL-2026-21847: npm @yassinsan/fca
- MAL-2026-21848: npm netvein-mcp
- MAL-2026-21849: npm @betterleaks/sdk-darwin-arm64
- MAL-2026-21850: npm @gruntas/cli-darwin-x64
- MAL-2026-21851: npm @supercov/cli-darwin-arm64
- MAL-2026-21852: npm 0zmucx_mtb
- MAL-2026-21853: npm @fullstacked/darwin-x64
- MAL-2026-21854: npm @helder.build/darwin-x64
- MAL-2026-21855: npm @imferno/darwin-arm64
- MAL-2026-21856: npm @qinghuangniao/heron-ai
- MAL-2026-21857: npm @system-inc/cohere-darwin-arm64
- MAL-2026-21858: npm enfuce-mca-sdk
- MAL-2026-21859: npm malwarebytes_4_0_crack_key_full_bb
- MAL-2026-21860: npm motorola_gm360_programming_software_link_2fyu1
- MAL-2026-21861: npm motorola_gm360_programming_software_link_3h
- MAL-2026-21862: npm movie_khuda_gawah_dvdrip_torrent_8a
- MAL-2026-21863: npm mycore-common
- MAL-2026-21864: npm mycore-core
- MAL-2026-21865: npm native_instruments_strummed_acoustic_crack_cekg4
- MAL-2026-21866: npm r0h8_cdkzw
- MAL-2026-21867: npm ra-icons-ide
- MAL-2026-21868: npm rand-util-sdk
- MAL-2026-21869: npm solucionariotransferenciadecalorjpholman8vaedicion_link__olc7x
- MAL-2026-21870: npm tweakbit_driver_updater_4_1_0_146_crack_pc_qgdf
- MAL-2026-21871: npm @0xff-ai/ael-darwin-arm64
- MAL-2026-21872: npm @betterleaks/cli-darwin-x64
- MAL-2026-21873: npm @brrrty/darwin-x64
- MAL-2026-21874: npm @camera.ui/camera-ui-nvr-darwin-amd64
- MAL-2026-21875: npm @exla/rudder
- MAL-2026-21876: npm @keb-org/consol-darwin-x64
- MAL-2026-21877: npm @sedge-hq/sedge-darwin-arm64
- MAL-2026-21878: npm @xuansi/darwin-arm64
- MAL-2026-21879: npm cargo-hub-ui-internal-api
- MAL-2026-21880: npm ludus-cli-darwin-x64
- MAL-2026-21881: npm nine-by-nine
- MAL-2026-21882: npm @ferzey/baileys
- MAL-2026-21883: npm @rennstore/baileys
- MAL-2026-21884: npm @shirokocode/shiroko-baileys
- MAL-2026-21885: npm claude-code-privacy-guard
- MAL-2026-21886: npm davex-bot
- MAL-2026-21887: npm dgedgyuyb
- MAL-2026-21888: npm jsdecryptor
- MAL-2026-21889: npm raza-baileys
- MAL-2026-21890: npm shirokocode
- MAL-2026-21891: npm vimalite
- MAL-2026-21892: npm vimalite2
- MAL-2026-21893: npm vimalitecc
- MAL-2026-21894: npm vimalitedd
- MAL-2026-21895: npm vimukthilib
- MAL-2026-21896: npm xyooly
- MAL-2026-21897: npm @exchangedevlab/check
- MAL-2026-21898: npm @exchangedevlab/core
- MAL-2026-21899: npm @exchangedevlab/devserver
- MAL-2026-21900: npm @exchangedevlab/types
- MAL-2026-21901: npm @exchangedevlab/ui
- MAL-2026-21902: npm @exchangedevlab/ws
- MAL-2026-21903: npm @vitest-core/vitest
- MAL-2026-21904: npm stillwatch
- MAL-2026-21905: npm socketon
- MAL-2026-21906: npm @dekzypedia/baileys
- MAL-2026-21907: npm @skyzdev/baileys
- MAL-2026-21908: npm @skyzhee-baileys/baileys
- MAL-2026-21909: npm email-template-generator
- MAL-2026-21910: npm @realtimex/signals-pp-cli-darwin-arm64
- MAL-2026-21911: PyPI asyn-scan
- MAL-2026-21912: PyPI tickmetric
- MAL-2026-21913: npm @onecrew/lite-win32-x64
- MAL-2026-21914: npm @dead.internet.company/llm-redteam-fuzzer
- MAL-2026-21915: npm @umage.ai/decks-viewer-win32-x64
- MAL-2026-21916: npm 7bitsoft
- MAL-2026-21917: npm betspace-core-ui
- MAL-2026-21918: npm softswiss
- MAL-2026-21919: npm softswiss-core-ui
- MAL-2026-21920: npm @expofp/floorplan

