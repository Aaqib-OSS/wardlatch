# KEV look back, 2026-12-11

CISA's Known Exploited Vulnerabilities catalog 2026.12.10 (released 2026-12-10T20:48:33.5411Z), every row read (1825), any date added. Written by `scripts/coverage/kev-lookback.mjs`; nothing was added to Wardlatch from it.

- Named by an incident: 46. Declined in `scripts/coverage/declined.json`: 162. Neither: 1617.
- Of those 1617, **215** are on a Mac or a Linux machine by the row's own words, listed below; the other 1402 name no Mac, Linux, browser or runtime (Windows, network appliances, phones, server products whose row names no platform).
- Covered and declined are the coverage check's own (`check.mjs` `items`, `namedCves`, `check`). That check has no platform filter: in its six-month window every KEV row is in scope. The platform rule here is the look back's (`SCOPE` in the script), matched on the row's vendor, product, name, description and notes; the reason column says which rule matched. Kept by rule: macOS 73, Apple 3, Linux 34, Browser 79, Runtime 26.
- A row kept here is a candidate to read, not a finding: a row naming Linux may be an appliance built on it, and a server product whose row names no platform may still run on Linux and is not listed.

| CVE | Vendor | Product | Added | Why in Mac/Linux scope |
| --- | --- | --- | --- | --- |
| CVE-2022-0492 | Linux | Kernel | 2026-06-02 | the row names Linux |
| CVE-2026-31431 | Linux | Kernel | 2026-05-01 | the row names Linux |
| CVE-2025-31277 | Apple | Multiple Products | 2026-03-20 | the row names macOS |
| CVE-2025-43510 | Apple | Multiple Products | 2026-03-20 | the row names macOS |
| CVE-2025-43520 | Apple | Multiple Products | 2026-03-20 | the row names macOS |
| CVE-2026-3910 | Google | Chromium V8 | 2026-03-13 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30952 | Apple | Multiple Products | 2026-03-05 | the row names macOS |
| CVE-2023-43000 | Apple | Multiple Products | 2026-03-05 | the row names macOS |
| CVE-2026-2441 | Google | Chromium | 2026-02-17 | a browser or browser engine with macOS and Linux builds |
| CVE-2026-20700 | Apple | Multiple Products | 2026-02-12 | the row names macOS |
| CVE-2018-14634 | Linux | Kernel | 2026-01-26 | the row names Linux |
| CVE-2025-43529 | Apple | Multiple Products | 2025-12-15 | the row names macOS |
| CVE-2025-14174 | Google | Chromium | 2025-12-12 | a browser or browser engine with macOS and Linux builds |
| CVE-2025-13223 | Google | Chromium V8 | 2025-11-19 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-48503 | Apple | Multiple Products | 2025-10-20 | the row names macOS |
| CVE-2021-22555 | Linux | Kernel | 2025-10-06 | the row names Linux |
| CVE-2014-6278 | GNU | GNU Bash | 2025-10-02 | the row names Linux |
| CVE-2025-32463 | Sudo | Sudo | 2025-09-29 | a runtime or system component that ships on macOS or Linux |
| CVE-2025-10585 | Google | Chromium V8 | 2025-09-23 | a browser or browser engine with macOS and Linux builds |
| CVE-2025-38352 | Linux | Kernel | 2025-09-04 | the row names Linux |
| CVE-2025-48384 | Git | Git | 2025-08-25 | the row names Linux |
| CVE-2025-43300 | Apple | iOS, iPadOS, and macOS | 2025-08-21 | the row names macOS |
| CVE-2025-6558 | Google | Chromium | 2025-07-22 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-5418 | Rails | Ruby on Rails | 2025-07-07 | a runtime or system component that ships on macOS or Linux |
| CVE-2025-6554 | Google | Chromium V8 | 2025-07-02 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-0386 | Linux | Kernel | 2025-06-17 | the row names Linux |
| CVE-2025-43200 | Apple | Multiple Products | 2025-06-16 | the row names macOS |
| CVE-2025-5419 | Google | Chromium V8 | 2025-06-05 | a browser or browser engine with macOS and Linux builds |
| CVE-2025-31200 | Apple | Multiple Products | 2025-04-17 | the row names macOS |
| CVE-2025-31201 | Apple | Multiple Products | 2025-04-17 | the row names macOS |
| CVE-2024-53150 | Linux | Kernel | 2025-04-09 | the row names Linux |
| CVE-2024-53197 | Linux | Kernel | 2025-04-09 | the row names Linux |
| CVE-2025-2783 | Google | Chromium Mojo | 2025-03-27 | a browser or browser engine with macOS and Linux builds |
| CVE-2025-24201 | Apple | Multiple Products | 2025-03-13 | the row names macOS |
| CVE-2024-50302 | Linux | Kernel | 2025-03-04 | the row names Linux |
| CVE-2024-53104 | Linux | Kernel | 2025-02-05 | the row names Linux |
| CVE-2025-24085 | Apple | Multiple Products | 2025-01-29 | the row names macOS |
| CVE-2024-44308 | Apple | Multiple Products | 2024-11-21 | the row names macOS |
| CVE-2024-44309 | Apple | Multiple Products | 2024-11-21 | the row names macOS |
| CVE-2024-9680 | Mozilla | Firefox | 2024-10-15 | a browser or browser engine with macOS and Linux builds |
| CVE-2017-1000253 | Linux | Kernel | 2024-09-09 | the row names Linux |
| CVE-2024-7965 | Google | Chromium V8 | 2024-08-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2024-7971 | Google | Chromium V8 | 2024-08-26 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-0185 | Linux | Kernel | 2024-08-21 | the row names Linux |
| CVE-2022-2586 | Linux | Kernel | 2024-06-26 | the row names Linux |
| CVE-2024-4577 | PHP Group | PHP | 2024-06-12 | a runtime or system component that ships on macOS or Linux |
| CVE-2024-1086 | Linux | Kernel | 2024-05-30 | the row names Linux |
| CVE-2024-5274 | Google | Chromium V8 | 2024-05-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2024-4947 | Google | Chromium V8 | 2024-05-20 | a browser or browser engine with macOS and Linux builds |
| CVE-2024-4761 | Google | Chromium V8 | 2024-05-16 | a browser or browser engine with macOS and Linux builds |
| CVE-2024-4671 | Google | Chromium | 2024-05-13 | a browser or browser engine with macOS and Linux builds |
| CVE-2024-23225 | Apple | Multiple Products | 2024-03-06 | the row names macOS |
| CVE-2024-23296 | Apple | Multiple Products | 2024-03-06 | the row names macOS |
| CVE-2023-4762 | Google | Chromium V8 | 2024-02-06 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-48618 | Apple | Multiple Products | 2024-01-31 | the row names macOS |
| CVE-2024-23222 | Apple | Multiple Products | 2024-01-23 | the row names macOS |
| CVE-2024-0519 | Google | Chromium V8 | 2024-01-17 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-41990 | Apple | Multiple Products | 2024-01-08 | the row names macOS |
| CVE-2023-7024 | Google | Chromium WebRTC | 2024-01-02 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-33107 | Qualcomm | Multiple Chipsets | 2023-12-05 | the row names Linux |
| CVE-2023-42916 | Apple | Multiple Products | 2023-12-04 | the row names macOS |
| CVE-2023-42917 | Apple | Multiple Products | 2023-12-04 | the row names macOS |
| CVE-2023-6345 | Google | Chromium Skia | 2023-11-30 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-5217 | Google | Chromium libvpx | 2023-10-02 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-41991 | Apple | Multiple Products | 2023-09-25 | the row names macOS |
| CVE-2023-41992 | Apple | Multiple Products | 2023-09-25 | the row names macOS |
| CVE-2023-41993 | Apple | Multiple Products | 2023-09-25 | the row names macOS |
| CVE-2023-4863 | Google | Chromium WebP | 2023-09-13 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-41064 | Apple | iOS, iPadOS, and macOS | 2023-09-11 | the row names macOS |
| CVE-2023-38606 | Apple | Multiple Products | 2023-07-26 | the row names macOS |
| CVE-2023-37450 | Apple | Multiple Products | 2023-07-13 | the row names macOS |
| CVE-2023-32434 | Apple | Multiple Products | 2023-06-23 | the row names macOS |
| CVE-2023-32435 | Apple | Multiple Products | 2023-06-23 | the row names macOS |
| CVE-2023-32439 | Apple | Multiple Products | 2023-06-23 | the row names macOS |
| CVE-2016-9079 | Mozilla | Firefox, Firefox ESR, and Thunderbird | 2023-06-22 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-3079 | Google | Chromium V8 | 2023-06-07 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-28204 | Apple | Multiple Products | 2023-05-22 | the row names macOS |
| CVE-2023-32373 | Apple | Multiple Products | 2023-05-22 | the row names macOS |
| CVE-2023-32409 | Apple | Multiple Products | 2023-05-22 | the row names macOS |
| CVE-2010-3904 | Linux | Kernel | 2023-05-12 | the row names Linux |
| CVE-2014-0196 | Linux | Kernel | 2023-05-12 | the row names Linux |
| CVE-2016-3427 | Oracle | Java SE and JRockit | 2023-05-12 | a runtime or system component that ships on macOS or Linux |
| CVE-2021-3560 | Red Hat | Polkit | 2023-05-12 | a runtime or system component that ships on macOS or Linux |
| CVE-2023-2136 | Google | Chromium Skia | 2023-04-21 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-8526 | Apple | macOS | 2023-04-17 | the row names macOS |
| CVE-2023-2033 | Google | Chromium V8 | 2023-04-17 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-28205 | Apple | Multiple Products | 2023-04-10 | the row names macOS |
| CVE-2023-28206 | Apple | iOS, iPadOS, and macOS | 2023-04-10 | the row names macOS |
| CVE-2021-30900 | Apple | iOS, iPadOS, and macOS | 2023-03-30 | the row names macOS |
| CVE-2022-3038 | Google | Chromium Network Service | 2023-03-30 | a browser or browser engine with macOS and Linux builds |
| CVE-2023-0266 | Linux | Kernel | 2023-03-30 | the row names Linux |
| CVE-2023-23529 | Apple | Multiple Products | 2023-02-14 | the row names macOS |
| CVE-2022-4262 | Google | Chromium V8 | 2022-12-05 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-4135 | Google | Chromium GPU | 2022-11-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-3723 | Google | Chromium V8 | 2022-10-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-3493 | Linux | Kernel | 2022-10-20 | the row names Linux |
| CVE-2013-2094 | Linux | Kernel | 2022-09-15 | the row names Linux |
| CVE-2013-2596 | Linux | Kernel | 2022-09-15 | the row names Linux |
| CVE-2013-6282 | Linux | Kernel | 2022-09-15 | the row names Linux |
| CVE-2022-32917 | Apple | iOS, iPadOS, and macOS | 2022-09-14 | the row names macOS |
| CVE-2020-9934 | Apple | iOS, iPadOS, and macOS | 2022-09-08 | the row names macOS |
| CVE-2022-3075 | Google | Chromium Mojo | 2022-09-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-28949 | PEAR | Archive_Tar | 2022-08-25 | the row names Linux |
| CVE-2020-36193 | PEAR | Archive_Tar | 2022-08-25 | the row names Linux |
| CVE-2021-31010 | Apple | iOS, macOS, watchOS | 2022-08-25 | the row names macOS |
| CVE-2022-2856 | Google | Chromium Intents | 2022-08-18 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-32893 | Apple | iOS and macOS | 2022-08-18 | the row names macOS |
| CVE-2022-32894 | Apple | iOS and macOS | 2022-08-18 | the row names macOS |
| CVE-2022-30333 | RARLAB | UnRAR | 2022-08-09 | the row names Linux |
| CVE-2018-4344 | Apple | Multiple Products | 2022-06-27 | the row names macOS |
| CVE-2019-8605 | Apple | Multiple Products | 2022-06-27 | the row names macOS |
| CVE-2020-3837 | Apple | Multiple Products | 2022-06-27 | the row names macOS |
| CVE-2020-9907 | Apple | Multiple Products | 2022-06-27 | an Apple product not limited to iPhone or iPad by its product name (Apple's "Multiple Products", Safari and WebKit ship on macOS) |
| CVE-2021-30533 | Google | Chromium PopupBlocker | 2022-06-27 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-4034 | Red Hat | Polkit | 2022-06-27 | a runtime or system component that ships on macOS or Linux |
| CVE-2016-1646 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2016-5198 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2017-5030 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2017-5070 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2018-17463 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2018-17480 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2018-6065 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-5825 | Google | Chromium V8 | 2022-06-08 | a browser or browser engine with macOS and Linux builds |
| CVE-2010-0840 | Oracle | Java Runtime Environment (JRE) | 2022-05-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2013-0422 | Oracle | Java Runtime Environment (JRE) | 2022-05-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2013-0431 | Oracle | Java Runtime Environment (JRE) | 2022-05-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2013-2423 | Oracle | Java Runtime Environment (JRE) | 2022-05-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2014-3153 | Linux | Kernel | 2022-05-25 | the row names Linux |
| CVE-2015-4495 | Mozilla | Firefox | 2022-05-25 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-11707 | Mozilla | Firefox and Thunderbird | 2022-05-23 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-11708 | Mozilla | Firefox and Thunderbird | 2022-05-23 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-13720 | Google | Chrome WebAudio | 2022-05-23 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-5786 | Google | Chrome Blink | 2022-05-23 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-7286 | Apple | Multiple Products | 2022-05-23 | the row names macOS |
| CVE-2021-30883 | Apple | Multiple Products | 2022-05-23 | the row names macOS |
| CVE-2014-0160 | OpenSSL | OpenSSL | 2022-05-04 | a runtime or system component that ships on macOS or Linux |
| CVE-2019-8506 | Apple | Multiple Products | 2022-05-04 | an Apple product not limited to iPhone or iPad by its product name (Apple's "Multiple Products", Safari and WebKit ship on macOS) |
| CVE-2021-1789 | Apple | Multiple Products | 2022-05-04 | an Apple product not limited to iPhone or iPad by its product name (Apple's "Multiple Products", Safari and WebKit ship on macOS) |
| CVE-2022-0847 | Linux | Kernel | 2022-04-25 | the row names Linux |
| CVE-2022-1364 | Google | Chromium V8 | 2022-04-15 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-22600 | Linux | Kernel | 2022-04-11 | the row names Linux |
| CVE-2021-3156 | Sudo | Sudo | 2022-04-06 | a runtime or system component that ships on macOS or Linux |
| CVE-2022-22674 | Apple | macOS | 2022-04-04 | the row names macOS |
| CVE-2022-22675 | Apple | macOS | 2022-04-04 | the row names macOS |
| CVE-2012-5076 | Oracle | Java SE | 2022-03-28 | a runtime or system component that ships on macOS or Linux |
| CVE-2013-1690 | Mozilla | Firefox and Thunderbird | 2022-03-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2013-2465 | Oracle | Java SE | 2022-03-28 | a runtime or system component that ships on macOS or Linux |
| CVE-2022-1096 | Google | Chromium V8 | 2022-03-28 | a browser or browser engine with macOS and Linux builds |
| CVE-2012-1823 | PHP | PHP | 2022-03-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2014-0130 | Rails | Ruby on Rails | 2022-03-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2016-0752 | Rails | Ruby on Rails | 2022-03-25 | a runtime or system component that ships on macOS or Linux |
| CVE-2022-26485 | Mozilla | Firefox | 2022-03-07 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-26486 | Mozilla | Firefox | 2022-03-07 | a browser or browser engine with macOS and Linux builds |
| CVE-2011-3544 | Oracle | Java SE JDK and JRE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2012-0507 | Oracle | Java SE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2012-1723 | Oracle | Java SE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2012-4681 | Oracle | Java SE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2013-1675 | Mozilla | Firefox | 2022-03-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2015-2590 | Oracle | Java SE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2015-4902 | Oracle | Java SE | 2022-03-03 | a runtime or system component that ships on macOS or Linux |
| CVE-2016-5195 | Linux | Kernel | 2022-03-03 | the row names Linux |
| CVE-2016-7855 | Adobe | Flash Player | 2022-03-03 | the row names Linux |
| CVE-2022-0609 | Google | Chromium Animation | 2022-02-15 | a browser or browser engine with macOS and Linux builds |
| CVE-2022-22620 | Apple | iOS, iPadOS, and macOS | 2022-02-11 | the row names macOS |
| CVE-2014-4404 | Apple | OS X | 2022-02-10 | the row names macOS |
| CVE-2015-1130 | Apple | OS X | 2022-02-10 | the row names macOS |
| CVE-2014-6271 | GNU | Bourne-Again Shell (Bash) | 2022-01-28 | a runtime or system component that ships on macOS or Linux |
| CVE-2014-7169 | GNU | Bourne-Again Shell (Bash) | 2022-01-28 | a runtime or system component that ships on macOS or Linux |
| CVE-2022-22587 | Apple | iOS and macOS | 2022-01-28 | the row names macOS |
| CVE-2021-21315 | Npm package | System Information Library for Node.JS | 2022-01-18 | a runtime or system component that ships on macOS or Linux |
| CVE-2020-6572 | Google | Chrome Media | 2022-01-10 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-4102 | Google | Chromium V8 | 2021-12-15 | a browser or browser engine with macOS and Linux builds |
| CVE-2010-1871 | Red Hat | JBoss Seam 2 | 2021-12-10 | the row names Linux |
| CVE-2019-13272 | Linux | Kernel | 2021-12-10 | the row names Linux |
| CVE-2019-17026 | Mozilla | Firefox and Thunderbird | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2019-6223 | Apple | iOS and macOS | 2021-11-03 | the row names macOS |
| CVE-2020-15999 | Google | Chrome FreeType | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-16009 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-16013 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-16017 | Google | Chrome | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-27930 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2020-27932 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2020-27950 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2020-6418 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-6819 | Mozilla | Firefox and Thunderbird | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-6820 | Mozilla | Firefox and Thunderbird | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2020-9859 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-1782 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-1870 | Apple | iOS, iPadOS, and macOS | 2021-11-03 | the row names macOS |
| CVE-2021-1871 | Apple | iOS, iPadOS, and macOS | 2021-11-03 | the row names macOS |
| CVE-2021-21148 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-21166 | Google | Chromium | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-21193 | Google | Chromium Blink | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-21206 | Google | Chromium Blink | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-21220 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-21224 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30551 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30554 | Google | Chromium WebGL | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30563 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30632 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30633 | Google | Chromium Indexed DB API | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-30657 | Apple | macOS | 2021-11-03 | the row names macOS |
| CVE-2021-30661 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-30663 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-30665 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-30713 | Apple | macOS | 2021-11-03 | the row names macOS |
| CVE-2021-30807 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-30858 | Apple | iOS, iPadOS, and macOS | 2021-11-03 | the row names macOS |
| CVE-2021-30860 | Apple | Multiple Products | 2021-11-03 | the row names macOS |
| CVE-2021-30869 | Apple | iOS, iPadOS, and macOS | 2021-11-03 | the row names macOS |
| CVE-2021-37973 | Google | Chromium Portals | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-37975 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-37976 | Google | Chromium | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-38000 | Google | Chromium Intents | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
| CVE-2021-38003 | Google | Chromium V8 | 2021-11-03 | a browser or browser engine with macOS and Linux builds |
