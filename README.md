# Secure Dual-Slot FOTA & Anti-Rollback Bootloader in Strict C99

**Author:** Aasutosh Verma  
**License:** MIT  

A heap-free, strict C99 dual-slot A/B firmware-over-the-air (FOTA) bootloader with pure-C99 FIPS 180-4 SHA-256, RFC 8032 Ed25519 signature verification, write-once OTP/eFuse anti-rollback protection, dual-bank atomic metadata storage, and watchdog-backed trial auto-rollback.

---

## Engineering Summary (STAR)

- **Situation:** Field-deployed IoT devices often receive firmware updates over unstable wireless links and unreliable power rails. A single-slot updater bricks the device if power drops halfway through flashing, while a basic CRC-only dual-slot bootloader still executes forged attacker firmware, allows signed downgrades to older vulnerable versions, and gets stuck in a boot loop if a valid new build crashes at startup.
- **Task:** Build a self-contained, zero-heap C99 secure bootloader and resumable OTA receiver with no external cryptographic libraries, and test it head-to-head against naive single-slot and CRC-only dual-slot baselines across 500 deterministic fault and attack campaigns.
- **Action:** Implemented seven strict C99 modules (`iot_crc32`, `iot_sha256`, `iot_sha512`, `iot_ed25519`, `iot_flash_ab`, `iot_boot`, and `iot_ota_rx`) compiled with `gcc -O3 -Wall -Wextra -Werror -std=c99`, verified them against official NIST SHA-256 and RFC 8032 Ed25519 known-answer vectors, and ran 500 fault-injection and attack campaigns directly through the compiled shared library.
- **Result:** The heap-free C99 bootloader achieved **500 / 500 (100.0%)** safe outcomes, **0 / 500** bricked devices, **120 / 120 (100.0%)** cryptographic and rollback attacks blocked, and **60 / 60 (100.0%)** automatic watchdog rollbacks, while fitting in **27.93 KiB** (`28,596 B`) of `.text` code with **0** heap symbols and **120 B** of control-struct RAM.

---

## 500-Campaign Fault & Attack Benchmark (`seed=42`)

All three architectures ran the same 500 deterministic OTA campaigns spanning 7 field fault and security categories:

| Architecture | Overall Safe (500) | Zero-Brick Survival (500) | Attacks Blocked (120) | Watchdog Auto-Rollback (60) |
| --- | ---: | ---: | ---: | ---: |
| Single-Slot In-Place Updater (Naive) | 100 / 500 (20.0%) | 220 / 500 (44.0%) | 0 / 120 (0.0%) | 0 / 60 (0.0%) |
| Dual-Slot CRC-Only Bootloader | 320 / 500 (64.0%) | 440 / 500 (88.0%) | 0 / 120 (0.0%) | 0 / 60 (0.0%) |
| **Heap-Free C99 Secure Dual-Slot (Ours)** | **500 / 500 (100.0%)** | **500 / 500 (100.0%)** | **120 / 120 (100.0%)** | **60 / 60 (100.0%)** |

### Per-Category Safe Outcome Breakdown

| Campaign Category | Count | Single-Slot Naive | Dual-Slot CRC-Only | C99 Secure Dual-Slot |
| --- | ---: | ---: | ---: | ---: |
| Clean Upgrade | 100 | 100 / 100 (100%) | 100 / 100 (100%) | **100 / 100 (100%)** |
| Mid-Flash Power Loss (Torn Write) | 100 | 0 / 100 (0%) | 100 / 100 (100%) | **100 / 100 (100%)** |
| Corrupted Payload (Bit/Byte Flips) | 60 | 0 / 60 (0%) | 60 / 60 (100%) | **60 / 60 (100%)** |
| Forged Attacker Firmware | 60 | 0 / 60 (0%) | 0 / 60 (0%) | **60 / 60 (100%)** |
| Signed Rollback Attack (Replay v1.0) | 60 | 0 / 60 (0%) | 0 / 60 (0%) | **60 / 60 (100%)** |
| Crashing New Firmware (Pre-Confirm Hang) | 60 | 0 / 60 (0%) | 0 / 60 (0%) | **60 / 60 (100%)** |
| Resumed Chunked OTA + Metadata Power Cut | 60 | 0 / 60 (0%) | 60 / 60 (100%) | **60 / 60 (100%)** |

![500-Campaign FOTA Benchmark Matrix](outputs/fig1_fota_campaign_matrix.png)

---

## How the Bootloader Works (PEEL Explanations)

### 1. Dual-Slot A/B Flash & Dual-Bank Atomic Metadata
- **Point:** Keeping two independent 64 KiB firmware slots (`SLOT_A` and `SLOT_B`) plus two 4 KiB metadata banks (`META_0` and `META_1`) prevents power loss from bricking a device during either payload flashing or state commits.
- **Evidence:** In the 100 mid-flash power-loss campaigns and 60 metadata-cut campaigns, the C99 bootloader survived **160 / 160 (100.0%)** power cuts without losing a bootable image, while the single-slot updater bricked **160 / 160**.
- **Explain:** **NOR flash** memory can only clear bits from `1` to `0` during a write; turning a `0` back to `1` requires erasing an entire 4 KiB sector. If power drops mid-write, the slot contains a **torn write** (half new bytes, half `0xFF`). Because `iot_ota_rx` only ever erases and writes the *inactive* slot, the currently `CONFIRMED` slot is never modified. Similarly, `iot_flash_commit_meta` writes each new metadata record (protected by a monotonic sequence number and an IEEE 802.3 **CRC32** checksum) into the older metadata bank, so a power cut mid-commit leaves the previous valid metadata bank intact.
- **Link:** This guarantees that every reset finds a verified bootable image and a valid state record, eliminating field bricking.

### 2. SHA-256 Integrity + Ed25519 Authenticity + OTP Anti-Rollback
- **Point:** Every candidate firmware image must pass three independent security gates before the bootloader stages it as `PENDING_TEST`: payload integrity, cryptographic authenticity, and monotonic version freshness.
- **Evidence:** Across 120 adversarial campaigns (60 forged attacker binaries and 60 legitimately signed older `v1.0` replays), the C99 bootloader blocked **120 / 120 (100.0%)**, whereas the CRC-only dual-slot bootloader blocked **0 / 120**.
- **Explain:** Each image starts with a 128-byte signed header containing a **SHA-256** digest of the payload (detecting any 1-bit corruption or tampering), a 64-byte **Ed25519** digital signature over the 56-byte header prefix verified against a pinned root public key using constant-time byte comparison (`iot_ct_memcmp`), and a 32-bit `security_counter`. Even if an attacker replays an authentic older firmware image signed by the vendor, the bootloader compares `security_counter` against a monotonic **OTP / eFuse** (One-Time Programmable) floor that only increments upon confirmation and cannot be lowered by flash erases or resets.
- **Link:** Combining SHA-256, Ed25519, and OTP anti-rollback closes both unauthorized code execution and known-vulnerability downgrade attacks.

### 3. Watchdog-Backed Trial Boot & Automatic Rollback
- **Point:** A valid signature proves who built an image, not that it will boot cleanly on every unit in the field; trial booting with automatic rollback prevents faulty releases from stranding devices.
- **Evidence:** In all **60 / 60 (100.0%)** crashing-firmware campaigns, the bootloader automatically rolled back to the previous `CONFIRMED` slot on the next reset and kept the OTP counter unchanged.
- **Explain:** When a verified image is staged as `PENDING_TEST`, it receives a trial budget of `trial_boots_left = 1`. Before jumping to the new image, `iot_boot_select_and_boot` decrements that counter to `0` and commits metadata atomically. If the new firmware hangs or crashes before passing its self-test and calling `iot_boot_confirm()`, the hardware **watchdog timer** resets the microcontroller. On the next boot, the bootloader sees `PENDING_TEST` with `trial_boots_left == 0`, marks the faulty slot `INVALID`, and boots the intact `CONFIRMED` slot. Only after `iot_boot_confirm()` succeeds does the OTP anti-rollback counter advance.
- **Link:** Separating trial execution from final confirmation lets devices recover automatically from bad releases without physical intervention.

![Dual-Slot State-Transition Lifecycle](outputs/fig2_dual_slot_lifecycle_timeline.png)

---

## C99 Footprint, Zero-Heap Audit & Live Verification Latency

Compiled with `gcc -O3 -Wall -Wextra -Werror -std=c99 -fPIC` (0 warnings, 0 heap symbols via `nm -u`, 0 external math/crypto libraries via `ldd`):

| Module | `.text` (Flash Code) | `.data` | `.bss` | Role |
| --- | ---: | ---: | ---: | --- |
| `iot_ed25519.o` | 16,609 B | 0 B | 0 B | Pure C99 RFC 8032 Ed25519 verify & sign |
| `iot_boot.o` | 3,230 B | 0 B | 0 B | Dual-slot FSM, header decode, trial rollback |
| `iot_sha512.o` | 2,941 B | 0 B | 0 B | Pure C99 FIPS 180-4 SHA-512 (for Ed25519) |
| `iot_flash_ab.o` | 2,270 B | 0 B | 0 B | Dual-slot NOR physics, dual-bank meta, OTP |
| `iot_sha256.o` | 1,943 B | 0 B | 0 B | Pure C99 FIPS 180-4 SHA-256 |
| `iot_ota_rx.o` | 1,334 B | 0 B | 0 B | Resumable chunked OTA receiver |
| `iot_crc32.o` | 269 B | 0 B | 0 B | IEEE 802.3 CRC32 (nibble lookup table) |
| **Total** | **28,596 B (27.93 KiB)** | **0 B** | **0 B** | **0 heap symbols (`malloc`/`calloc`/`realloc`/`free`)** |

- **Static Control RAM:** `iot_boot_ctx_t` = **88 B**, `iot_ota_rx_t` = **32 B** (**120 B** total control state; `iot_boot_meta_t` = 44 B, `iot_image_header_t` = 128 B).
- **Live C99 Verification Latency (32 KiB payload, `n = 1,000` calls, host x86_64):**
  - `SHA-256 (32 KiB)`: **127.69 us** p50 | **130.71 us** mean | **175.42 us** p99
  - `Ed25519 Verify`: **2,498.23 us** p50 | **2,523.67 us** mean | **2,937.95 us** p99
  - `Full Slot Verify (CRC32 + OTP + SHA-256 + Ed25519)`: **2,626.19 us** p50 | **2,653.59 us** mean | **3,098.74 us** p99

![C99 Footprint and Verification Latency](outputs/fig3_crypto_footprint_and_latency.png)

---

## Demo Video

A 720p split-screen walkthrough comparing the single-slot naive updater against the heap-free C99 secure dual-slot bootloader across all four critical failure and attack scenarios is saved at [`outputs/iot_secure_fota_demo.mp4`](outputs/iot_secure_fota_demo.mp4).

---

## Quickstart

### Build and Run Native C99 Tests + Footprint & Zero-Heap Audit

```bash
make all test audit
```

Or directly with `gcc` if `make` is not installed:

```bash
for m in iot_crc32 iot_sha256 iot_sha512 iot_ed25519 iot_flash_ab iot_boot iot_ota_rx; do
  gcc -O3 -Wall -Wextra -Werror -std=c99 -fPIC -I c_core/include -c c_core/${m}.c -o c_core/${m}.o
done
gcc -shared c_core/*.o -o c_core/libiot_fota_boot.so
gcc -O3 -Wall -Wextra -Werror -std=c99 -I c_core/include c_core/*.o c_core/tests/test_c_core.c -o c_core/test_c_core
./c_core/test_c_core
```

### Run the 500-Campaign Benchmark, Visuals, and Pytest Suite

```bash
python3 python/run_benchmark.py
python3 python/generate_visuals.py
pytest -v
```

---

## Repository Structure

```text
iot-secure-fota-bootloader-c/
├── Makefile
├── LICENSE
├── requirements.txt
├── c_core/
│   ├── include/          # Public C99 headers (iot_common, crc32, sha256, sha512, ed25519, flash_ab, boot, ota_rx)
│   ├── *.c               # Strict C99 zero-heap implementations
│   └── tests/
│       └── test_c_core.c # 84 native C99 assertions (NIST SHA-256 + RFC 8032 Ed25519 + FOTA FSM)
├── python/
│   ├── ed25519_ref.py    # Pure-Python RFC 8032 Ed25519 reference for independent cross-verification
│   ├── c_bridge.py       # ctypes bindings to libiot_fota_boot.so
│   ├── run_benchmark.py  # 500-campaign fault/attack benchmark + 1,000-call latency measurement
│   └── generate_visuals.py
├── tests/
│   └── test_fota_bootloader.py
└── outputs/
    ├── benchmark_summary.json
    ├── fig1_fota_campaign_matrix.png
    ├── fig2_dual_slot_lifecycle_timeline.png
    ├── fig3_crypto_footprint_and_latency.png
    └── iot_secure_fota_demo.mp4
```

---

## Limits and Scope Notes

1. **Host CPU Timing vs. Microcontroller Timing:** The verification latencies above (`~2.63 ms` p50 for full 32 KiB SHA-256 + Ed25519 verification) were measured on a Linux x86_64 host CPU. On a 160–240 MHz Cortex-M4 or ESP32 microcontroller without hardware ECC acceleration, pure-C99 Ed25519 verification typically takes tens of milliseconds, which is still negligible during a firmware boot or OTA commit.
2. **Simulated NOR Flash and OTP eFuses:** `iot_flash_ab.c` faithfully models 4 KiB sector erases, `1 -> 0` bit programming physics, arbitrary byte-offset power cuts, and monotonic OTP counters in RAM for deterministic CI testing. Deploying on physical silicon requires binding the flash read/write/erase and eFuse read/burn calls to the target MCU HAL (such as ESP-IDF `esp_partition` / `esp_efuse` or STM32 HAL flash drivers) and configuring a real hardware watchdog peripheral.
3. **Synthetic Test-Bench Keys:** All Ed25519 seeds used in unit tests and benchmarks are deterministic synthetic test-bench values generated for reproducibility and must never be used to sign production firmware.
