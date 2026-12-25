"""
test_fota_bootloader.py - Automated pytest verification suite for iot-secure-fota-bootloader-c.
Covers binary audits (zero-heap, zero external crypto libs), NIST SHA-256 vectors,
RFC 8032 Ed25519 vectors, Python <-> C99 cryptographic parity, NOR flash 1->0 physics,
torn-write and metadata power-cut recovery, forged/corrupted/rollback rejection,
watchdog trial auto-rollback, and deterministic 500-campaign benchmark verification.

Author: Aasutosh Verma (MIT License)
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "python"))

import ed25519_ref
from c_bridge import (
    IOT_ERR_BAD_CRC,
    IOT_ERR_BAD_HASH,
    IOT_ERR_BAD_SIG,
    IOT_ERR_FLASH_PROGRAM,
    IOT_ERR_POWER_LOSS,
    IOT_ERR_ROLLBACK,
    IOT_IMG_FLAG_SIM_CRASH,
    IOT_IMG_HEADER_SIZE,
    IOT_OK,
    IOT_SLOT_A,
    IOT_SLOT_B,
    IotBootCtx,
    IotBootResult,
    IotFlashAB,
    IotOtaRx,
    SO_PATH,
    build_signed_image_c,
    load_lib,
)

# Deterministic synthetic test-bench seeds (NOT production keys)
ROOT_SEED = hashlib.sha256(b"pytest-synthetic-root-seed-v1").digest()
ATTACKER_SEED = hashlib.sha256(b"pytest-synthetic-attacker-seed-v1").digest()


@pytest.fixture(scope="module")
def lib() -> ctypes.CDLL:
    assert SO_PATH.exists(), f"Shared library missing: {SO_PATH}"
    return load_lib()


@pytest.fixture(scope="module")
def root_pk(lib: ctypes.CDLL) -> bytes:
    buf = (ctypes.c_uint8 * 32)()
    lib.iot_ed25519_public_key(buf, ROOT_SEED)
    return bytes(buf)


@pytest.fixture(scope="module")
def attacker_pk(lib: ctypes.CDLL) -> bytes:
    buf = (ctypes.c_uint8 * 32)()
    lib.iot_ed25519_public_key(buf, ATTACKER_SEED)
    return bytes(buf)


def _stream_all(lib: ctypes.CDLL, rx: IotOtaRx, boot: IotBootCtx, img: bytes, chunk_sz: int = 512) -> int:
    rc = lib.iot_ota_rx_begin(ctypes.byref(rx), ctypes.byref(boot), len(img))
    if rc != IOT_OK:
        return int(rc)
    seq, off = 0, 0
    while off < len(img):
        n = min(chunk_sz, len(img) - off)
        chunk = img[off : off + n]
        crc = lib.iot_crc32(chunk, n)
        rc = lib.iot_ota_rx_write_chunk(ctypes.byref(rx), seq, chunk, n, crc)
        if rc != IOT_OK:
            return int(rc)
        off += n
        seq += 1
    return int(lib.iot_ota_rx_finalize(ctypes.byref(rx)))


# 1. Binary & toolchain audits
def test_shared_library_loads(lib: ctypes.CDLL) -> None:
    assert lib.iot_boot_sizeof_header() == 128
    assert lib.iot_boot_sizeof_ctx() > 0
    assert lib.iot_ota_rx_sizeof() > 0


def test_zero_heap_symbols() -> None:
    objs = list((REPO_ROOT / "c_core").glob("*.o"))
    out = subprocess.check_output(["nm", "-u", str(SO_PATH), *[str(o) for o in objs]], text=True)
    for line in out.splitlines():
        sym = line.strip().split()[-1] if line.strip() else ""
        assert sym not in {"malloc", "calloc", "realloc", "free"}, f"Heap symbol found: {sym}"


def test_zero_external_crypto_or_math_deps() -> None:
    out = subprocess.check_output(["ldd", str(SO_PATH)], text=True)
    lower = out.lower()
    for forbidden in ("libm.so", "libcrypto", "libssl", "libsodium"):
        assert forbidden not in lower, f"Unexpected external dependency: {forbidden}"


def test_native_c99_test_binary_passes() -> None:
    bin_path = REPO_ROOT / "c_core" / "test_c_core"
    assert bin_path.exists()
    res = subprocess.run([str(bin_path)], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "0 failed" in res.stdout


# 2. Cryptographic known-answer tests & Python <-> C99 parity
@pytest.mark.parametrize(
    "msg,expected_hex",
    [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ],
)
def test_nist_sha256_vectors(lib: ctypes.CDLL, msg: bytes, expected_hex: str) -> None:
    out = (ctypes.c_uint8 * 32)()
    lib.iot_sha256(msg, len(msg), out)
    assert bytes(out).hex() == expected_hex


@pytest.mark.parametrize(
    "seed_hex,pk_hex,msg_hex,sig_hex",
    [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ],
)
def test_rfc8032_ed25519_vectors(lib: ctypes.CDLL, seed_hex: str, pk_hex: str, msg_hex: str, sig_hex: str) -> None:
    seed = bytes.fromhex(seed_hex)
    exp_pk = bytes.fromhex(pk_hex)
    msg = bytes.fromhex(msg_hex)
    exp_sig = bytes.fromhex(sig_hex)

    # Pure-Python reference check
    assert ed25519_ref.public_key_from_seed(seed) == exp_pk
    assert ed25519_ref.sign(msg, seed, exp_pk) == exp_sig
    assert ed25519_ref.verify(exp_sig, msg, exp_pk)

    # Compiled C99 check
    c_pk = (ctypes.c_uint8 * 32)()
    c_sig = (ctypes.c_uint8 * 64)()
    lib.iot_ed25519_public_key(c_pk, seed)
    assert bytes(c_pk) == exp_pk
    lib.iot_ed25519_sign(c_sig, msg, len(msg), seed, exp_pk)
    assert bytes(c_sig) == exp_sig
    assert lib.iot_ed25519_verify(exp_sig, msg, len(msg), exp_pk) == 0


def test_python_signed_message_verified_by_c99(lib: ctypes.CDLL, root_pk: bytes) -> None:
    py_pk = ed25519_ref.public_key_from_seed(ROOT_SEED)
    assert py_pk == root_pk
    msg = b"FOTA-header-transcript-cross-check-2026"
    py_sig = ed25519_ref.sign(msg, ROOT_SEED, py_pk)
    assert lib.iot_ed25519_verify(py_sig, msg, len(msg), root_pk) == 0
    # 1-bit tamper must fail in C99
    tampered = bytearray(py_sig)
    tampered[10] ^= 0x04
    assert lib.iot_ed25519_verify(bytes(tampered), msg, len(msg), root_pk) != 0


def test_ed25519_rejects_non_canonical_s(lib: ctypes.CDLL, root_pk: bytes) -> None:
    msg = b"canonical-s-check"
    sig = bytearray(ed25519_ref.sign(msg, ROOT_SEED, root_pk))
    # Replace S with L (non-canonical per RFC 8032)
    sig[32:] = ed25519_ref.L.to_bytes(32, "little")
    assert lib.iot_ed25519_verify(bytes(sig), msg, len(msg), root_pk) != 0


# 3. NOR flash physics & OTP anti-rollback
def test_nor_flash_one_to_zero_physics(lib: ctypes.CDLL) -> None:
    flash = IotFlashAB()
    lib.iot_flash_init(ctypes.byref(flash))
    # Writing 0xF0 into 0xFF succeeds; writing 0xFF back without erase fails
    b1 = (ctypes.c_uint8 * 2)(0xF0, 0xAA)
    b2 = (ctypes.c_uint8 * 2)(0xFF, 0xFF)
    lib.iot_flash_write_slot.argtypes = [
        ctypes.POINTER(IotFlashAB), ctypes.c_uint8, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.iot_flash_write_slot.restype = ctypes.c_int32
    written = ctypes.c_size_t(0)
    assert lib.iot_flash_write_slot(ctypes.byref(flash), IOT_SLOT_A, 0, b1, 2, ctypes.byref(written)) == IOT_OK
    assert lib.iot_flash_write_slot(ctypes.byref(flash), IOT_SLOT_A, 0, b2, 2, ctypes.byref(written)) == IOT_ERR_FLASH_PROGRAM


def test_otp_monotonic_counter_cannot_decrease(lib: ctypes.CDLL) -> None:
    flash = IotFlashAB()
    lib.iot_flash_init(ctypes.byref(flash))
    assert lib.iot_flash_otp_advance(ctypes.byref(flash), 5) == IOT_OK
    assert lib.iot_flash_otp_get(ctypes.byref(flash)) == 5
    assert lib.iot_flash_otp_advance(ctypes.byref(flash), 4) == IOT_ERR_ROLLBACK
    assert lib.iot_flash_otp_get(ctypes.byref(flash)) == 5


# 4. End-to-end bootloader & OTA fault/attack tests
def _setup_v2_device(lib: ctypes.CDLL, root_pk: bytes):
    flash = IotFlashAB()
    boot = IotBootCtx()
    rx = IotOtaRx()
    res = IotBootResult()
    lib.iot_flash_init(ctypes.byref(flash))
    assert lib.iot_boot_init(ctypes.byref(boot), ctypes.byref(flash), root_pk) == IOT_OK
    img_v1 = build_signed_image_c(lib, 0x00010000, 1, b"\x11" * 2048, ROOT_SEED, root_pk)
    img_v2 = build_signed_image_c(lib, 0x00020000, 2, b"\x22" * 2048, ROOT_SEED, root_pk)
    assert lib.iot_boot_provision_factory(ctypes.byref(boot), img_v1, len(img_v1)) == IOT_OK
    assert _stream_all(lib, rx, boot, img_v2) == IOT_OK
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert lib.iot_boot_confirm(ctypes.byref(boot)) == IOT_OK
    return flash, boot, rx, res, img_v1, img_v2


def test_clean_upgrade_and_otp_advance(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_v3 = build_signed_image_c(lib, 0x00030000, 3, b"\x33" * 2048, ROOT_SEED, root_pk)
    assert _stream_all(lib, rx, boot, img_v3) == IOT_OK
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.booted_slot == IOT_SLOT_A and res.is_trial == 1 and res.fw_version == 0x00030000
    assert lib.iot_boot_confirm(ctypes.byref(boot)) == IOT_OK
    assert lib.iot_flash_otp_get(ctypes.byref(flash)) == 3


def test_mid_flash_torn_write_preserves_confirmed_slot(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_v3 = build_signed_image_c(lib, 0x00030000, 3, b"\x33" * 2048, ROOT_SEED, root_pk)
    lib.iot_flash_arm_power_cut(ctypes.byref(flash), 900)
    assert _stream_all(lib, rx, boot, img_v3) == IOT_ERR_POWER_LOSS
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.booted_slot == IOT_SLOT_B and res.fw_version == 0x00020000


def test_corrupted_payload_rejected_by_sha256(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_v3 = bytearray(build_signed_image_c(lib, 0x00030000, 3, b"\x33" * 2048, ROOT_SEED, root_pk))
    img_v3[IOT_IMG_HEADER_SIZE + 100] ^= 0x01
    assert _stream_all(lib, rx, boot, bytes(img_v3)) == IOT_ERR_BAD_HASH
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.fw_version == 0x00020000


def test_forged_attacker_image_rejected_by_ed25519(lib: ctypes.CDLL, root_pk: bytes, attacker_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_forged = build_signed_image_c(lib, 0x00090000, 9, b"\x99" * 2048, ATTACKER_SEED, attacker_pk)
    assert _stream_all(lib, rx, boot, img_forged) == IOT_ERR_BAD_SIG
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.fw_version == 0x00020000


def test_signed_rollback_rejected_by_otp(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, img_v1, _ = _setup_v2_device(lib, root_pk)
    assert _stream_all(lib, rx, boot, img_v1) == IOT_ERR_ROLLBACK
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.fw_version == 0x00020000


def test_watchdog_trial_auto_rollback_on_crashing_fw(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_crash = build_signed_image_c(
        lib, 0x00030100, 3, b"\x44" * 2048, ROOT_SEED, root_pk, flags=IOT_IMG_FLAG_SIM_CRASH
    )
    assert _stream_all(lib, rx, boot, img_crash) == IOT_OK
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.is_trial == 1 and (res.flags & IOT_IMG_FLAG_SIM_CRASH)
    # Watchdog resets before iot_boot_confirm() -> auto-rollback to Slot B v2.0
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert res.rolled_back == 1 and res.booted_slot == IOT_SLOT_B and res.fw_version == 0x00020000
    assert lib.iot_flash_otp_get(ctypes.byref(flash)) == 2


def test_resumed_chunked_ota_and_dual_bank_meta_power_cut(lib: ctypes.CDLL, root_pk: bytes) -> None:
    flash, boot, rx, res, _, _ = _setup_v2_device(lib, root_pk)
    img_v3 = build_signed_image_c(lib, 0x00030000, 3, b"\x55" * 2048, ROOT_SEED, root_pk)
    assert lib.iot_ota_rx_begin(ctypes.byref(rx), ctypes.byref(boot), len(img_v3)) == IOT_OK
    # Send first 2 chunks, reject a bad CRC chunk, retransmit chunk 1 idempotently, finish rest
    for seq in range(2):
        ch = img_v3[seq * 512 : (seq + 1) * 512]
        assert lib.iot_ota_rx_write_chunk(ctypes.byref(rx), seq, ch, len(ch), lib.iot_crc32(ch, len(ch))) == IOT_OK
    bad_ch = img_v3[1024:1536]
    assert lib.iot_ota_rx_write_chunk(ctypes.byref(rx), 2, bad_ch, len(bad_ch), 0x12345678) == IOT_ERR_BAD_CRC
    assert lib.iot_ota_rx_resume_offset(ctypes.byref(rx)) == 1024
    # Duplicate chunk 1
    dup = img_v3[512:1024]
    assert lib.iot_ota_rx_write_chunk(ctypes.byref(rx), 1, dup, len(dup), lib.iot_crc32(dup, len(dup))) == IOT_OK
    # Remaining chunks
    off, seq = 1024, 2
    while off < len(img_v3):
        n = min(512, len(img_v3) - off)
        ch = img_v3[off : off + n]
        assert lib.iot_ota_rx_write_chunk(ctypes.byref(rx), seq, ch, n, lib.iot_crc32(ch, n)) == IOT_OK
        off += n
        seq += 1
    # Power cut mid-metadata commit -> dual-bank survives -> retry finalize succeeds
    lib.iot_flash_arm_power_cut(ctypes.byref(flash), 16)
    assert lib.iot_ota_rx_finalize(ctypes.byref(rx)) == IOT_ERR_POWER_LOSS
    assert lib.iot_ota_rx_finalize(ctypes.byref(rx)) == IOT_OK
    assert lib.iot_boot_select_and_boot(ctypes.byref(boot), ctypes.byref(res)) == IOT_OK
    assert lib.iot_boot_confirm(ctypes.byref(boot)) == IOT_OK
    assert res.fw_version == 0x00030000


# 5. Benchmark artifact & deterministic result checks
def test_benchmark_summary_metrics_and_artifacts() -> None:
    summary_path = REPO_ROOT / "outputs" / "benchmark_summary.json"
    assert summary_path.exists()
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    assert data["seed"] == 42
    assert data["total_campaigns"] == 500
    ours = data["architectures"]["secure_c99_dual_slot"]
    assert ours["overall_safe_count"] == 500
    assert ours["bricked_count"] == 0
    assert ours["attack_block_count"] == 120
    assert ours["auto_rollback_count"] == 60
    assert data["c99_footprint"]["heap_symbols_count"] == 0

    for fname in (
        "fig1_fota_campaign_matrix.png",
        "fig2_dual_slot_lifecycle_timeline.png",
        "fig3_crypto_footprint_and_latency.png",
        "iot_secure_fota_demo.mp4",
    ):
        p = REPO_ROOT / "outputs" / fname
        assert p.exists() and p.stat().st_size > 10_000, f"Missing or tiny artifact: {p}"
