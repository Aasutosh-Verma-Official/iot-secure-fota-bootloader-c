"""
c_bridge.py - ctypes bindings for c_core/libiot_fota_boot.so.
Author: Aasutosh Verma (MIT License)
"""
from __future__ import annotations

import ctypes
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SO_PATH = REPO_ROOT / "c_core" / "libiot_fota_boot.so"

# Status codes matching iot_common.h
IOT_OK                =  0
IOT_ERR_ARG           = -1
IOT_ERR_BOUNDS        = -2
IOT_ERR_FLASH_PROGRAM = -3
IOT_ERR_POWER_LOSS    = -4
IOT_ERR_BAD_MAGIC     = -5
IOT_ERR_BAD_CRC       = -6
IOT_ERR_BAD_HASH      = -7
IOT_ERR_BAD_SIG       = -8
IOT_ERR_ROLLBACK      = -9
IOT_ERR_NO_BOOTABLE   = -10
IOT_ERR_BAD_STATE     = -11
IOT_ERR_BAD_SEQ       = -12

# Slot states matching iot_flash_ab.h
IOT_SLOT_EMPTY        = 0
IOT_SLOT_DOWNLOADING  = 1
IOT_SLOT_PENDING_TEST = 2
IOT_SLOT_CONFIRMED    = 3
IOT_SLOT_INVALID      = 4

IOT_SECTOR_SIZE       = 4096
IOT_SLOT_SECTORS      = 16
IOT_SLOT_SIZE         = 65536
IOT_NUM_SLOTS         = 2
IOT_SLOT_A            = 0
IOT_SLOT_B            = 1
IOT_META_BANKS        = 2
IOT_IMG_HEADER_SIZE   = 128
IOT_IMG_SIGNED_PREFIX = 56
IOT_IMG_FLAG_SIM_CRASH = 0x0001


class IotBootMeta(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("seq", ctypes.c_uint32),
        ("active_slot", ctypes.c_uint8),
        ("confirmed_slot", ctypes.c_uint8),
        ("slot_state", ctypes.c_uint8 * 2),
        ("trial_boots_left", ctypes.c_uint8 * 2),
        ("reserved", ctypes.c_uint8 * 2),
        ("slot_fw_version", ctypes.c_uint32 * 2),
        ("slot_sec_counter", ctypes.c_uint32 * 2),
        ("total_boots", ctypes.c_uint32),
        ("total_rollbacks", ctypes.c_uint32),
        ("crc32", ctypes.c_uint32),
    ]


class IotFlashAB(ctypes.Structure):
    _fields_ = [
        ("slot_mem", (ctypes.c_uint8 * IOT_SLOT_SIZE) * IOT_NUM_SLOTS),
        ("meta_mem", (ctypes.c_uint8 * IOT_SECTOR_SIZE) * IOT_META_BANKS),
        ("slot_erase_count", (ctypes.c_uint32 * IOT_SLOT_SECTORS) * IOT_NUM_SLOTS),
        ("meta_erase_count", ctypes.c_uint32 * IOT_META_BANKS),
        ("otp_min_sec_counter", ctypes.c_uint32),
        ("fault_countdown_bytes", ctypes.c_int32),
        ("power_loss_events", ctypes.c_uint32),
    ]


class IotImageHeader(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("header_version", ctypes.c_uint16),
        ("flags", ctypes.c_uint16),
        ("fw_version", ctypes.c_uint32),
        ("security_counter", ctypes.c_uint32),
        ("payload_size", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("sha256", ctypes.c_uint8 * 32),
        ("ed25519_sig", ctypes.c_uint8 * 64),
        ("header_crc32", ctypes.c_uint32),
        ("pad", ctypes.c_uint32),
    ]


class IotBootResult(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int32),
        ("booted_slot", ctypes.c_uint8),
        ("is_trial", ctypes.c_uint8),
        ("rolled_back", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("fw_version", ctypes.c_uint32),
        ("security_counter", ctypes.c_uint32),
        ("flags", ctypes.c_uint16),
        ("pad", ctypes.c_uint16),
    ]


class IotBootCtx(ctypes.Structure):
    _fields_ = [
        ("flash", ctypes.POINTER(IotFlashAB)),
        ("root_pubkey", ctypes.c_uint8 * 32),
        ("meta", IotBootMeta),
        ("running_slot", ctypes.c_uint8),
        ("running_is_trial", ctypes.c_uint8),
        ("booted", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
    ]


class IotOtaRx(ctypes.Structure):
    _fields_ = [
        ("boot", ctypes.POINTER(IotBootCtx)),
        ("target_slot", ctypes.c_uint8),
        ("active", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8 * 2),
        ("total_size", ctypes.c_uint32),
        ("bytes_written", ctypes.c_uint32),
        ("expected_seq", ctypes.c_uint32),
        ("chunks_accepted", ctypes.c_uint32),
        ("chunks_rejected", ctypes.c_uint32),
    ]


def load_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL(str(SO_PATH))

    # CRC32
    lib.iot_crc32.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.iot_crc32.restype = ctypes.c_uint32

    # SHA-256
    lib.iot_sha256.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    lib.iot_sha256.restype = None

    # Ed25519
    lib.iot_ed25519_public_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.iot_ed25519_public_key.restype = None

    lib.iot_ed25519_sign.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p
    ]
    lib.iot_ed25519_sign.restype = None

    lib.iot_ed25519_verify.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p
    ]
    lib.iot_ed25519_verify.restype = ctypes.c_int

    # Flash AB
    lib.iot_flash_init.argtypes = [ctypes.POINTER(IotFlashAB)]
    lib.iot_flash_init.restype = None
    lib.iot_flash_arm_power_cut.argtypes = [ctypes.POINTER(IotFlashAB), ctypes.c_int32]
    lib.iot_flash_arm_power_cut.restype = None
    lib.iot_flash_disarm_power_cut.argtypes = [ctypes.POINTER(IotFlashAB)]
    lib.iot_flash_disarm_power_cut.restype = None
    lib.iot_flash_otp_get.argtypes = [ctypes.POINTER(IotFlashAB)]
    lib.iot_flash_otp_get.restype = ctypes.c_uint32
    lib.iot_flash_otp_advance.argtypes = [ctypes.POINTER(IotFlashAB), ctypes.c_uint32]
    lib.iot_flash_otp_advance.restype = ctypes.c_int32
    lib.iot_flash_corrupt_byte.argtypes = [
        ctypes.POINTER(IotFlashAB), ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint8
    ]
    lib.iot_flash_corrupt_byte.restype = ctypes.c_int32

    # Bootloader
    lib.iot_build_signed_image.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint16,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p,
    ]
    lib.iot_build_signed_image.restype = ctypes.c_int32

    lib.iot_boot_init.argtypes = [ctypes.POINTER(IotBootCtx), ctypes.POINTER(IotFlashAB), ctypes.c_void_p]
    lib.iot_boot_init.restype = ctypes.c_int32

    lib.iot_boot_provision_factory.argtypes = [ctypes.POINTER(IotBootCtx), ctypes.c_void_p, ctypes.c_size_t]
    lib.iot_boot_provision_factory.restype = ctypes.c_int32

    lib.iot_boot_verify_slot.argtypes = [
        ctypes.POINTER(IotBootCtx), ctypes.c_uint8, ctypes.POINTER(IotImageHeader)
    ]
    lib.iot_boot_verify_slot.restype = ctypes.c_int32

    lib.iot_boot_select_and_boot.argtypes = [ctypes.POINTER(IotBootCtx), ctypes.POINTER(IotBootResult)]
    lib.iot_boot_select_and_boot.restype = ctypes.c_int32

    lib.iot_boot_confirm.argtypes = [ctypes.POINTER(IotBootCtx)]
    lib.iot_boot_confirm.restype = ctypes.c_int32

    lib.iot_boot_sizeof_ctx.argtypes = []
    lib.iot_boot_sizeof_ctx.restype = ctypes.c_uint32
    lib.iot_boot_sizeof_meta.argtypes = []
    lib.iot_boot_sizeof_meta.restype = ctypes.c_uint32
    lib.iot_boot_sizeof_header.argtypes = []
    lib.iot_boot_sizeof_header.restype = ctypes.c_uint32

    # OTA RX
    lib.iot_ota_rx_begin.argtypes = [ctypes.POINTER(IotOtaRx), ctypes.POINTER(IotBootCtx), ctypes.c_uint32]
    lib.iot_ota_rx_begin.restype = ctypes.c_int32
    lib.iot_ota_rx_write_chunk.argtypes = [
        ctypes.POINTER(IotOtaRx), ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32
    ]
    lib.iot_ota_rx_write_chunk.restype = ctypes.c_int32
    lib.iot_ota_rx_resume_offset.argtypes = [ctypes.POINTER(IotOtaRx)]
    lib.iot_ota_rx_resume_offset.restype = ctypes.c_uint32
    lib.iot_ota_rx_expected_seq.argtypes = [ctypes.POINTER(IotOtaRx)]
    lib.iot_ota_rx_expected_seq.restype = ctypes.c_uint32
    lib.iot_ota_rx_finalize.argtypes = [ctypes.POINTER(IotOtaRx)]
    lib.iot_ota_rx_finalize.restype = ctypes.c_int32
    lib.iot_ota_rx_sizeof.argtypes = []
    lib.iot_ota_rx_sizeof.restype = ctypes.c_uint32

    return lib


def build_signed_image_c(
    lib: ctypes.CDLL,
    fw_version: int,
    security_counter: int,
    payload: bytes,
    seed: bytes,
    pubkey: bytes,
    flags: int = 0,
) -> bytes:
    cap = IOT_IMG_HEADER_SIZE + len(payload)
    out_buf = (ctypes.c_uint8 * cap)()
    out_len = ctypes.c_size_t(0)
    rc = lib.iot_build_signed_image(
        out_buf, cap, ctypes.byref(out_len),
        fw_version, security_counter, flags,
        payload, len(payload), seed, pubkey,
    )
    if rc != IOT_OK:
        raise RuntimeError(f"iot_build_signed_image failed with {rc}")
    return bytes(out_buf[: out_len.value])
