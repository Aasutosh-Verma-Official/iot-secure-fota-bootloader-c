/*
 * test_c_core.c - Native C99 verification suite for iot-secure-fota-bootloader-c.
 * Covers NIST FIPS 180-4 SHA-256 vectors, RFC 8032 Ed25519 TEST 1/2/3 vectors,
 * NOR flash 1->0 physics, torn-write recovery, dual-bank metadata cut recovery,
 * forged signature rejection, OTP anti-rollback, and watchdog trial auto-rollback.
 * Author: Aasutosh Verma (MIT License)
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "iot_common.h"
#include "iot_crc32.h"
#include "iot_sha256.h"
#include "iot_sha512.h"
#include "iot_ed25519.h"
#include "iot_flash_ab.h"
#include "iot_boot.h"
#include "iot_ota_rx.h"

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do {     if (cond) { g_passed++; }     else { g_failed++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } } while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t nbytes) {
    for (size_t i = 0; i < nbytes; ++i) {
        unsigned int hi = 0, lo = 0;
        char c0 = hex[2u * i], c1 = hex[2u * i + 1u];
        hi = (c0 >= '0' && c0 <= '9') ? (unsigned int)(c0 - '0')
           : (c0 >= 'a' && c0 <= 'f') ? (unsigned int)(c0 - 'a' + 10)
           : (unsigned int)(c0 - 'A' + 10);
        lo = (c1 >= '0' && c1 <= '9') ? (unsigned int)(c1 - '0')
           : (c1 >= 'a' && c1 <= 'f') ? (unsigned int)(c1 - 'a' + 10)
           : (unsigned int)(c1 - 'A' + 10);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void test_crc32(void) {
    const uint8_t msg[] = "123456789";
    CHECK(iot_crc32(msg, 9u) == 0xCBF43926u, "IEEE 802.3 CRC32 standard vector 123456789");
    CHECK(iot_crc32(msg, 0u) == 0x00000000u, "CRC32 empty input");
    uint32_t c = iot_crc32_update(0u, msg, 4u);
    c = iot_crc32_update(c, msg + 4u, 5u);
    CHECK(c == 0xCBF43926u, "CRC32 streaming matches oneshot");
}

static void test_nist_sha256(void) {
    uint8_t digest[32], expected[32];

    /* NIST vector 1: "" */
    iot_sha256((const uint8_t *)"", 0u, digest);
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", expected, 32u);
    CHECK(memcmp(digest, expected, 32u) == 0, "NIST SHA-256 empty string");

    /* NIST vector 2: "abc" */
    iot_sha256((const uint8_t *)"abc", 3u, digest);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expected, 32u);
    CHECK(memcmp(digest, expected, 32u) == 0, "NIST SHA-256 abc");

    /* NIST vector 3: 448-bit two-block message */
    const char *v3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    iot_sha256((const uint8_t *)v3, strlen(v3), digest);
    hex_to_bytes("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", expected, 32u);
    CHECK(memcmp(digest, expected, 32u) == 0, "NIST SHA-256 448-bit message");

    /* Streaming update byte-by-byte matches oneshot */
    iot_sha256_ctx_t ctx;
    iot_sha256_init(&ctx);
    for (size_t i = 0; i < strlen(v3); ++i) {
        iot_sha256_update(&ctx, (const uint8_t *)(v3 + i), 1u);
    }
    iot_sha256_final(&ctx, digest);
    CHECK(memcmp(digest, expected, 32u) == 0, "SHA-256 streaming byte-by-byte parity");
}

static void test_rfc8032_ed25519(void) {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    uint8_t seed[32], pk[32], exp_pk[32], sig[64], exp_sig[64];
    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32u);
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pk, 32u);
    hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", exp_sig, 64u);
    iot_ed25519_public_key(pk, seed);
    CHECK(memcmp(pk, exp_pk, 32u) == 0, "RFC 8032 TEST 1 public key");
    iot_ed25519_sign(sig, (const uint8_t *)"", 0u, seed, pk);
    CHECK(memcmp(sig, exp_sig, 64u) == 0, "RFC 8032 TEST 1 signature");
    CHECK(iot_ed25519_verify(exp_sig, (const uint8_t *)"", 0u, exp_pk) == 0, "RFC 8032 TEST 1 verify");

    /* RFC 8032 Section 7.1 TEST 2 (1-byte 0x72) */
    uint8_t msg2[1] = {0x72u};
    hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", seed, 32u);
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", exp_pk, 32u);
    hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                 "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", exp_sig, 64u);
    iot_ed25519_public_key(pk, seed);
    CHECK(memcmp(pk, exp_pk, 32u) == 0, "RFC 8032 TEST 2 public key");
    iot_ed25519_sign(sig, msg2, 1u, seed, pk);
    CHECK(memcmp(sig, exp_sig, 64u) == 0, "RFC 8032 TEST 2 signature");
    CHECK(iot_ed25519_verify(exp_sig, msg2, 1u, exp_pk) == 0, "RFC 8032 TEST 2 verify");

    /* RFC 8032 Section 7.1 TEST 3 (2-byte 0xaf82) */
    uint8_t msg3[2] = {0xAFu, 0x82u};
    hex_to_bytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", seed, 32u);
    hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", exp_pk, 32u);
    hex_to_bytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                 "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a", exp_sig, 64u);
    iot_ed25519_public_key(pk, seed);
    CHECK(memcmp(pk, exp_pk, 32u) == 0, "RFC 8032 TEST 3 public key");
    iot_ed25519_sign(sig, msg3, 2u, seed, pk);
    CHECK(memcmp(sig, exp_sig, 64u) == 0, "RFC 8032 TEST 3 signature");
    CHECK(iot_ed25519_verify(exp_sig, msg3, 2u, exp_pk) == 0, "RFC 8032 TEST 3 verify");

    /* Negative tests: bit flip in sig, msg, pubkey, and non-canonical S >= L */
    uint8_t bad_sig[64];
    memcpy(bad_sig, exp_sig, 64u);
    bad_sig[0] ^= 0x01u;
    CHECK(iot_ed25519_verify(bad_sig, msg3, 2u, exp_pk) != 0, "Ed25519 rejects 1-bit flipped R");

    memcpy(bad_sig, exp_sig, 64u);
    bad_sig[63] ^= 0x01u;
    CHECK(iot_ed25519_verify(bad_sig, msg3, 2u, exp_pk) != 0, "Ed25519 rejects 1-bit flipped S");

    uint8_t bad_msg[2] = {0xAFu, 0x83u};
    CHECK(iot_ed25519_verify(exp_sig, bad_msg, 2u, exp_pk) != 0, "Ed25519 rejects tampered msg");

    /* Non-canonical S == L must be rejected */
    static const uint8_t L_bytes[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    memcpy(bad_sig, exp_sig, 32u);
    memcpy(bad_sig + 32u, L_bytes, 32u);
    CHECK(iot_ed25519_verify(bad_sig, msg3, 2u, exp_pk) != 0, "Ed25519 rejects non-canonical S == L");
}

static void test_nor_flash_physics(void) {
    static iot_flash_ab_t flash;
    iot_flash_init(&flash);

    uint8_t b1[4] = {0xF0u, 0xAAu, 0x55u, 0x0Fu};
    size_t written = 0u;
    CHECK(iot_flash_write_slot(&flash, IOT_SLOT_A, 0u, b1, 4u, &written) == IOT_OK, "NOR initial 1->0 write");
    CHECK(written == 4u, "NOR wrote 4 bytes");

    /* Clearing additional 1 bits to 0 is valid without erase */
    uint8_t b2[4] = {0x00u, 0x88u, 0x44u, 0x0Eu};
    CHECK(iot_flash_write_slot(&flash, IOT_SLOT_A, 0u, b2, 4u, &written) == IOT_OK, "NOR second 1->0 write valid");

    /* Attempting 0->1 without sector erase must fail */
    uint8_t b3[1] = {0xFFu};
    CHECK(iot_flash_write_slot(&flash, IOT_SLOT_A, 0u, b3, 1u, &written) == IOT_ERR_FLASH_PROGRAM,
          "NOR rejects 0->1 write without erase");

    /* Sector erase restores 0xFF and increments erase count */
    CHECK(iot_flash_erase_slot_sector(&flash, IOT_SLOT_A, 0u) == IOT_OK, "NOR sector erase");
    CHECK(flash.slot_erase_count[IOT_SLOT_A][0] == 1u, "NOR erase count incremented");
    CHECK(iot_flash_write_slot(&flash, IOT_SLOT_A, 0u, b1, 4u, &written) == IOT_OK, "NOR write after erase");

    /* OTP monotonic counter cannot decrease */
    CHECK(iot_flash_otp_advance(&flash, 3u) == IOT_OK, "OTP advance 0->3");
    CHECK(iot_flash_otp_get(&flash) == 3u, "OTP reads 3");
    CHECK(iot_flash_otp_advance(&flash, 2u) == IOT_ERR_ROLLBACK, "OTP rejects decrease 3->2");
    CHECK(iot_flash_otp_get(&flash) == 3u, "OTP stays 3");
}

static void fill_payload(uint8_t *buf, uint32_t len, uint8_t seed_byte) {
    for (uint32_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)((i * 37u + seed_byte * 13u) & 0xFFu);
    }
}

static iot_status_t stream_image_chunks(iot_ota_rx_t *rx, iot_boot_ctx_t *boot,
                                        const uint8_t *img, uint32_t img_len, uint32_t chunk_sz) {
    iot_status_t st = iot_ota_rx_begin(rx, boot, img_len);
    if (st != IOT_OK) return st;
    uint32_t seq = 0u, off = 0u;
    while (off < img_len) {
        uint32_t n = (img_len - off < chunk_sz) ? (img_len - off) : chunk_sz;
        uint32_t crc = iot_crc32(img + off, n);
        st = iot_ota_rx_write_chunk(rx, seq, img + off, n, crc);
        if (st != IOT_OK) return st;
        off += n;
        seq += 1u;
    }
    return iot_ota_rx_finalize(rx);
}

static void test_full_fota_lifecycle(void) {
    static iot_flash_ab_t flash;
    static uint8_t payload[4096];
    static uint8_t img_v1[4096 + IOT_IMG_HEADER_SIZE];
    static uint8_t img_v2[4096 + IOT_IMG_HEADER_SIZE];
    static uint8_t img_v3_crash[4096 + IOT_IMG_HEADER_SIZE];
    static uint8_t img_forged[4096 + IOT_IMG_HEADER_SIZE];
    static uint8_t img_v4[4096 + IOT_IMG_HEADER_SIZE];

    /* Deterministic synthetic test-bench keypairs (NOT production keys) */
    uint8_t root_seed[32], root_pk[32], attacker_seed[32], attacker_pk[32];
    for (int i = 0; i < 32; ++i) {
        root_seed[i]     = (uint8_t)(0x10u + i);
        attacker_seed[i] = (uint8_t)(0xA0u + i);
    }
    iot_ed25519_public_key(root_pk, root_seed);
    iot_ed25519_public_key(attacker_pk, attacker_seed);

    size_t len_v1 = 0, len_v2 = 0, len_v3 = 0, len_forged = 0, len_v4 = 0;
    fill_payload(payload, 4096u, 1u);
    CHECK(iot_build_signed_image(img_v1, sizeof(img_v1), &len_v1, 0x00010000u, 1u, 0u,
                                 payload, 4096u, root_seed, root_pk) == IOT_OK, "Build v1.0 signed image");
    fill_payload(payload, 4096u, 2u);
    CHECK(iot_build_signed_image(img_v2, sizeof(img_v2), &len_v2, 0x00020000u, 2u, 0u,
                                 payload, 4096u, root_seed, root_pk) == IOT_OK, "Build v2.0 signed image");
    fill_payload(payload, 4096u, 3u);
    CHECK(iot_build_signed_image(img_v3_crash, sizeof(img_v3_crash), &len_v3, 0x00020100u, 3u, IOT_IMG_FLAG_SIM_CRASH,
                                 payload, 4096u, root_seed, root_pk) == IOT_OK, "Build v2.1 crashing signed image");
    fill_payload(payload, 4096u, 4u);
    CHECK(iot_build_signed_image(img_forged, sizeof(img_forged), &len_forged, 0x00090000u, 9u, 0u,
                                 payload, 4096u, attacker_seed, attacker_pk) == IOT_OK, "Build forged attacker image");
    fill_payload(payload, 4096u, 5u);
    CHECK(iot_build_signed_image(img_v4, sizeof(img_v4), &len_v4, 0x00020200u, 4u, 0u,
                                 payload, 4096u, root_seed, root_pk) == IOT_OK, "Build v2.2 signed image");

    iot_flash_init(&flash);
    iot_boot_ctx_t boot;
    iot_boot_result_t res;
    iot_ota_rx_t rx;

    CHECK(iot_boot_init(&boot, &flash, root_pk) == IOT_OK, "Boot init");
    CHECK(iot_boot_provision_factory(&boot, img_v1, len_v1) == IOT_OK, "Factory provision v1.0 in Slot A");
    CHECK(iot_flash_otp_get(&flash) == 1u, "OTP counter initialized to 1");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Initial boot v1.0");
    CHECK(res.booted_slot == IOT_SLOT_A && res.fw_version == 0x00010000u && res.is_trial == 0u, "Booted Slot A v1.0");

    /* 1. Mid-flash power cut during OTA v2.0 into Slot B -> Slot A stays intact & boots */
    iot_flash_arm_power_cut(&flash, 1500);
    iot_status_t pst = stream_image_chunks(&rx, &boot, img_v2, (uint32_t)len_v2, 512u);
    CHECK(pst == IOT_ERR_POWER_LOSS, "Mid-flash power cut triggers IOT_ERR_POWER_LOSS");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Reboot survives torn write");
    CHECK(res.booted_slot == IOT_SLOT_A && res.fw_version == 0x00010000u, "Still running confirmed Slot A v1.0");

    /* 2. Clean upgrade v1.0 -> v2.0 in Slot B + trial boot + confirm */
    CHECK(stream_image_chunks(&rx, &boot, img_v2, (uint32_t)len_v2, 512u) == IOT_OK, "Clean OTA v2.0 staged");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Trial boot v2.0");
    CHECK(res.booted_slot == IOT_SLOT_B && res.is_trial == 1u && res.fw_version == 0x00020000u, "Slot B trial v2.0");
    CHECK(iot_boot_confirm(&boot) == IOT_OK, "Confirm v2.0");
    CHECK(iot_flash_otp_get(&flash) == 2u, "OTP counter advanced to 2");

    /* 3. Forged attacker firmware rejected by Ed25519 */
    CHECK(stream_image_chunks(&rx, &boot, img_forged, (uint32_t)len_forged, 512u) == IOT_ERR_BAD_SIG,
          "Forged attacker firmware rejected (IOT_ERR_BAD_SIG)");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Boot after forged attempt");
    CHECK(res.booted_slot == IOT_SLOT_B && res.fw_version == 0x00020000u, "Unchanged confirmed v2.0");

    /* 4. Legitimately signed older v1.0 rejected by OTP anti-rollback */
    CHECK(stream_image_chunks(&rx, &boot, img_v1, (uint32_t)len_v1, 512u) == IOT_ERR_ROLLBACK,
          "Signed v1.0 downgrade rejected (IOT_ERR_ROLLBACK)");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Boot after rollback attempt");
    CHECK(res.booted_slot == IOT_SLOT_B && res.fw_version == 0x00020000u, "Still confirmed v2.0");

    /* 5. Corrupted payload rejected by SHA-256 */
    static uint8_t img_corrupt[4096 + IOT_IMG_HEADER_SIZE];
    memcpy(img_corrupt, img_v4, len_v4);
    img_corrupt[IOT_IMG_HEADER_SIZE + 500u] ^= 0x80u;
    CHECK(stream_image_chunks(&rx, &boot, img_corrupt, (uint32_t)len_v4, 512u) == IOT_ERR_BAD_HASH,
          "1-bit payload corruption rejected (IOT_ERR_BAD_HASH)");

    /* 6. Crashing validly signed v2.1 -> trial boot, no confirm, next reset auto-rolls back to v2.0! */
    CHECK(stream_image_chunks(&rx, &boot, img_v3_crash, (uint32_t)len_v3, 512u) == IOT_OK, "Stage crashing v2.1");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Trial boot v2.1");
    CHECK(res.booted_slot == IOT_SLOT_A && res.is_trial == 1u && (res.flags & IOT_IMG_FLAG_SIM_CRASH), "Trial v2.1 booted");
    /* Simulate watchdog reset WITHOUT calling iot_boot_confirm() */
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Watchdog reset auto-rollback");
    CHECK(res.rolled_back == 1u && res.booted_slot == IOT_SLOT_B && res.fw_version == 0x00020000u,
          "Auto-rolled back to confirmed Slot B v2.0");
    CHECK(iot_flash_otp_get(&flash) == 2u, "OTP stayed at 2 after failed trial");

    /* 7. Resumed chunked OTA + power cut during metadata commit -> clean recovery & upgrade to v2.2 */
    CHECK(iot_ota_rx_begin(&rx, &boot, (uint32_t)len_v4) == IOT_OK, "Begin resumed OTA v2.2");
    uint32_t half = (uint32_t)len_v4 / 2u;
    uint32_t seq = 0u, off = 0u;
    while (off < half) {
        uint32_t n = (half - off < 512u) ? (half - off) : 512u;
        CHECK(iot_ota_rx_write_chunk(&rx, seq, img_v4 + off, n, iot_crc32(img_v4 + off, n)) == IOT_OK,
              "Write pre-drop chunk");
        off += n; seq += 1u;
    }
    /* Simulate corrupted chunk over RF -> rejected, resume cursor unchanged */
    CHECK(iot_ota_rx_write_chunk(&rx, seq, img_v4 + off, 512u, 0xDEADBEEFu) == IOT_ERR_BAD_CRC,
          "Corrupted OTA chunk rejected");
    CHECK(iot_ota_rx_resume_offset(&rx) == off && iot_ota_rx_expected_seq(&rx) == seq,
          "Resume cursor preserved after bad chunk");
    /* Duplicate chunk retransmit on reconnect -> idempotent OK */
    CHECK(iot_ota_rx_write_chunk(&rx, seq - 1u, img_v4 + off - 512u, 512u,
                                 iot_crc32(img_v4 + off - 512u, 512u)) == IOT_OK,
          "Duplicate retransmit chunk accepted idempotently");
    /* Finish remaining chunks */
    while (off < (uint32_t)len_v4) {
        uint32_t n = ((uint32_t)len_v4 - off < 512u) ? ((uint32_t)len_v4 - off) : 512u;
        CHECK(iot_ota_rx_write_chunk(&rx, seq, img_v4 + off, n, iot_crc32(img_v4 + off, n)) == IOT_OK,
              "Write post-resume chunk");
        off += n; seq += 1u;
    }
    /* Arm power cut mid-metadata commit (12 bytes into 48-byte metadata record) */
    iot_flash_arm_power_cut(&flash, 12);
    CHECK(iot_ota_rx_finalize(&rx) == IOT_ERR_POWER_LOSS, "Metadata commit power cut caught");
    /* Bootloader still loads intact alternate metadata bank! */
    iot_boot_meta_t check_meta;
    CHECK(iot_flash_load_meta(&flash, &check_meta, NULL) == IOT_OK, "Dual-bank metadata survived torn commit");
    CHECK(check_meta.confirmed_slot == IOT_SLOT_B, "Confirmed slot B preserved after torn meta commit");
    /* Retry finalize cleanly -> succeeds and confirms v2.2 */
    CHECK(iot_ota_rx_finalize(&rx) == IOT_OK, "Retry finalize after power restore succeeds");
    CHECK(iot_boot_select_and_boot(&boot, &res) == IOT_OK, "Trial boot v2.2");
    CHECK(res.booted_slot == IOT_SLOT_A && res.fw_version == 0x00020200u, "Booted v2.2 in Slot A");
    CHECK(iot_boot_confirm(&boot) == IOT_OK, "Confirm v2.2");
    CHECK(iot_flash_otp_get(&flash) == 4u, "OTP counter advanced to 4");
}

int main(void) {
    test_crc32();
    test_nist_sha256();
    test_rfc8032_ed25519();
    test_nor_flash_physics();
    test_full_fota_lifecycle();

    printf("C99 Native Test Suite: %d passed, %d failed\n", g_passed, g_failed);
    printf("Static struct sizes: iot_boot_ctx_t=%u B, iot_boot_meta_t=%u B, iot_image_header_t=%u B, iot_ota_rx_t=%u B\n",
           iot_boot_sizeof_ctx(), iot_boot_sizeof_meta(), iot_boot_sizeof_header(), iot_ota_rx_sizeof());
    return (g_failed == 0) ? 0 : 1;
}
