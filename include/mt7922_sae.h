/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * MT7922 OS/2 - WPA3-Personal SAE (Simultaneous Authentication of Equals).
 * (c) Sigurd Fastenrath - 2026
 *
 * R0.9.9.3: IEEE 802.11-2020 12.4, ECC group 19 (NIST P-256), password
 * element by hunting-and-pecking (12.4.4.2.2, 40 rounds, no early exit),
 * Commit/Confirm messages, KCK/PMK/PMKID. Checked against the test vectors
 * of IEEE 802.11-2020 Annex J.10. Own implementation, pure C89 with 32-bit
 * arithmetic only, no allocation; used by MT7922FWLOAD (ring 3), not by
 * the driver. The random values come from the caller.
 *
 * R0.9.9.4: hash-to-element (H2E, 12.4.4.2.3) with the simplified SWU map;
 * checked against RFC 9380 and the IEEE 802.11 H2E vector.
 * Not yet: other groups, Rejected Groups element. The scalar multiplication
 * is not constant-time.
 */
#ifndef MT7922_SAE_H
#define MT7922_SAE_H

#include "mt7922_fw.h"

#define MT7922_SAE_GROUP               19U
#define MT7922_SAE_COMMIT_BYTES        98UL  /* group 2 + scalar 32 + element 64 */
#define MT7922_SAE_CONFIRM_BYTES       34UL  /* send-confirm 2 + confirm 32 */
#define MT7922_SAE_AUTH_ALG            3U
#define MT7922_SAE_STATUS_ANTI_CLOGGING 76U
#define MT7922_SAE_STATUS_BAD_GROUP    77U
#define MT7922_SAE_STATUS_H2E          126U

typedef struct _MT7922_SAE_BN { MT7922_FW_U32 w[8]; } MT7922_SAE_BN;   /* little-endian limbs */

typedef struct _MT7922_SAE {
    MT7922_SAE_BN pwe_x, pwe_y;          /* Montgomery form */
    MT7922_SAE_BN rand, mask;
    MT7922_FW_U8 own_scalar[32];
    MT7922_FW_U8 own_element[64];
    MT7922_FW_U8 peer_scalar[32];
    MT7922_FW_U8 peer_element[64];
    MT7922_FW_U8 kck[32];
    MT7922_FW_U8 pmk[32];
    MT7922_FW_U8 pmkid[16];
    MT7922_FW_U16 send_confirm;
    int have_pwe;
    int have_commit;
    int have_keys;
    int h2e;                             /* R0.9.9.4: PWE from hash-to-element, Commit status 126 */
    MT7922_FW_U32 pwe_rounds;            /* counter of the round that found the PWE */
} MT7922_SAE;

/* Password element from both MAC addresses and the password (1..255 bytes).
 * Returns 0 or < 0. */
int mt7922_sae_derive_pwe(MT7922_SAE *s, const MT7922_FW_U8 own[6], const MT7922_FW_U8 peer[6],
                          const MT7922_FW_U8 *password, MT7922_FW_U32 password_length);

/* R0.9.9.4: password element by hash-to-element (PT from SSID, password and
 * optional identifier; PWE = val * PT). */
int mt7922_sae_derive_pwe_h2e(MT7922_SAE *s, const MT7922_FW_U8 own[6], const MT7922_FW_U8 peer[6],
                              const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                              const MT7922_FW_U8 *password, MT7922_FW_U32 password_length,
                              const MT7922_FW_U8 *identifier, MT7922_FW_U32 identifier_length);

/* Own commit from two 32-byte random values (big-endian). Returns -2 when a
 * value is outside 1 < x < r or the scalar would be < 2: draw new values. */
int mt7922_sae_make_commit(MT7922_SAE *s, const MT7922_FW_U8 rand[32], const MT7922_FW_U8 mask[32]);

/* Authentication frame body (alg 3, seq 1, status 0, group 19, [token],
 * scalar, element). */
int mt7922_sae_build_commit(const MT7922_SAE *s, const MT7922_FW_U8 *token, MT7922_FW_U32 token_length,
                            MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length);

/* Peer commit: data starts after alg/seq/status (group, scalar, element).
 * Validates the group, 1 < scalar < r, the element on the curve and the
 * reflection case, then derives KCK, PMK and PMKID. */
int mt7922_sae_process_commit(MT7922_SAE *s, const MT7922_FW_U8 *data, MT7922_FW_U32 length);

/* Authentication frame body (alg 3, seq 2, status 0, send-confirm, confirm). */
int mt7922_sae_build_confirm(MT7922_SAE *s, MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                             MT7922_FW_U32 *out_length);

/* Peer confirm: data starts after alg/seq/status. 0 = verified. */
int mt7922_sae_verify_confirm(const MT7922_SAE *s, const MT7922_FW_U8 *data, MT7922_FW_U32 length);

void mt7922_sae_clear(MT7922_SAE *s);

/* Password element as plain big-endian x || y (diagnostics and tests). */
void mt7922_sae_pwe_bytes(const MT7922_SAE *s, MT7922_FW_U8 xy[64]);

/* Self test with the IEEE 802.11-2020 Annex J.10 vectors and the H2E
 * vector; 0 = passed. */
int mt7922_sae_selftest(void);

#endif
