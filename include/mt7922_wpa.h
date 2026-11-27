/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * MT7922 OS/2 - WPA2-Personal (RSN PSK, CCMP) supplicant primitives.
 * (c) Sigurd Fastenrath - 2026
 *
 * R0.9.2.1: SHA-1, HMAC-SHA1, PBKDF2 (PSK), IEEE 802.11 PRF, AES-128 and
 * RFC 3394 key unwrap, plus EAPOL-Key 4-way handshake helpers (key
 * descriptor version 2: HMAC-SHA1-128 MIC, AES key wrap), following IEEE
 * 802.11-2016 12.7 and the wpa_supplicant behaviour used by Linux.
 * Pure C89, no allocation, usable in ring 3 (MT7922FWLOAD) and host tests.
 *
 * R0.9.9.3: SHA-256, HMAC-SHA256, IEEE 802.11 KDF-SHA256, AES-CMAC; AKM 6
 * (PSK-SHA256, key descriptor 3) and AKM 8 (SAE/WPA3, descriptor 0) in the
 * 4-way and group key handshakes; IGTK KDE for PMF (802.11w).
 */
#ifndef MT7922_WPA_H
#define MT7922_WPA_H

#include "mt7922_fw.h"

#define MT7922_WPA_PMK_BYTES        32UL
#define MT7922_WPA_PTK_BYTES        48UL   /* KCK 16 | KEK 16 | TK 16 (CCMP) */
#define MT7922_WPA_NONCE_BYTES      32UL
#define MT7922_WPA_EAPOL_HDR_BYTES  99UL   /* 4 EAPOL + 95 key descriptor */
#define MT7922_WPA_KEYINFO_VER2     0x0002U
#define MT7922_WPA_KEYINFO_PAIRWISE 0x0008U
#define MT7922_WPA_KEYINFO_INSTALL  0x0040U
#define MT7922_WPA_KEYINFO_ACK      0x0080U
#define MT7922_WPA_KEYINFO_MIC      0x0100U
#define MT7922_WPA_KEYINFO_SECURE   0x0200U
#define MT7922_WPA_KEYINFO_ENCDATA  0x1000U
#define MT7922_WPA_RSN_IE_BYTES     22UL

typedef struct _MT7922_WPA_EAPOL_KEY {
    MT7922_FW_U16 key_info;
    MT7922_FW_U16 key_length;
    const MT7922_FW_U8 *replay;     /* 8 bytes */
    const MT7922_FW_U8 *nonce;      /* 32 bytes */
    const MT7922_FW_U8 *mic;        /* 16 bytes */
    const MT7922_FW_U8 *key_data;
    MT7922_FW_U32 key_data_length;
    MT7922_FW_U32 frame_length;     /* complete EAPOL frame */
} MT7922_WPA_EAPOL_KEY;

void mt7922_sha1(const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[20]);
void mt7922_hmac_sha1_vec(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                          MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                          const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[20]);
void mt7922_hmac_sha1(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                      const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                      MT7922_FW_U8 out[20]);
int mt7922_wpa_psk(const char *passphrase, const MT7922_FW_U8 *ssid,
                   MT7922_FW_U32 ssid_length, MT7922_FW_U8 pmk[32]);
void mt7922_wpa_prf_sha1(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                         const char *label, const MT7922_FW_U8 *data,
                         MT7922_FW_U32 data_length, MT7922_FW_U8 *out,
                         MT7922_FW_U32 out_length);
void mt7922_sha256(const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[32]);
void mt7922_sha256_vec(MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                       const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[32]);
void mt7922_hmac_sha256_vec(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                            MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                            const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[32]);
void mt7922_hmac_sha256(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                        const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[32]);
void mt7922_kdf_sha256(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                       const char *label, const MT7922_FW_U8 *context,
                       MT7922_FW_U32 context_length, MT7922_FW_U8 *out, MT7922_FW_U32 out_bits);
void mt7922_aes_cmac(const MT7922_FW_U8 key[16], const MT7922_FW_U8 *data,
                     MT7922_FW_U32 length, MT7922_FW_U8 mac[16]);
void mt7922_aes128_encrypt(const MT7922_FW_U8 key[16], const MT7922_FW_U8 in[16],
                           MT7922_FW_U8 out[16]);
void mt7922_aes128_decrypt(const MT7922_FW_U8 key[16], const MT7922_FW_U8 in[16],
                           MT7922_FW_U8 out[16]);
/* RFC 3394: cipher of (n + 1) * 8 bytes -> plain of n * 8 bytes; 0 = IV ok. */
int mt7922_aes_unwrap(const MT7922_FW_U8 kek[16], MT7922_FW_U32 n,
                      const MT7922_FW_U8 *cipher, MT7922_FW_U8 *plain);

void mt7922_wpa_default_rsn_ie(MT7922_FW_U8 ie[MT7922_WPA_RSN_IE_BYTES]);
void mt7922_wpa_rsn_ie(MT7922_FW_U8 ie[MT7922_WPA_RSN_IE_BYTES], MT7922_FW_U8 akm,
                       MT7922_FW_U16 capabilities);
MT7922_FW_U16 mt7922_wpa_key_version(MT7922_FW_U8 akm);
void mt7922_wpa_derive_ptk_akm(MT7922_FW_U8 akm, const MT7922_FW_U8 pmk[32],
                               const MT7922_FW_U8 aa[6], const MT7922_FW_U8 spa[6],
                               const MT7922_FW_U8 anonce[32], const MT7922_FW_U8 snonce[32],
                               MT7922_FW_U8 ptk[48]);
int mt7922_wpa_verify_mic_ver(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                              const MT7922_FW_U8 kck[16], MT7922_FW_U16 ver);
int mt7922_wpa_extract_keys(const MT7922_FW_U8 *key_data, MT7922_FW_U32 key_data_length,
                            const MT7922_FW_U8 kek[16], MT7922_FW_U8 gtk[32],
                            MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *key_index,
                            MT7922_FW_U8 igtk[16], MT7922_FW_U32 *igtk_index, int *have_igtk);
void mt7922_wpa_derive_ptk(const MT7922_FW_U8 pmk[32], const MT7922_FW_U8 aa[6],
                           const MT7922_FW_U8 spa[6], const MT7922_FW_U8 anonce[32],
                           const MT7922_FW_U8 snonce[32], MT7922_FW_U8 ptk[48]);
int mt7922_wpa_parse_eapol_key(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                               MT7922_WPA_EAPOL_KEY *key);
int mt7922_wpa_verify_mic(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                          const MT7922_FW_U8 kck[16]);
int mt7922_wpa_build_msg2(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                          const MT7922_FW_U8 replay[8], const MT7922_FW_U8 snonce[32],
                          const MT7922_FW_U8 *rsn_ie, MT7922_FW_U32 rsn_ie_length,
                          const MT7922_FW_U8 kck[16], MT7922_FW_U32 *length);
int mt7922_wpa_build_msg4(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                          const MT7922_FW_U8 replay[8], const MT7922_FW_U8 kck[16],
                          MT7922_FW_U32 *length);
/* Unwrap msg-3 key data with KEK and return the GTK KDE (00-0F-AC:1). */
int mt7922_wpa_extract_gtk(const MT7922_FW_U8 *key_data, MT7922_FW_U32 key_data_length,
                           const MT7922_FW_U8 kek[16], MT7922_FW_U8 gtk[32],
                           MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *key_index);

/* Supplicant state for one 4-way handshake (IEEE 802.11-2016 12.7.6). */
typedef struct _MT7922_WPA_SUPPLICANT {
    MT7922_FW_U8 pmk[32];
    MT7922_FW_U8 aa[6];                /* authenticator (BSSID) */
    MT7922_FW_U8 spa[6];               /* own MAC */
    MT7922_FW_U8 snonce[32];
    MT7922_FW_U8 anonce[32];
    MT7922_FW_U8 rsn_ie[64];
    MT7922_FW_U32 rsn_ie_length;
    MT7922_FW_U8 ptk[48];
    MT7922_FW_U8 replay[8];
    int have_anonce;
    int have_replay;
    MT7922_FW_U8 gtk[32];
    MT7922_FW_U32 gtk_length;
    MT7922_FW_U32 gtk_index;
    int done;
    MT7922_FW_U8 akm;                  /* R0.9.9.3: 0/2 PSK, 6 PSK-SHA256, 8 SAE */
    MT7922_FW_U8 igtk[16];             /* PMF: IGTK from message 3/4 */
    MT7922_FW_U32 igtk_index;
    int have_igtk;
} MT7922_WPA_SUPPLICANT;

#define MT7922_WPA_RX_MSG2_READY  1
#define MT7922_WPA_RX_MSG4_READY  2

/* Feed one received EAPOL frame. Returns MSG2_READY or MSG4_READY with the
 * reply in out, 0 for an ignored frame, < 0 for a protocol/MIC error. */
int mt7922_wpa_supplicant_rx(MT7922_WPA_SUPPLICANT *s, const MT7922_FW_U8 *eapol,
                             MT7922_FW_U32 length, MT7922_FW_U8 *out,
                             MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length);

/* R0.9.5.2: group key message 1/2 -> 2/2. ptk: KCK|KEK|TK (only KCK and KEK
 * are used). Returns 1 with the reply in out and the new GTK, 0 for a frame
 * that is no group message, < 0 for replay/MIC/unwrap errors. */
int mt7922_wpa_group_rx(const MT7922_FW_U8 ptk[48], MT7922_FW_U8 replay[8], int *have_replay,
                        const MT7922_FW_U8 *eapol, MT7922_FW_U32 length,
                        MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length,
                        MT7922_FW_U8 gtk[32], MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *gtk_index);
int mt7922_wpa_group_rx_ver(MT7922_FW_U16 ver, const MT7922_FW_U8 ptk[48], MT7922_FW_U8 replay[8],
                            int *have_replay, const MT7922_FW_U8 *eapol, MT7922_FW_U32 length,
                            MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length,
                            MT7922_FW_U8 gtk[32], MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *gtk_index);

#endif
