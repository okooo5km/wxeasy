//! SQLCipher 4 / WCDB `codec_ctx` 结构体只读内存扫描与 32 字节 XOR 掩码还原。
//!
//! 微信 4.1.10+ / 4.2.x 启用内存保护后，堆上不再以明文 `x'<64hex><32hex>'` 常驻，
//! 但 SQLCipher 4 运行时持有的 `codec_ctx` 结构体仍在可读写堆内存中：
//! - 前部包含固定的 8 个 32 位整数字段签名：
//!   `(kdf_salt_sz=16, key_sz=32, iv_sz=16, hmac_salt_sz=16, page_sz=4096, keyspec_sz=99, reserve_sz=80, hmac_sz=64)`
//! - 结构体后部存有指向 16 字节库 `salt` 与 `cipher_ctx` 的指针；
//! - `cipher_ctx` 内部指向 32 字节 `raw_key` 与 99 字节 `keyspec`（`x'<64hex><32hex>'`），
//!   高版本会用 32 字节循环 XOR 掩码对其混淆。
//! - 因为 `keyspec[66..98]` 明文正是已知的 32 字节 ASCII `salt_hex`（恰好覆盖 `mod 32` 的全部
//!   32 个偏移），可直接解出 32 字节掩码并异或还原出真正的 32 字节 AES 密钥，全程纯只读内存扫描，
//!   无需附加调试器、插断点或重签名。

use std::collections::HashSet;

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const KEYSPEC_LEN: usize = 99;

/// SQLCipher 4 `codec_ctx` 固定 8 个 u32 头字段的小端字节签名。
pub const CODEC_CTX_SIGNATURE: [u8; 32] = [
    16, 0, 0, 0, // kdf_salt_sz = 16
    32, 0, 0, 0, // key_sz = 32
    16, 0, 0, 0, // iv_sz = 16
    16, 0, 0, 0, // hmac_salt_sz = 16
    0, 16, 0, 0, // page_sz = 4096 (0x1000)
    99, 0, 0, 0, // keyspec_sz = 99
    80, 0, 0, 0, // reserve_sz = 80
    64, 0, 0, 0, // hmac_sz = 64
];

/// 跨 chunk 边界需要保留的重叠字节数（覆盖 `codec_ctx` 最小读取窗 116 字节与 99 字节 keyspec）。
pub const SCAN_OVERLAP_BYTES: usize = 128;

const CODEC_CTX_MIN_SLICE: usize = 116;
const SALT_PTR_OFFSETS: &[usize] = &[60, 56, 64];
const CIPHER_CTX_PTR_OFFSETS: &[usize] = &[92, 100, 88, 96, 104, 108];
const CIPHER_CTX_READ_LEN: usize = 48;
const CIPHER_CTX_KEY_PTR_OFFSET: usize = 8;
const CIPHER_CTX_KEYSPEC_PTR_OFFSET: usize = 32;

const MIN_USER_PTR: u64 = 0x1000;
const MAX_USER_PTR: u64 = 0x0000_FFFF_FFFF_FFFF;

#[inline]
fn is_plausible_user_ptr(ptr: u64) -> bool {
    (MIN_USER_PTR..=MAX_USER_PTR).contains(&ptr)
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

/// 把 `collect_db_salts` 返回的 hex salt 集合解码为原始 16 字节集合，供快速查表。
pub fn parse_target_salts(db_salts: &[(String, String)]) -> HashSet<[u8; SALT_LEN]> {
    let mut set = HashSet::new();
    for (salt_hex, _) in db_salts {
        if let Some(bytes) = decode_hex_16(salt_hex) {
            set.insert(bytes);
        }
    }
    set
}

fn decode_hex_16(s: &str) -> Option<[u8; SALT_LEN]> {
    if s.len() != SALT_LEN * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; SALT_LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// 从 `cipher_ctx` 指向的 `raw_key` 与可选 `raw_keyspec` 中恢复所有候选 32 字节 AES 密钥。
///
/// 同时兼容：
/// 1. 未混淆场景（直接使用 `raw_key`）；
/// 2. WCDB 32 字节循环 XOR 掩码场景（利用已知 `salt` 的 32 字节 ASCII hex 反推掩码）。
pub fn recover_key_candidates(
    raw_key: &[u8],
    raw_keyspec: Option<&[u8]>,
    salt: &[u8; SALT_LEN],
) -> Vec<[u8; KEY_LEN]> {
    let mut out: Vec<[u8; KEY_LEN]> = Vec::new();
    let mut push_unique = |cand: [u8; KEY_LEN]| {
        if !out.contains(&cand) {
            out.push(cand);
        }
    };

    if raw_key.len() == KEY_LEN {
        let mut arr = [0u8; KEY_LEN];
        arr.copy_from_slice(raw_key);
        push_unique(arr);
    }

    let Some(ks) = raw_keyspec.filter(|k| k.len() >= KEYSPEC_LEN) else {
        return out;
    };

    let salt_lower = crate::crypto::encode_hex(salt);
    let salt_upper = salt_lower.to_ascii_uppercase();
    for salt_ascii in [salt_lower.as_bytes(), salt_upper.as_bytes()] {
        let mut mask = [0u8; KEY_LEN];
        for i in 0..KEY_LEN {
            mask[(66 + i) % KEY_LEN] = ks[66 + i] ^ salt_ascii[i];
        }

        let mut unmasked = [0u8; KEYSPEC_LEN];
        for i in 0..KEYSPEC_LEN {
            unmasked[i] = ks[i] ^ mask[i % KEY_LEN];
        }

        let valid_wrapper =
            (unmasked[0] == b'x' || unmasked[0] == b'X') && unmasked[1] == b'\'' && unmasked[98] == b'\'';
        let salt_matches = unmasked[66..98].eq_ignore_ascii_case(salt_lower.as_bytes());
        if !valid_wrapper || !salt_matches {
            continue;
        }

        if raw_key.len() == KEY_LEN {
            let mut unmasked_raw = [0u8; KEY_LEN];
            for i in 0..KEY_LEN {
                unmasked_raw[i] = raw_key[i] ^ mask[i];
            }
            push_unique(unmasked_raw);
        }

        if let Ok(key_str) = std::str::from_utf8(&unmasked[2..66]) {
            if let Some(parsed) = crate::crypto::decode_hex_32(key_str) {
                push_unique(parsed);
            }
        }
    }

    out
}

/// 在单个内存块中扫描 `codec_ctx` 签名，借助跨平台 `read_mem` 回调追踪指针并提取候选 `(key_hex, salt_hex)`。
pub fn scan_buffer_for_codec_ctx(
    buf: &[u8],
    target_salts: &HashSet<[u8; SALT_LEN]>,
    read_mem: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>,
    results: &mut Vec<(String, String)>,
) {
    if target_salts.is_empty() || buf.len() < CODEC_CTX_MIN_SLICE {
        return;
    }

    let mut pos = 0usize;
    let max_start = buf.len() - CODEC_CTX_MIN_SLICE;
    while pos <= max_start {
        let Some(rel) = find_subslice(&buf[pos..=max_start + CODEC_CTX_SIGNATURE.len() - 1], &CODEC_CTX_SIGNATURE) else {
            break;
        };
        let hit = pos + rel;
        if hit > max_start {
            break;
        }

        let mut matched_salt: Option<[u8; SALT_LEN]> = None;
        for &salt_off in SALT_PTR_OFFSETS {
            let Some(salt_ptr) = read_u64_le(buf, hit + salt_off) else {
                continue;
            };
            if !is_plausible_user_ptr(salt_ptr) {
                continue;
            }
            if let Some(salt_buf) = read_mem(salt_ptr, SALT_LEN) {
                if let Ok(salt_arr) = <[u8; SALT_LEN]>::try_from(salt_buf.as_slice()) {
                    if target_salts.contains(&salt_arr) {
                        matched_salt = Some(salt_arr);
                        break;
                    }
                }
            }
        }

        if let Some(salt_arr) = matched_salt {
            let salt_hex = crate::crypto::encode_hex(&salt_arr);
            for &ctx_off in CIPHER_CTX_PTR_OFFSETS {
                let Some(ctx_ptr) = read_u64_le(buf, hit + ctx_off) else {
                    continue;
                };
                if !is_plausible_user_ptr(ctx_ptr) {
                    continue;
                }
                let Some(cipher_ctx) = read_mem(ctx_ptr, CIPHER_CTX_READ_LEN) else {
                    continue;
                };
                if cipher_ctx.len() < CIPHER_CTX_KEYSPEC_PTR_OFFSET + 8 {
                    continue;
                }
                let Some(key_ptr) = read_u64_le(&cipher_ctx, CIPHER_CTX_KEY_PTR_OFFSET) else {
                    continue;
                };
                if !is_plausible_user_ptr(key_ptr) {
                    continue;
                }
                let Some(raw_key) = read_mem(key_ptr, KEY_LEN) else {
                    continue;
                };
                if raw_key.len() != KEY_LEN {
                    continue;
                }
                let raw_keyspec = read_u64_le(&cipher_ctx, CIPHER_CTX_KEYSPEC_PTR_OFFSET)
                    .filter(|&p| is_plausible_user_ptr(p))
                    .and_then(|p| read_mem(p, KEYSPEC_LEN));

                for cand in recover_key_candidates(&raw_key, raw_keyspec.as_deref(), &salt_arr) {
                    let key_hex = crate::crypto::encode_hex(&cand);
                    if !results.iter().any(|(k, s)| k == &key_hex && s == &salt_hex) {
                        results.push((key_hex, salt_hex.clone()));
                    }
                }
            }
        }

        pos = hit + 1;
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn recovers_unmasked_and_xor_masked_keys() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        let salt: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
        let mask: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(0xA3));

        let plain_ks = format!(
            "x'{}{}'",
            crate::crypto::encode_hex(&key),
            crate::crypto::encode_hex(&salt)
        );
        assert_eq!(plain_ks.len(), KEYSPEC_LEN);

        let masked_key: Vec<u8> = key.iter().enumerate().map(|(i, b)| b ^ mask[i]).collect();
        let masked_ks: Vec<u8> = plain_ks
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 32])
            .collect();

        let cands = recover_key_candidates(&masked_key, Some(&masked_ks), &salt);
        assert!(
            cands.contains(&key),
            "应从 32 字节循环 XOR 掩码中精确恢复原始 AES 密钥"
        );

        let plain_cands = recover_key_candidates(&key, None, &salt);
        assert_eq!(plain_cands, vec![key]);
    }

    #[test]
    fn scans_synthetic_codec_ctx_in_memory_and_recovers_masked_key() {
        let key = [0x5Au8; 32];
        let salt = [0xC3u8; 16];
        let mask: [u8; 32] = core::array::from_fn(|i| (i as u8) ^ 0x7E);

        let plain_ks = format!(
            "x'{}{}'",
            crate::crypto::encode_hex(&key),
            crate::crypto::encode_hex(&salt)
        );
        let masked_key: Vec<u8> = key.iter().enumerate().map(|(i, b)| b ^ mask[i]).collect();
        let masked_ks: Vec<u8> = plain_ks
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 32])
            .collect();

        // 构造模拟虚拟内存映射
        let salt_addr = 0x1000_1000u64;
        let cipher_ctx_addr = 0x1000_2000u64;
        let key_addr = 0x1000_3000u64;
        let keyspec_addr = 0x1000_4000u64;

        let mut cipher_ctx = vec![0u8; CIPHER_CTX_READ_LEN];
        cipher_ctx[CIPHER_CTX_KEY_PTR_OFFSET..CIPHER_CTX_KEY_PTR_OFFSET + 8]
            .copy_from_slice(&key_addr.to_le_bytes());
        cipher_ctx[CIPHER_CTX_KEYSPEC_PTR_OFFSET..CIPHER_CTX_KEYSPEC_PTR_OFFSET + 8]
            .copy_from_slice(&keyspec_addr.to_le_bytes());

        let mut mem = HashMap::new();
        mem.insert(salt_addr, salt.to_vec());
        mem.insert(cipher_ctx_addr, cipher_ctx);
        mem.insert(key_addr, masked_key);
        mem.insert(keyspec_addr, masked_ks);

        // 构造包含 codec_ctx 结构的内存块（带前导噪声）
        let mut chunk = vec![0xFFu8; 32];
        let hit = chunk.len();
        chunk.resize(hit + CODEC_CTX_MIN_SLICE + 16, 0);
        chunk[hit..hit + 32].copy_from_slice(&CODEC_CTX_SIGNATURE);
        chunk[hit + 60..hit + 68].copy_from_slice(&salt_addr.to_le_bytes());
        chunk[hit + 92..hit + 100].copy_from_slice(&cipher_ctx_addr.to_le_bytes());

        let mut target_salts = HashSet::new();
        target_salts.insert(salt);

        let mut results = Vec::new();
        let mut reader = |addr: u64, len: usize| -> Option<Vec<u8>> {
            mem.get(&addr)
                .filter(|v| v.len() >= len)
                .map(|v| v[..len].to_vec())
        };
        scan_buffer_for_codec_ctx(&chunk, &target_salts, &mut reader, &mut results);

        let expected = (
            crate::crypto::encode_hex(&key),
            crate::crypto::encode_hex(&salt),
        );
        assert!(
            results.contains(&expected),
            "应通过 codec_ctx 指针链还原出匹配 (key, salt)，实际: {:?}",
            results
        );
    }
}
