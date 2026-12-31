// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Fail-closed ELF/Qualcomm MBN Anti-Rollback (ARB) metadata inspector for abl.img.
//!
//! Safety Redline #6:
//! Before flashing an older (e.g. ColorOS 16) abl.img onto a ColorOS 17 device, both images
//! MUST be valid ELF64 binaries and their Qualcomm MBN/X.509 rollback version (SW_ID /
//! ANTI_ROLLBACK_VERSION) MUST match exactly. If metadata cannot be extracted or if the
//! stock abl has a higher ARB version than the target abl, this module fails closed.

use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AblArbInfo {
    pub sw_id: Option<u64>,
    pub rollback_version: u32,
    pub source: &'static str,
}

fn verify_elf(data: &[u8]) -> Result<u8, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("Not a valid ELF binary (missing \\x7fELF magic)".into());
    }
    let class = data[4];
    let endian = data[5];
    if (class != 1 && class != 2) || endian != 1 {
        return Err(format!("Expected 32/64-bit little-endian ELF (class={class}, data={endian})"));
    }
    Ok(class)
}

/// Search for Qualcomm X.509 OU fields inside the ELF hash segment / cert chain:
///   "01 <16-hex-digits> SW_ID" (upper 32 bits = anti-rollback version, lower 32 bits = image ID)
fn extract_from_x509_ou(data: &[u8]) -> Option<AblArbInfo> {
    let marker = b" SW_ID";
    let mut pos = 0;
    while let Some(rel) = find_subslice(&data[pos..], marker) {
        let end = pos + rel;
        if end >= 16 {
            let hex_slice = &data[end - 16..end];
            if let Ok(hex_str) = std::str::from_utf8(hex_slice) {
                if let Ok(sw_id) = u64::from_str_radix(hex_str, 16) {
                    let rollback = (sw_id >> 32) as u32;
                    return Some(AblArbInfo {
                        sw_id: Some(sw_id),
                        rollback_version: rollback,
                        source: "x509-ou-sw-id",
                    });
                }
            }
        }
        pos = end + marker.len();
    }
    None
}

fn iter_hash_segments(data: &[u8], class: u8) -> Vec<&[u8]> {
    let mut segs = Vec::new();
    if class == 1 {
        // ELF32 program headers
        let phoff = u32::from_le_bytes(data[28..32].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(data[42..44].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(data[44..46].try_into().unwrap()) as usize;
        if phentsize >= 32 && phoff + phnum * phentsize <= data.len() {
            for i in 0..phnum {
                let off = phoff + i * phentsize;
                let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                let p_offset = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
                let p_filesz = u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap()) as usize;
                let p_flags = u32::from_le_bytes(data[off + 24..off + 28].try_into().unwrap());
                if p_type == 0 && (p_flags & 0x0700_0000) == 0x0200_0000 && p_filesz >= 64 && p_offset + p_filesz <= data.len() {
                    segs.push(&data[p_offset..p_offset + p_filesz]);
                }
            }
        }
    } else {
        // ELF64 program headers
        let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
        if phentsize >= 56 && phoff + phnum * phentsize <= data.len() {
            for i in 0..phnum {
                let off = phoff + i * phentsize;
                let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                let p_flags = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
                let p_offset = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()) as usize;
                let p_filesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap()) as usize;
                if p_type == 0 && (p_flags & 0x0700_0000) == 0x0200_0000 && p_filesz >= 64 && p_offset + p_filesz <= data.len() {
                    segs.push(&data[p_offset..p_offset + p_filesz]);
                }
            }
        }
    }
    segs
}

/// Parse Qualcomm MBN v6/v7 hash segment header inside ELF32/ELF64 PT_NULL hash segment.
/// MBN v7 (SM8750):
///   40-byte header: [0] image_id, [4] version=7, [8] common_meta_sz, [12] qti_meta_sz, [16] oem_meta_sz
///   common_metadata at 40: [8..12] sw_id
///   oem_metadata at 40 + common_meta_sz + qti_meta_sz: [0..4] major, [4..8] minor, [8..12] anti_rollback_version
fn extract_from_mbn_v6_v7(data: &[u8], class: u8) -> Option<AblArbInfo> {
    for seg in iter_hash_segments(data, class) {
        let version = u32::from_le_bytes(seg[4..8].try_into().ok()?);
        if version == 7 && seg.len() >= 64 {
            let common_sz = u32::from_le_bytes(seg[8..12].try_into().ok()?) as usize;
            let qti_sz = u32::from_le_bytes(seg[12..16].try_into().ok()?) as usize;
            let oem_sz = u32::from_le_bytes(seg[16..20].try_into().ok()?) as usize;
            let sw_id = if common_sz >= 12 && 40 + common_sz <= seg.len() {
                Some(u32::from_le_bytes(seg[48..52].try_into().ok()?) as u64)
            } else {
                None
            };
            let oem_off = 40 + common_sz + qti_sz;
            if oem_sz >= 12 && oem_off + 12 <= seg.len() {
                let arb_ver = u32::from_le_bytes(seg[oem_off + 8..oem_off + 12].try_into().ok()?);
                return Some(AblArbInfo {
                    sw_id,
                    rollback_version: arb_ver,
                    source: "mbn-v7-oem-meta",
                });
            }
        } else if version == 6 && seg.len() >= 64 {
            let qti_sz = u32::from_le_bytes(seg[12..16].try_into().ok()?) as usize;
            let oem_sz = u32::from_le_bytes(seg[16..20].try_into().ok()?) as usize;
            let meta_off = 48 + qti_sz;
            if oem_sz >= 16 && meta_off + 16 <= seg.len() {
                let meta = &seg[meta_off..meta_off + oem_sz];
                let sw_low = u32::from_le_bytes(meta[8..12].try_into().ok()?);
                let arb_ver = u32::from_le_bytes(meta[12..16].try_into().ok()?);
                return Some(AblArbInfo {
                    sw_id: Some(((arb_ver as u64) << 32) | (sw_low as u64)),
                    rollback_version: arb_ver,
                    source: "mbn-v6-oem-meta",
                });
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn parse_abl_arb(data: &[u8]) -> Result<AblArbInfo, String> {
    let class = verify_elf(data)?;
    if let Some(info) = extract_from_x509_ou(data) {
        return Ok(info);
    }
    if let Some(info) = extract_from_mbn_v6_v7(data, class) {
        return Ok(info);
    }
    Err("Failed to extract Qualcomm MBN/X.509 ARB rollback version from abl image (fail-closed)".into())
}

pub fn check_abl_arb_compatibility(stock_path: &Path, target_path: &Path) -> Result<(AblArbInfo, AblArbInfo), String> {
    let stock_data = fs::read(stock_path).map_err(|e| format!("read {}: {e}", stock_path.display()))?;
    let target_data = fs::read(target_path).map_err(|e| format!("read {}: {e}", target_path.display()))?;
    let stock = parse_abl_arb(&stock_data).map_err(|e| format!("stock abl: {e}"))?;
    let target = parse_abl_arb(&target_data).map_err(|e| format!("target abl: {e}"))?;
    if stock.rollback_version != target.rollback_version {
        return Err(format!(
            "ARB ROLLBACK VERSION MISMATCH! stock abl rollback_version={} vs target abl rollback_version={}. \
             Flashing is BLOCKED to prevent permanent Qualcomm anti-rollback fuse brick!",
            stock.rollback_version, target.rollback_version
        ));
    }
    Ok((stock, target))
}
