// SPDX-License-Identifier: BSD-2-Clause-Patent
//! erhai-rehook: Static ARM64 CLI for OnePlus Pad 2 Pro dual-slot OTA & Stage 0 Re-hook.

mod arb;
mod bootimg;
mod crypto;
mod gpt;

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::arb::check_abl_arb_compatibility;
use crate::bootimg::{inject_stage0_v4, parse_avb_footer, parse_pure_android_v4, ErhaiBoardParams};
use crate::crypto::{sha256, to_hex, Sha256};
use crate::gpt::{active_slot_info, detect_active_slot, mark_slot_successful};

fn write_verified(image_path: &Path, target_path: &Path) -> Result<String, String> {
    let data = fs::read(image_path).map_err(|e| format!("read {}: {e}", image_path.display()))?;
    let expected = sha256(&data);

    let mut dst = OpenOptions::new()
        .read(true)
        .write(true)
        .open(target_path)
        .map_err(|e| format!("open {}: {e}", target_path.display()))?;
    dst.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek {}: {e}", target_path.display()))?;
    dst.write_all(&data)
        .map_err(|e| format!("write {}: {e}", target_path.display()))?;
    dst.sync_all()
        .map_err(|e| format!("fsync {}: {e}", target_path.display()))?;

    dst.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek readback {}: {e}", target_path.display()))?;
    let mut hasher = Sha256::new();
    let mut remaining = data.len();
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        dst.read_exact(&mut buf[..to_read])
            .map_err(|e| format!("readback {}: {e}", target_path.display()))?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read;
    }
    let actual = hasher.finalize();
    if actual != expected {
        return Err(format!(
            "SHA-256 readback mismatch on {} (expected {}, got {})",
            target_path.display(),
            to_hex(&expected),
            to_hex(&actual)
        ));
    }
    Ok(to_hex(&expected))
}

const MISC_VIRTUAL_AB_OFFSET: u64 = 32 * 1024;
const MISC_VIRTUAL_AB_MAGIC: u32 = 0x5674_0AB0;

fn read_misc_snapshot_status(misc_path: &Path, active_slot: char) -> Result<&'static str, String> {
    if active_slot != 'a' && active_slot != 'b' {
        return Err(format!("Unsupported slot '{active_slot}'"));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .open(misc_path)
        .map_err(|e| format!("open {}: {e}", misc_path.display()))?;
    f.seek(SeekFrom::Start(MISC_VIRTUAL_AB_OFFSET))
        .map_err(|e| format!("seek {}: {e}", misc_path.display()))?;
    let mut buf = [0u8; 7];
    f.read_exact(&mut buf)
        .map_err(|e| format!("read {}: {e}", misc_path.display()))?;
    let version = buf[0];
    let magic = u32::from_le_bytes(buf[1..5].try_into().unwrap());
    let status = buf[5];
    let source = buf[6];
    if version != 2 || magic != MISC_VIRTUAL_AB_MAGIC {
        return Ok("none");
    }
    let active_idx: u8 = if active_slot == 'a' { 0 } else { 1 };
    if status == 2 && source == active_idx {
        return Ok("none");
    }
    Ok(match status {
        0 => "none",
        1 => "unknown",
        2 => "snapshotted",
        3 => "merging",
        4 => "cancelled",
        _ => "unknown",
    })
}

fn flag_val(args: &[String], flag: &str) -> Result<String, String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .ok_or_else(|| format!("Missing required flag {flag}"))
}

fn opt_flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).ok_or_else(|| {
        "Usage: erhai-rehook <detect-slot|slot-status|snapshot-status|mark-slot|verify-stock|verify-avb|inject|check-arb|write-verified> [args]"
            .to_string()
    })?;
    let rest = &args[1..];
    match cmd {
        "detect-slot" => {
            let dev = PathBuf::from(flag_val(rest, "--gpt-dev")?);
            let slot = detect_active_slot(&dev)?;
            println!("{slot}");
            Ok(())
        }
        "slot-status" => {
            let dev = PathBuf::from(flag_val(rest, "--gpt-dev")?);
            let (slot, successful, tries) = active_slot_info(&dev)?;
            println!(
                "active={slot} successful={} tries={tries}",
                if successful { "yes" } else { "no" }
            );
            Ok(())
        }
        "snapshot-status" => {
            let dev = PathBuf::from(flag_val(rest, "--misc-dev")?);
            let slot_str = flag_val(rest, "--slot")?;
            let slot = slot_str.chars().next().filter(|_| slot_str.len() == 1).ok_or("Invalid --slot")?;
            let st = read_misc_snapshot_status(&dev, slot)?;
            println!("{st}");
            Ok(())
        }
        "mark-slot" => {
            let dev = PathBuf::from(flag_val(rest, "--gpt-dev")?);
            let slot_str = flag_val(rest, "--slot")?;
            let slot = slot_str.chars().next().filter(|_| slot_str.len() == 1).ok_or("Invalid --slot")?;
            let changed = mark_slot_successful(&dev, slot)?;
            println!(
                "{}",
                if changed {
                    format!("boot_{slot} marked successful in both GPT copies")
                } else {
                    format!("boot_{slot} already marked successful")
                }
            );
            Ok(())
        }
        "verify-stock" => {
            let path = PathBuf::from(flag_val(rest, "--boot")?);
            let data = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let parsed = parse_pure_android_v4(&data)?;
            println!(
                "OK: pure stock Android v4 (kernel={} B, ramdisk={} B, avb={})",
                parsed.kernel.len(),
                parsed.ramdisk.len(),
                parsed.avb.is_some()
            );
            Ok(())
        }
        "verify-avb" => {
            let path = PathBuf::from(flag_val(rest, "--boot")?);
            let data = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let avb = parse_avb_footer(&data)?
                .ok_or_else(|| format!("{} lacks a valid AVB footer", path.display()))?;
            println!(
                "OK: valid AVB footer (partition_size={}, original_size={}, rollback={})",
                avb.partition_size, avb.original_size, avb.rollback_index
            );
            Ok(())
        }
        "inject" => {
            let stock_path = PathBuf::from(flag_val(rest, "--stock-boot")?);
            let stage0_path = PathBuf::from(flag_val(rest, "--stage0")?);
            let uefi_path = PathBuf::from(flag_val(rest, "--uefi")?);
            let slot = flag_val(rest, "--slot")?;
            if slot != "a" && slot != "b" {
                return Err(format!("Unsupported --slot '{slot}'"));
            }
            let expected_size: usize = flag_val(rest, "--expected-size")?
                .parse()
                .map_err(|_| "Invalid --expected-size integer")?;
            let out_path = PathBuf::from(flag_val(rest, "-o")?);
            let manifest_path = opt_flag_val(rest, "--manifest").map(PathBuf::from);

            let stock_data = fs::read(&stock_path).map_err(|e| format!("read {}: {e}", stock_path.display()))?;
            let stage0_data = fs::read(&stage0_path).map_err(|e| format!("read {}: {e}", stage0_path.display()))?;
            let uefi_data = fs::read(&uefi_path).map_err(|e| format!("read {}: {e}", uefi_path.display()))?;
            let orig_sha = to_hex(&sha256(&stock_data));

            let board = ErhaiBoardParams::default();
            let (sealed, out_sha) = inject_stage0_v4(&stock_data, &stage0_data, &uefi_data, &board, expected_size)?;
            fs::write(&out_path, &sealed).map_err(|e| format!("write {}: {e}", out_path.display()))?;
            if let Some(mpath) = manifest_path {
                let json = format!(
                    "{{\n  \"schema\": 1,\n  \"slot\": \"{slot}\",\n  \"partition\": \"boot_{slot}\",\n  \"partition_size\": {expected_size},\n  \"orig_sha256\": \"{orig_sha}\",\n  \"output_sha256\": \"{out_sha}\"\n}}\n"
                );
                fs::write(&mpath, json).map_err(|e| format!("write {}: {e}", mpath.display()))?;
            }
            println!("{out_sha}  {}", out_path.display());
            Ok(())
        }
        "check-arb" => {
            let stock = PathBuf::from(flag_val(rest, "--stock-abl")?);
            let target = PathBuf::from(flag_val(rest, "--target-abl")?);
            let (s_info, t_info) = check_abl_arb_compatibility(&stock, &target)?;
            println!(
                "OK: ARB rollback_version matches ({}, stock={}, target={})",
                s_info.rollback_version, s_info.source, t_info.source
            );
            Ok(())
        }
        "write-verified" => {
            let image = PathBuf::from(flag_val(rest, "--image")?);
            let target = PathBuf::from(flag_val(rest, "--target")?);
            let digest = write_verified(&image, &target)?;
            println!("OK: wrote and verified {} ({digest})", target.display());
            Ok(())
        }
        _ => Err(format!("Unknown subcommand '{cmd}'")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("erhai-rehook: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arb::parse_abl_arb;
    use crate::bootimg::{PAGE, STAGE0_META_BYTES, STAGE0_META_MAGIC, STAGE0_STACK_BYTES, V4_HEADER_BYTES};
    use crate::crypto::crc32;
    use crate::gpt::{detect_active_slot_from_file, mark_slot_successful_in_file, MARKED_BYTE, SECTOR_SIZE};
    use std::io::Cursor;

    fn make_fake_stage0() -> Vec<u8> {
        let mut s = vec![0x1f, 0x20, 0x03, 0xd5].repeat(16);
        s.extend_from_slice(STAGE0_META_MAGIC);
        s.resize(s.len() + STAGE0_META_BYTES - 16 + STAGE0_STACK_BYTES, 0);
        s
    }

    fn make_fake_kernel() -> Vec<u8> {
        let mut k = vec![0x42u8; 64 * 1024];
        k[0..2].copy_from_slice(b"MZ");
        k[4..8].copy_from_slice(&0x1400_0010u32.to_le_bytes());
        k[16..24].copy_from_slice(&(128u64 * 1024).to_le_bytes());
        k[56..60].copy_from_slice(b"ARMd");
        k
    }

    fn make_fake_shim() -> Vec<u8> {
        let len = 64usize * 1024;
        let mut s = vec![0x33u8; len];
        s[0..4].copy_from_slice(&0x1400_0010u32.to_le_bytes());
        s[16..24].copy_from_slice(&(len as u64).to_le_bytes());
        s[56..60].copy_from_slice(b"ARMd");
        s
    }

    fn make_stock_v4_image() -> Vec<u8> {
        let k = make_fake_kernel();
        let mut img = vec![0u8; PAGE];
        img[0..8].copy_from_slice(b"ANDROID!");
        img[8..12].copy_from_slice(&(k.len() as u32).to_le_bytes());
        img[12..16].copy_from_slice(&0u32.to_le_bytes());
        img[20..24].copy_from_slice(&(V4_HEADER_BYTES as u32).to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        img.extend_from_slice(&k);
        img
    }

    fn build_gpt_disk(boot_a_slot_byte: u8, boot_b_slot_byte: u8) -> Vec<u8> {
        let total_sectors = 16usize;
        let last_lba = (total_sectors - 1) as u64;
        let entry_count = 32usize;
        let entry_size = 128usize;
        let mut entries = vec![0u8; entry_count * entry_size];

        let mut put_part = |idx: usize, name: &str, first: u64, last: u64, slot_byte: u8| {
            let off = idx * entry_size;
            entries[off..off + 16].fill(0xAA);
            entries[off + 16..off + 32].fill((idx + 1) as u8);
            entries[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            entries[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
            entries[off + 48 + 6] = slot_byte;
            for (i, u) in name.encode_utf16().enumerate() {
                entries[off + 56 + i * 2..off + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
        };
        put_part(0, "boot_a", 6, 7, boot_a_slot_byte);
        put_part(1, "boot_b", 8, 9, boot_b_slot_byte);

        let entries_crc = crc32(&entries);
        let make_hdr = |lba: u64, other: u64, entries_lba: u64| -> Vec<u8> {
            let mut h = vec![0u8; SECTOR_SIZE];
            h[0..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&lba.to_le_bytes());
            h[32..40].copy_from_slice(&other.to_le_bytes());
            h[40..48].copy_from_slice(&6u64.to_le_bytes());
            h[48..56].copy_from_slice(&12u64.to_le_bytes());
            h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
            h[80..84].copy_from_slice(&(entry_count as u32).to_le_bytes());
            h[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
            h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
            let hcrc = crc32(&h[..92]);
            h[16..20].copy_from_slice(&hcrc.to_le_bytes());
            h
        };

        let mut disk = vec![0u8; total_sectors * SECTOR_SIZE];
        disk[SECTOR_SIZE..2 * SECTOR_SIZE].copy_from_slice(&make_hdr(1, last_lba, 2));
        disk[2 * SECTOR_SIZE..3 * SECTOR_SIZE].copy_from_slice(&entries);
        disk[(total_sectors - 2) * SECTOR_SIZE..(total_sectors - 1) * SECTOR_SIZE].copy_from_slice(&entries);
        disk[(total_sectors - 1) * SECTOR_SIZE..total_sectors * SECTOR_SIZE]
            .copy_from_slice(&make_hdr(last_lba, 1, (total_sectors - 2) as u64));
        disk
    }

    #[test]
    fn test_inject_and_anti_nesting_rejection() {
        let stock = make_stock_v4_image();
        let stage0 = make_fake_stage0();
        let shim = make_fake_shim();
        let board = ErhaiBoardParams::default();
        let capacity = 8 * 1024 * 1024;

        let (hooked, _sha) = inject_stage0_v4(&stock, &stage0, &shim, &board, capacity).expect("first inject");
        assert_eq!(hooked.len(), capacity);
        let avb = parse_avb_footer(&hooked).expect("parse avb").expect("avb present");
        assert_eq!(avb.partition_size, capacity);

        // Redline #3: second injection on already-hooked image MUST fail.
        let err = inject_stage0_v4(&hooked, &stage0, &shim, &board, capacity).unwrap_err();
        assert!(err.contains("Refusing nested Stage 0 injection"), "unexpected err: {err}");
    }

    #[test]
    fn test_gpt_dual_slot_detect_and_mark_and_refuse_inactive() {
        // Slot B active (0x3F), slot A inactive (0x7B)
        let mut cursor = Cursor::new(build_gpt_disk(0x7B, 0x3F));
        assert_eq!(detect_active_slot_from_file(&mut cursor, SECTOR_SIZE).unwrap(), 'b');

        // Refuses marking inactive slot A
        let err = mark_slot_successful_in_file(&mut cursor, 'a', SECTOR_SIZE).unwrap_err();
        assert!(err.contains("slot A is not active"), "unexpected err: {err}");

        // Marks active slot B
        assert!(mark_slot_successful_in_file(&mut cursor, 'b', SECTOR_SIZE).unwrap());
        // Second call is a no-op
        assert!(!mark_slot_successful_in_file(&mut cursor, 'b', SECTOR_SIZE).unwrap());
        let (p, b) = gpt::read_verified_pair(&mut cursor, SECTOR_SIZE).unwrap();
        assert_eq!(p.find_partition("boot_b").unwrap().3, MARKED_BYTE);
        assert_eq!(b.find_partition("boot_b").unwrap().3, MARKED_BYTE);
        assert_eq!(p.find_partition("boot_a").unwrap().3, 0x7B);
    }

    #[test]
    fn test_arb_parser_and_mismatch_block() {
        let make_elf_with_ou = |sw_id_hex: &str| {
            let mut elf = vec![0u8; 256];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 2; // 64-bit
            elf[5] = 1; // little-endian
            let ou = format!("01 {sw_id_hex} SW_ID");
            elf[128..128 + ou.len()].copy_from_slice(ou.as_bytes());
            elf
        };
        let c17_v1 = make_elf_with_ou("000000010000001C");
        let c16_v1 = make_elf_with_ou("000000010000001C");
        let c17_v2 = make_elf_with_ou("000000020000001C");

        assert_eq!(parse_abl_arb(&c17_v1).unwrap().rollback_version, 1);
        assert_eq!(parse_abl_arb(&c17_v2).unwrap().rollback_version, 2);

        let dir = env::temp_dir().join("erhai_rehook_arb_test");
        let _ = fs::create_dir_all(&dir);
        let p17_v1 = dir.join("abl17_v1.img");
        let p16_v1 = dir.join("abl16_v1.img");
        let p17_v2 = dir.join("abl17_v2.img");
        fs::write(&p17_v1, &c17_v1).unwrap();
        fs::write(&p16_v1, &c16_v1).unwrap();
        fs::write(&p17_v2, &c17_v2).unwrap();

        // Matching ARB passes
        assert!(check_abl_arb_compatibility(&p17_v1, &p16_v1).is_ok());
        // Higher ARB in stock MUST block
        let err = check_abl_arb_compatibility(&p17_v2, &p16_v1).unwrap_err();
        assert!(err.contains("ARB ROLLBACK VERSION MISMATCH"), "unexpected err: {err}");
        // Unparseable ELF fails closed
        let mut bare_elf = vec![0u8; 128];
        bare_elf[0..4].copy_from_slice(b"\x7fELF");
        bare_elf[4] = 2;
        bare_elf[5] = 1;
        assert!(parse_abl_arb(&bare_elf).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_verified_roundtrip() {
        let dir = env::temp_dir().join("erhai_rehook_wv_test");
        let _ = fs::create_dir_all(&dir);
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");
        fs::write(&src, vec![0x5Au8; 16384]).unwrap();
        fs::write(&dst, vec![0x00u8; 16384]).unwrap();
        let sha = write_verified(&src, &dst).expect("write_verified");
        assert_eq!(sha, to_hex(&sha256(&vec![0x5Au8; 16384])));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_misc_snapshot_status() {
        let dir = env::temp_dir().join("erhai_rehook_misc_test");
        let _ = fs::create_dir_all(&dir);
        let misc = dir.join("misc.img");
        let mut buf = vec![0u8; 64 * 1024];
        let off = 32 * 1024;
        buf[off] = 2;
        buf[off + 1..off + 5].copy_from_slice(&MISC_VIRTUAL_AB_MAGIC.to_le_bytes());
        buf[off + 5] = 0; // NONE
        buf[off + 6] = 0;
        fs::write(&misc, &buf).unwrap();
        assert_eq!(read_misc_snapshot_status(&misc, 'a').unwrap(), "none");

        buf[off + 5] = 3; // MERGING
        fs::write(&misc, &buf).unwrap();
        assert_eq!(read_misc_snapshot_status(&misc, 'b').unwrap(), "merging");

        buf[off + 5] = 2; // SNAPSHOTTED from slot 0 (a)
        buf[off + 6] = 0;
        fs::write(&misc, &buf).unwrap();
        assert_eq!(read_misc_snapshot_status(&misc, 'b').unwrap(), "snapshotted");
        assert_eq!(read_misc_snapshot_status(&misc, 'a').unwrap(), "none");
        let _ = fs::remove_dir_all(&dir);
    }
}
