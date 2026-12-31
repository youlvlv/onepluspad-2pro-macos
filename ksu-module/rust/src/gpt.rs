// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Dual-slot GPT reader and A/B attribute bit updater with backup-first write, readback, and rollback.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::crc32;

pub const SECTOR_SIZE: usize = 4096;
const HEADER_MIN_SIZE: usize = 92;
const ENTRY_MIN_SIZE: usize = 128;
const SLOT_ATTR_BYTE_OFFSET: usize = 48 + 6; // byte 6 of attributes (bits 48..55)
const ACTIVE_BIT: u8 = 1 << 2; // bit 50 overall
pub const MARKED_BYTE: u8 = 0x7F; // priority=3, active=1, tries=7, successful=1, unbootable=0

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptCopy {
    pub lba: u64,
    pub other_lba: u64,
    pub header_size: usize,
    pub entries_lba: u64,
    pub entry_count: usize,
    pub entry_size: usize,
    pub header: Vec<u8>,
    pub entries: Vec<u8>,
}

impl GptCopy {
    pub fn find_partition(&self, name: &str) -> Result<(usize, u64, u64, u8), String> {
        let mut found = None;
        for idx in 0..self.entry_count {
            let off = idx * self.entry_size;
            let entry = &self.entries[off..off + self.entry_size];
            let decoded = decode_utf16le_name(&entry[56..128]);
            if decoded == name {
                if found.is_some() {
                    return Err(format!("GPT contains duplicate partition '{name}'"));
                }
                let first = u64::from_le_bytes(entry[32..40].try_into().unwrap());
                let last = u64::from_le_bytes(entry[40..48].try_into().unwrap());
                let slot_byte = entry[SLOT_ATTR_BYTE_OFFSET];
                found = Some((idx + 1, first, last, slot_byte));
            }
        }
        found.ok_or_else(|| format!("GPT is missing partition '{name}'"))
    }

    pub fn with_slot_byte(&self, part_num: usize, value: u8) -> Self {
        let mut entries = self.entries.clone();
        let off = (part_num - 1) * self.entry_size + SLOT_ATTR_BYTE_OFFSET;
        entries[off] = value;

        let entries_bytes = self.entry_count * self.entry_size;
        let entries_crc = crc32(&entries[..entries_bytes]);

        let mut header = self.header.clone();
        header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        header[16..20].fill(0);
        let hdr_crc = crc32(&header[..self.header_size]);
        header[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

        Self {
            header,
            entries,
            ..self.clone()
        }
    }
}

fn decode_utf16le_name(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn read_sectors<F: Read + Seek>(file: &mut F, lba: u64, count: usize, sector: usize) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(lba * sector as u64))
        .map_err(|e| format!("seek sector {lba}: {e}"))?;
    let mut buf = vec![0u8; count * sector];
    file.read_exact(&mut buf)
        .map_err(|e| format!("read sector {lba}: {e}"))?;
    Ok(buf)
}

fn write_sectors<F: Write + Seek>(file: &mut F, lba: u64, data: &[u8], sector: usize) -> Result<(), String> {
    file.seek(SeekFrom::Start(lba * sector as u64))
        .map_err(|e| format!("seek sector {lba}: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("write sector {lba}: {e}"))?;
    file.flush().map_err(|e| format!("flush sector {lba}: {e}"))
}

pub fn read_copy<F: Read + Seek>(file: &mut F, lba: u64, sector: usize) -> Result<GptCopy, String> {
    let header = read_sectors(file, lba, 1, sector)?;
    if &header[0..8] != b"EFI PART" {
        return Err(format!("GPT header at sector {lba} missing EFI PART signature"));
    }
    let header_size = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    let stored_crc = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let my_lba = u64::from_le_bytes(header[24..32].try_into().unwrap());
    let other_lba = u64::from_le_bytes(header[32..40].try_into().unwrap());
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let entry_count = u32::from_le_bytes(header[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(header[84..88].try_into().unwrap()) as usize;
    let stored_entries_crc = u32::from_le_bytes(header[88..92].try_into().unwrap());

    if header_size < HEADER_MIN_SIZE || header_size > sector || my_lba != lba || entry_size < ENTRY_MIN_SIZE {
        return Err(format!("GPT header at sector {lba} has invalid bounds"));
    }
    let mut hdr_check = header[..header_size].to_vec();
    hdr_check[16..20].fill(0);
    if crc32(&hdr_check) != stored_crc {
        return Err(format!("GPT header CRC mismatch at sector {lba}"));
    }

    let entries_bytes = entry_count * entry_size;
    let entry_sectors = (entries_bytes + sector - 1) / sector;
    let entries = read_sectors(file, entries_lba, entry_sectors, sector)?;
    if crc32(&entries[..entries_bytes]) != stored_entries_crc {
        return Err(format!("GPT entries CRC mismatch at sector {entries_lba}"));
    }

    Ok(GptCopy {
        lba,
        other_lba,
        header_size,
        entries_lba,
        entry_count,
        entry_size,
        header,
        entries,
    })
}

pub fn read_verified_pair<F: Read + Seek>(file: &mut F, sector: usize) -> Result<(GptCopy, GptCopy), String> {
    let primary = read_copy(file, 1, sector)?;
    let backup = read_copy(file, primary.other_lba, sector)?;
    if backup.other_lba != 1 {
        return Err("Primary and backup GPT headers do not point at each other".into());
    }
    if primary.entries != backup.entries {
        return Err("Primary and backup GPT partition entries differ".into());
    }
    Ok((primary, backup))
}

pub fn detect_active_slot_from_file<F: Read + Seek>(file: &mut F, sector: usize) -> Result<char, String> {
    let (primary, _) = read_verified_pair(file, sector)?;
    let (_, _, _, byte_a) = primary.find_partition("boot_a")?;
    let (_, _, _, byte_b) = primary.find_partition("boot_b")?;
    let a_active = (byte_a & ACTIVE_BIT) != 0;
    let b_active = (byte_b & ACTIVE_BIT) != 0;
    if a_active == b_active {
        return Err(format!(
            "Cannot determine unique active slot (boot_a active={a_active}, boot_b active={b_active})"
        ));
    }
    Ok(if a_active { 'a' } else { 'b' })
}

pub fn detect_active_slot(path: &Path) -> Result<char, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    detect_active_slot_from_file(&mut file, SECTOR_SIZE)
}

pub fn active_slot_info(path: &Path) -> Result<(char, bool, u8), String> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let (primary, _) = read_verified_pair(&mut file, SECTOR_SIZE)?;
    let (_, _, _, byte_a) = primary.find_partition("boot_a")?;
    let (_, _, _, byte_b) = primary.find_partition("boot_b")?;
    let a_active = (byte_a & ACTIVE_BIT) != 0;
    let b_active = (byte_b & ACTIVE_BIT) != 0;
    if a_active == b_active {
        return Err(format!(
            "Cannot determine unique active slot (boot_a active={a_active}, boot_b active={b_active})"
        ));
    }
    let (slot, byte) = if a_active { ('a', byte_a) } else { ('b', byte_b) };
    let successful = (byte & 0x40) != 0;
    let tries = (byte >> 3) & 0x07;
    Ok((slot, successful, tries))
}

pub fn mark_slot_successful_in_file<F: Read + Write + Seek>(
    file: &mut F,
    slot: char,
    sector: usize,
) -> Result<bool, String> {
    if slot != 'a' && slot != 'b' {
        return Err(format!("Unsupported slot '{slot}'; expected 'a' or 'b'"));
    }
    let other_slot = if slot == 'a' { 'b' } else { 'a' };
    let (primary, backup) = read_verified_pair(file, sector)?;
    let (part_num, _, _, cur_byte) = primary.find_partition(&format!("boot_{slot}"))?;
    let (_, _, _, other_byte) = primary.find_partition(&format!("boot_{other_slot}"))?;

    // Safety Redline #4: never mark an inactive slot as successful.
    if (cur_byte & ACTIVE_BIT) == 0 || (other_byte & ACTIVE_BIT) != 0 {
        return Err(format!("Refusing to mark boot_{slot}: slot {} is not active", slot.to_ascii_uppercase()));
    }
    if cur_byte == MARKED_BYTE {
        return Ok(false);
    }

    let new_backup = backup.with_slot_byte(part_num, MARKED_BYTE);
    let new_primary = primary.with_slot_byte(part_num, MARKED_BYTE);

    // Backup copy first, verify readback, then primary copy, verify both.
    write_copy(file, &new_backup, part_num, sector)?;
    if read_copy(file, backup.lba, sector)? != new_backup {
        let _ = write_copy(file, &backup, part_num, sector);
        return Err("Backup GPT readback mismatch; rolled back".into());
    }
    write_copy(file, &new_primary, part_num, sector)?;
    if read_copy(file, primary.lba, sector)? != new_primary {
        let _ = write_copy(file, &primary, part_num, sector);
        let _ = write_copy(file, &backup, part_num, sector);
        return Err("Primary GPT readback mismatch; rolled back".into());
    }
    Ok(true)
}

fn write_copy<F: Write + Seek>(file: &mut F, copy: &GptCopy, part_num: usize, sector: usize) -> Result<(), String> {
    let entry_sector_idx = ((part_num - 1) * copy.entry_size + SLOT_ATTR_BYTE_OFFSET) / sector;
    let start = entry_sector_idx * sector;
    write_sectors(
        file,
        copy.entries_lba + entry_sector_idx as u64,
        &copy.entries[start..start + sector],
        sector,
    )?;
    write_sectors(file, copy.lba, &copy.header, sector)?;
    Ok(())
}

pub fn mark_slot_successful(path: &Path, slot: char) -> Result<bool, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let changed = mark_slot_successful_in_file(&mut file, slot, SECTOR_SIZE)?;
    file.sync_all().map_err(|e| format!("fsync {}: {e}", path.display()))?;
    Ok(changed)
}
