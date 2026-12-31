// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Pure-Rust Android boot v4 parser, anti-nesting guard, Stage 0 + BootShim injector,
//! and AVB v2 SHA-256 hash footer parser/builder matching tools/boot-hook.py.

use crate::crypto::{sha256, to_hex, Sha256};

pub const PAGE: usize = 4096;
pub const SHIM_ALIGN: usize = 2 << 20;
pub const BRANCH_LIMIT: usize = 1 << 27;
pub const V4_HEADER_BYTES: usize = 1584;
pub const STAGE0_META_MAGIC: &[u8; 16] = b"STAGE0-META-V1\0\0";
pub const STAGE0_META_BYTES: usize = 272;
pub const STAGE0_STACK_BYTES: usize = 8192;
pub const STAGE0_LIMIT: usize = 65536;

#[derive(Clone, Debug)]
pub struct ErhaiBoardParams {
    pub kernel_load: u64,
    pub initrd_top: u64,
    pub dtb_window: u64,
    pub boot_bytes: usize,
    pub spmi_core: u64,
    pub spmi_cnfg: u64,
    pub spmi_obsv: u64,
    pub spmi_chnl: u64,
    pub mailbox_base: u64,
    pub splash_base: u64,
    pub splash_size: u64,
    pub pon_ppid: u16,
    pub gpio_ppid: u16,
    pub sdam_ppid: u16,
    pub sdam_offset: u8,
    pub pon_power_bit: u8,
    pub pon_vol_up_bit: u8,
    pub pon_vol_down_bit: u8,
    pub gpio_vol_up_bit: u8,
    pub gpio_vol_down_bit: u8,
    pub sdam_stage_offset: u8,
    pub charger_args: &'static str,
    pub recovery_args: &'static str,
}

impl Default for ErhaiBoardParams {
    /// Exact SM8750 Erhai board parameters from boards/erhai/board.toml and boards/erhai/gop.toml.
    fn default() -> Self {
        Self {
            kernel_load: 0xa800_0000,
            initrd_top: 0xb7ff_f000,
            dtb_window: 0x0020_1000,
            boot_bytes: 0x0600_0000,
            spmi_core: 0x0c40_0000,
            spmi_cnfg: 0x0c42_d000,
            spmi_obsv: 0x0c44_0000,
            spmi_chnl: 0x0c50_0000,
            mailbox_base: 0x9cb0_0000,
            splash_base: 0xfc80_0000,
            splash_size: 0x02b0_0000,
            pon_ppid: 0x013,
            gpio_ppid: 0x18d,
            sdam_ppid: 0x071,
            sdam_offset: 0x50,
            pon_power_bit: 0x80,
            pon_vol_up_bit: 0x40,
            pon_vol_down_bit: 0x00,
            gpio_vol_up_bit: 0x00,
            gpio_vol_down_bit: 0x01,
            sdam_stage_offset: 0x70,
            charger_args: "oplusboot.mode=charger androidboot.mode=charger",
            recovery_args: "oplusboot.mode=recovery androidboot.mode=recovery",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AvbFooterInfo {
    pub original_size: usize,
    pub partition_size: usize,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub flags: u32,
    pub props: Vec<(String, String)>,
}

pub fn align_up(size: usize, boundary: usize) -> usize {
    (size + boundary - 1) / boundary * boundary
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

fn u32_be(data: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(data[off..off + 4].try_into().unwrap())
}

fn u64_be(data: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(data[off..off + 8].try_into().unwrap())
}

/// Parse and SHA-256 verify an AVB v2 footer (`AVBf` + `AVB0`).
pub fn parse_avb_footer(data: &[u8]) -> Result<Option<AvbFooterInfo>, String> {
    if data.len() < 64 || &data[data.len() - 64..data.len() - 60] != b"AVBf" {
        return Ok(None);
    }
    let f = &data[data.len() - 64..];
    let orig_size = u64_be(f, 12) as usize;
    let vb_off = u64_be(f, 20) as usize;
    let vb_size = u64_be(f, 28) as usize;
    if orig_size == 0 || orig_size > vb_off || vb_size < 256 || vb_off + vb_size > data.len() - 64 {
        return Err("Invalid AVB footer bounds".into());
    }
    let vb = &data[vb_off..vb_off + vb_size];
    if &vb[0..4] != b"AVB0" {
        return Err("AVB footer points to missing AVB0 header".into());
    }
    let auth_size = u64_be(vb, 12) as usize;
    let aux_size = u64_be(vb, 20) as usize;
    let desc_off = u64_be(vb, 96) as usize;
    let desc_size = u64_be(vb, 104) as usize;
    let rollback_index = u64_be(vb, 112);
    let flags = u32_be(vb, 120);
    let rollback_index_location = u32_be(vb, 124);

    if 256 + auth_size + aux_size > vb_size || desc_off + desc_size > aux_size {
        return Err("Invalid AVB authentication/auxiliary descriptor bounds".into());
    }

    let mut pos = 256 + auth_size + desc_off;
    let end = pos + desc_size;
    let mut props = Vec::new();
    let mut saw_boot_hash = false;

    while pos < end {
        if end - pos < 16 {
            return Err("Truncated AVB descriptor header".into());
        }
        let tag = u64_be(vb, pos);
        let num_bytes = u64_be(vb, pos + 8) as usize;
        pos += 16;
        if num_bytes % 8 != 0 || num_bytes > end - pos {
            return Err("Invalid AVB descriptor length".into());
        }
        let body = &vb[pos..pos + num_bytes];
        pos += num_bytes;

        if tag == 0 {
            if num_bytes < 16 {
                return Err("Truncated AVB property descriptor".into());
            }
            let klen = u64_be(body, 0) as usize;
            let vlen = u64_be(body, 8) as usize;
            let kend = 16 + klen;
            let vend = kend + 1 + vlen;
            if klen == 0 || vend >= num_bytes || body[kend] != 0 || body[vend] != 0 {
                return Err("Malformed AVB property descriptor".into());
            }
            let key = std::str::from_utf8(&body[16..kend])
                .map_err(|_| "Invalid UTF-8 in AVB property key")?
                .to_string();
            let val = std::str::from_utf8(&body[kend + 1..vend])
                .map_err(|_| "Invalid UTF-8 in AVB property value")?
                .to_string();
            props.push((key, val));
        } else if tag == 2 {
            if num_bytes < 116 || saw_boot_hash {
                return Err("Invalid or duplicate AVB hash descriptor".into());
            }
            let img_len = u64_be(body, 0) as usize;
            let hash_alg_raw = &body[8..40];
            let nul = hash_alg_raw.iter().position(|&b| b == 0).unwrap_or(32);
            let hash_alg = std::str::from_utf8(&hash_alg_raw[..nul]).unwrap_or("");
            let nlen = u32_be(body, 40) as usize;
            let slen = u32_be(body, 44) as usize;
            let dlen = u32_be(body, 48) as usize;
            let nend = 116 + nlen;
            let send = nend + slen;
            let dend = send + dlen;
            if img_len != orig_size || nlen == 0 || dend > num_bytes || hash_alg != "sha256" || dlen != 32 {
                return Err("Invalid AVB hash descriptor fields".into());
            }
            let part_name = std::str::from_utf8(&body[116..nend])
                .map_err(|_| "Invalid UTF-8 in AVB partition name")?;
            if part_name != "boot" {
                return Err(format!("Expected AVB partition 'boot', got '{part_name}'"));
            }
            let mut h = Sha256::new();
            h.update(&body[nend..send]);
            h.update(&data[..orig_size]);
            let digest = h.finalize();
            if digest[..] != body[send..dend] {
                return Err("AVB payload SHA-256 digest mismatch".into());
            }
            saw_boot_hash = true;
        }
    }
    if !saw_boot_hash {
        return Err("AVB footer missing boot hash descriptor".into());
    }
    Ok(Some(AvbFooterInfo {
        original_size: orig_size,
        partition_size: data.len(),
        rollback_index,
        rollback_index_location,
        flags,
        props,
    }))
}

pub struct PureAndroidV4 {
    pub header: Vec<u8>,
    pub kernel: Vec<u8>,
    pub ramdisk: Vec<u8>,
    pub avb: Option<AvbFooterInfo>,
}

/// Safety Redline #3: verify input is a pure stock Android boot v4 image with NO Stage 0 metadata.
pub fn parse_pure_android_v4(data: &[u8]) -> Result<PureAndroidV4, String> {
    let avb = parse_avb_footer(data)?;
    let body = match &avb {
        Some(a) => &data[..a.original_size],
        None => data,
    };
    if body.len() < PAGE || &body[0..8] != b"ANDROID!" {
        return Err("Not an Android boot image (missing ANDROID! magic)".into());
    }
    let version = u32_le(body, 40);
    if version != 4 {
        return Err(format!("Expected Android boot header v4, got v{version}"));
    }
    let kernel_size = u32_le(body, 8) as usize;
    let ramdisk_size = u32_le(body, 12) as usize;
    let header_size = u32_le(body, 20) as usize;
    if header_size != V4_HEADER_BYTES {
        return Err(format!("Expected v4 header size {V4_HEADER_BYTES}, got {header_size}"));
    }
    let sig_size = u32_le(body, V4_HEADER_BYTES - 4) as usize;
    let ramdisk_off = PAGE + align_up(kernel_size, PAGE);
    let end = ramdisk_off + align_up(ramdisk_size, PAGE) + align_up(sig_size, PAGE);
    if end > body.len() {
        return Err("Truncated Android v4 boot image sections".into());
    }
    // Anti-nesting check: reject if Stage 0 metadata magic appears anywhere in body.
    if find_subslice(body, STAGE0_META_MAGIC).is_some() {
        return Err("Refusing nested Stage 0 injection: image already contains Stage 0 metadata".into());
    }
    let kernel = body[PAGE..PAGE + kernel_size].to_vec();
    if kernel.len() < 64 || &kernel[56..60] != b"ARMd" {
        return Err("Kernel is not an uncompressed arm64 Image (missing ARMd magic)".into());
    }
    let code1 = u32_le(&kernel, 4);
    if (code1 >> 26) != 0b000101 {
        return Err("Android kernel code1 is not an unconditional branch to primary_entry".into());
    }
    let image_size = u64_le(&kernel, 16) as usize;
    if image_size < kernel.len() {
        return Err("Android kernel image_size is smaller than file size".into());
    }
    let ramdisk = body[ramdisk_off..ramdisk_off + ramdisk_size].to_vec();
    Ok(PureAndroidV4 {
        header: body[..header_size].to_vec(),
        kernel,
        ramdisk,
        avb,
    })
}

fn validate_stage0(stage0: &[u8]) -> Result<usize, String> {
    if stage0.len() <= STAGE0_META_BYTES + STAGE0_STACK_BYTES || stage0.len() > STAGE0_LIMIT || stage0.len() % 4 != 0 {
        return Err(format!("Invalid stage0 binary length ({})", stage0.len()));
    }
    let pos = find_subslice(stage0, STAGE0_META_MAGIC)
        .ok_or_else(|| "stage0 metadata marker not found".to_string())?;
    if find_subslice(&stage0[pos + 1..], STAGE0_META_MAGIC).is_some() {
        return Err("Multiple stage0 metadata markers found".into());
    }
    if pos % 16 != 0 || pos + STAGE0_META_BYTES + STAGE0_STACK_BYTES > stage0.len() {
        return Err("stage0 metadata alignment/bounds invalid".into());
    }
    Ok(pos)
}

fn extract_bootshim(uefi_raw: &[u8]) -> Result<Vec<u8>, String> {
    let avb = parse_avb_footer(uefi_raw)?;
    let body = match &avb {
        Some(a) => &uefi_raw[..a.original_size],
        None => uefi_raw,
    };
    let shim = if body.len() >= PAGE && &body[0..8] == b"ANDROID!" {
        let ver = u32_le(body, 40);
        if ver == 2 || ver == 4 {
            let ksize = u32_le(body, 8) as usize;
            if PAGE + ksize > body.len() {
                return Err("Truncated UEFI boot container".into());
            }
            body[PAGE..PAGE + ksize].to_vec()
        } else {
            return Err(format!("Unsupported UEFI container version v{ver}"));
        }
    } else {
        body.to_vec()
    };
    if shim.len() < 64 || &shim[56..60] != b"ARMd" {
        return Err("UEFI payload is not a valid arm64 BootShim image".into());
    }
    Ok(shim)
}

fn pack_stage0_meta(
    stage0: &[u8],
    meta_pos: usize,
    board: &ErhaiBoardParams,
    stage0_off: u64,
    orig_code1: u32,
    uefi_off: u64,
    uefi_size: u64,
    orig_img_size: u64,
    orig_kern_size: u64,
) -> Vec<u8> {
    let mut buf = stage0.to_vec();
    let mut off = meta_pos + 16;
    fn push_bytes(buf: &mut [u8], off: &mut usize, bytes: &[u8]) {
        buf[*off..*off + bytes.len()].copy_from_slice(bytes);
        *off += bytes.len();
    }

    push_bytes(&mut buf, &mut off, &stage0_off.to_le_bytes());
    push_bytes(&mut buf, &mut off, &orig_code1.to_le_bytes());
    push_bytes(&mut buf, &mut off, &1u32.to_le_bytes()); // have_android = 1
    push_bytes(&mut buf, &mut off, &uefi_off.to_le_bytes());
    push_bytes(&mut buf, &mut off, &uefi_size.to_le_bytes());
    push_bytes(&mut buf, &mut off, &orig_img_size.to_le_bytes());
    push_bytes(&mut buf, &mut off, &orig_kern_size.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.spmi_core.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.spmi_cnfg.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.spmi_obsv.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.mailbox_base.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.splash_base.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.splash_size.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.spmi_chnl.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.pon_ppid.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.gpio_ppid.to_le_bytes());
    push_bytes(&mut buf, &mut off, &board.sdam_ppid.to_le_bytes());
    push_bytes(&mut buf, &mut off, &[
        board.sdam_offset,
        board.pon_power_bit,
        board.pon_vol_up_bit,
        board.pon_vol_down_bit,
        board.gpio_vol_up_bit,
        board.gpio_vol_down_bit,
        board.sdam_stage_offset,
    ]);
    off += 11; // padding
    let ca = board.charger_args.as_bytes();
    buf[off..off + ca.len()].copy_from_slice(ca);
    off += 64;
    let ra = board.recovery_args.as_bytes();
    buf[off..off + ra.len()].copy_from_slice(ra);
    buf
}

fn build_avb_sealed(payload: &[u8], capacity: usize, avb: Option<&AvbFooterInfo>) -> Result<Vec<u8>, String> {
    if capacity == 0 || capacity % PAGE != 0 {
        return Err(format!("Partition capacity ({capacity}) must be a positive multiple of {PAGE}"));
    }
    if payload.len() + (1 << 20) > capacity {
        return Err(format!(
            "Hooked boot payload ({} bytes) leaves insufficient room in partition ({capacity} bytes)",
            payload.len()
        ));
    }

    let rollback = avb.map(|a| a.rollback_index).unwrap_or(0);
    let rollback_loc = avb.map(|a| a.rollback_index_location).unwrap_or(0);
    let flags = avb.map(|a| a.flags).unwrap_or(0);
    let mut props = avb.map(|a| a.props.clone()).unwrap_or_default();
    props.sort_by(|a, b| a.0.cmp(&b.0));

    // Deterministic salt matching tools/boot-hook.py
    let mut salt_seed = Vec::new();
    salt_seed.extend_from_slice(b"erhai-avb-salt\0boot\0");
    salt_seed.extend_from_slice(&sha256(payload));
    for (k, v) in &props {
        salt_seed.extend_from_slice(k.as_bytes());
        salt_seed.push(0);
        salt_seed.extend_from_slice(v.as_bytes());
        salt_seed.push(0);
    }
    let salt = sha256(&salt_seed);

    let mut payload_hasher = Sha256::new();
    payload_hasher.update(&salt);
    payload_hasher.update(payload);
    let payload_digest = payload_hasher.finalize();

    // Build descriptors (hash descriptor + property descriptors)
    let mut descs = Vec::new();
    // AvbHashDescriptor (tag=2)
    let mut hash_body = Vec::new();
    hash_body.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    let mut alg_field = [0u8; 32];
    alg_field[..6].copy_from_slice(b"sha256");
    hash_body.extend_from_slice(&alg_field);
    hash_body.extend_from_slice(&(4u32).to_be_bytes()); // partition_name_len ("boot")
    hash_body.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    hash_body.extend_from_slice(&(payload_digest.len() as u32).to_be_bytes());
    hash_body.extend_from_slice(&0u32.to_be_bytes()); // flags
    hash_body.extend_from_slice(&[0u8; 60]); // reserved
    hash_body.extend_from_slice(b"boot");
    hash_body.extend_from_slice(&salt);
    hash_body.extend_from_slice(&payload_digest);
    while hash_body.len() % 8 != 0 {
        hash_body.push(0);
    }
    descs.extend_from_slice(&2u64.to_be_bytes());
    descs.extend_from_slice(&(hash_body.len() as u64).to_be_bytes());
    descs.extend_from_slice(&hash_body);

    for (k, v) in &props {
        let mut prop_body = Vec::new();
        prop_body.extend_from_slice(&(k.len() as u64).to_be_bytes());
        prop_body.extend_from_slice(&(v.len() as u64).to_be_bytes());
        prop_body.extend_from_slice(k.as_bytes());
        prop_body.push(0);
        prop_body.extend_from_slice(v.as_bytes());
        prop_body.push(0);
        while prop_body.len() % 8 != 0 {
            prop_body.push(0);
        }
        descs.extend_from_slice(&0u64.to_be_bytes());
        descs.extend_from_slice(&(prop_body.len() as u64).to_be_bytes());
        descs.extend_from_slice(&prop_body);
    }

    let aux_size = align_up(descs.len(), 64);
    let mut aux = descs.clone();
    aux.resize(aux_size, 0);

    // 256-byte AvbVBMetaHeader (algorithm=NONE -> auth_size=0)
    let mut vb = vec![0u8; 256];
    vb[0..4].copy_from_slice(b"AVB0");
    vb[4..8].copy_from_slice(&1u32.to_be_bytes()); // required_libavb_version_major
    vb[8..12].copy_from_slice(&0u32.to_be_bytes()); // required_libavb_version_minor
    vb[12..20].copy_from_slice(&0u64.to_be_bytes()); // authentication_data_block_size
    vb[20..28].copy_from_slice(&(aux_size as u64).to_be_bytes()); // auxiliary_data_block_size
    vb[28..32].copy_from_slice(&0u32.to_be_bytes()); // algorithm_type = NONE
    vb[96..104].copy_from_slice(&0u64.to_be_bytes()); // descriptors_offset
    vb[104..112].copy_from_slice(&(descs.len() as u64).to_be_bytes()); // descriptors_size
    vb[112..120].copy_from_slice(&rollback.to_be_bytes());
    vb[120..124].copy_from_slice(&flags.to_be_bytes());
    vb[124..128].copy_from_slice(&rollback_loc.to_be_bytes());
    let release = b"erhai-rehook 1.0";
    vb[128..128 + release.len()].copy_from_slice(release);
    vb.extend_from_slice(&aux);

    let vb_off = align_up(payload.len(), PAGE);
    let vb_size = vb.len();
    if vb_off + vb_size + 64 > capacity {
        return Err("Sealed image with AVB vbmeta + footer exceeds partition capacity".into());
    }

    let mut out = vec![0u8; capacity];
    out[..payload.len()].copy_from_slice(payload);
    out[vb_off..vb_off + vb_size].copy_from_slice(&vb);

    // 64-byte AvbFooter at end of partition
    let foff = capacity - 64;
    out[foff..foff + 4].copy_from_slice(b"AVBf");
    out[foff + 4..foff + 8].copy_from_slice(&1u32.to_be_bytes());
    out[foff + 8..foff + 12].copy_from_slice(&0u32.to_be_bytes());
    out[foff + 12..foff + 20].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    out[foff + 20..foff + 28].copy_from_slice(&(vb_off as u64).to_be_bytes());
    out[foff + 28..foff + 36].copy_from_slice(&(vb_size as u64).to_be_bytes());

    // Self-check before returning
    parse_avb_footer(&out)?.ok_or_else(|| "Internal error: generated AVB footer invalid".to_string())?;
    Ok(out)
}

pub fn inject_stage0_v4(
    stock_boot: &[u8],
    stage0: &[u8],
    uefi_raw: &[u8],
    board: &ErhaiBoardParams,
    expected_size: usize,
) -> Result<(Vec<u8>, String), String> {
    if expected_size == 0 || expected_size % PAGE != 0 || expected_size > board.boot_bytes {
        return Err(format!(
            "Invalid expected_size ({expected_size}): must be 4 KiB aligned and <= {}",
            board.boot_bytes
        ));
    }
    let parsed = parse_pure_android_v4(stock_boot)?;
    if let Some(avb) = &parsed.avb {
        if avb.partition_size != expected_size {
            return Err(format!(
                "Stock AVB partition_size ({}) != expected_size ({expected_size})",
                avb.partition_size
            ));
        }
    }
    let meta_pos = validate_stage0(stage0)?;
    let shim = extract_bootshim(uefi_raw)?;

    let orig_code1 = u32_le(&parsed.kernel, 4);
    let orig_img_size = u64_le(&parsed.kernel, 16) as usize;
    let stage0_off = align_up(orig_img_size, PAGE);
    if stage0_off - 4 >= BRANCH_LIMIT {
        return Err("Stage 0 placement exceeds arm64 unconditional branch range".into());
    }
    let uefi_off = align_up(stage0_off + stage0.len(), SHIM_ALIGN);
    let end = uefi_off + shim.len();
    let total_img_size = align_up(end, PAGE);
    let window_limit = board.initrd_top - board.dtb_window - align_up(parsed.ramdisk.len(), PAGE) as u64;
    if board.kernel_load + total_img_size as u64 > window_limit {
        return Err("Combined kernel image overflows bootloader load window".into());
    }

    let populated = pack_stage0_meta(
        stage0,
        meta_pos,
        board,
        stage0_off as u64,
        orig_code1,
        uefi_off as u64,
        shim.len() as u64,
        orig_img_size as u64,
        parsed.kernel.len() as u64,
    );

    let mut wrapped = vec![0u8; end];
    wrapped[..parsed.kernel.len()].copy_from_slice(&parsed.kernel);
    wrapped[stage0_off..stage0_off + populated.len()].copy_from_slice(&populated);
    wrapped[uefi_off..end].copy_from_slice(&shim);
    let branch_insn = 0x1400_0000u32 | (((stage0_off - 4) >> 2) as u32);
    wrapped[4..8].copy_from_slice(&branch_insn.to_le_bytes());
    wrapped[16..24].copy_from_slice(&(total_img_size as u64).to_le_bytes());

    let mut hdr = parsed.header.clone();
    hdr[8..12].copy_from_slice(&(wrapped.len() as u32).to_le_bytes());
    hdr[V4_HEADER_BYTES - 4..V4_HEADER_BYTES].copy_from_slice(&0u32.to_le_bytes());

    let mut payload = vec![0u8; PAGE];
    payload[..hdr.len()].copy_from_slice(&hdr);
    payload.extend_from_slice(&wrapped);
    payload.resize(align_up(payload.len(), PAGE), 0);
    if !parsed.ramdisk.is_empty() {
        payload.extend_from_slice(&parsed.ramdisk);
        payload.resize(align_up(payload.len(), PAGE), 0);
    }

    let sealed = build_avb_sealed(&payload, expected_size, parsed.avb.as_ref())?;
    let out_sha = to_hex(&sha256(&sealed));
    Ok((sealed, out_sha))
}
