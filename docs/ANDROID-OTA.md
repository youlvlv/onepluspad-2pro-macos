<!-- SPDX-License-Identifier: BSD-2-Clause-Patent -->
# Android（ColorOS / OxygenOS）系统更新指南

在保留 macOS / Ubuntu 多系统分区边界与用户数据的前提下，本项目支持一加平板 2 Pro（OPD2413）、OPPO Pad 4 Pro（OPD2409）与 OnePlus Pad 3（OPD2415）进行 Android（ColorOS 15/16/17 及 OxygenOS）双槽位 Virtual A/B 系统更新，提供两套互补路径：

1. **方案 A（免 Root / 电脑 + `installer.img` 兜底闭环）**：通过 `tools/installer/main.py` 新增的 `android-ota-prepare` 与 `android-rehook` 工作流，在 A/B 双槽间对称完成原厂交权、快照合并门禁校验、Stage 0 注入与 GPT 锁槽。
2. **KernelSU / SukiSU Ultra 本机模块（`ksu-module/`）**：针对已 Root 设备，脱离电脑与 Fastboot 依赖，直接在本机通过 `action.sh` + 原生静态 ARM64 执行器 `erhai-rehook` 完成 OTA 准备、Re-hook 及带 ARB 防熔断校验的 `abl` 管理。

## 安全红线

所有脚本与 `erhai-rehook` 均内建以下硬性校验：

1. **绝不擦除 `boot_a`**：即使活动槽位切至 B 槽，`boot_a` 始终保留携带合法 AVB footer 的镜像，确保 `fastboot boot installer.img` 救砖通道持续可用。
2. **Virtual A/B 快照合并门禁**：仅当 `snapshot-update-status == none`（本机 `snapshotctl dump` 为 `Update state: none`）且活动槽 `slot-successful == yes` 时才允许执行 Re-hook 或写入 GPT。
3. **严禁二次套娃注入**：`boot-hook.py`（默认）与 `erhai-rehook` 均强制校验输入镜像为纯净原厂 Android boot v4 且不含 `STAGE0-META-V1` 魔数。
4. **禁止提前置位非活动槽**：`ota-prepare` 不改动非活动槽 GPT 属性，完整保留 ABL 自动回退旧槽的容灾链。
5. **硬保护多系统分区 LBA**：校验 `super` 之后的 `macos_esp`、`macos_nvram`、`macos`、`linux_rootfs`、`linux_data` 起始/结束 LBA，偏移即阻断。
6. **ColorOS 17 `abl` 降级默认关闭且强校验 ARB**：独立手动开关，执行前解析 ELF32/ELF64 + MBN v6/v7 或 X.509 `SW_ID` 元数据核对防回滚版本完全一致，否则立即阻断。

## ESP 目录结构

- `EFI/erhai-installer/backup/slot-a/`：A 槽纯净 `boot_a.img`、`init_boot_a.img`、`vendor_boot_a.img`、`abl_a.img` 与 `manifest.json`
- `EFI/erhai-installer/backup/slot-b/`：B 槽纯净 `boot_b.img`、`init_boot_b.img`、`vendor_boot_b.img`、`abl_b.img` 与 `manifest.json`
- `EFI/erhai-installer/ota-state.toml`：OTA 状态机（`idle` / `ota_pending` / `rehook_done`、`prev_slot`、`active_slot`、`abl_modified`）
- `EFI/UniXNU/unixnu.toml`：`[boot]` 下记录当前 `android_slot = "a" | "b"`（可通过 `boot-switch status` 查看）

## 方案 A：免 Root（电脑 + `installer.img`）

1. **OTA 前交权（增量 OTA 必做）**：
   ```sh
   python3 tools/installer/main.py android-ota-prepare --serial <SERIAL> --installer-image installer.img --execute
   ```
   将当前活动槽还原为 ESP 备份的纯净原厂镜像并置 `ota_pending`，随后重启进入 Android 安装系统更新。
2. **OTA 后重注入**：
   进入新版 Android 等待后台 Virtual A/B 快照合并完成，进入 Bootloader Fastboot 后执行：
   ```sh
   python3 tools/installer/main.py android-rehook --serial <SERIAL> --bundle <BUNDLE_DIR> --execute
   ```
   自动校验门禁 → 备份新槽原厂镜像 → 注入 Stage 0 + UEFI 并回读校验 → 标记新槽 GPT `successful` → 更新 `unixnu.toml`。

## KernelSU / SukiSU Ultra 本机模块（推荐已 Root 设备）

### 编译与打包

```sh
rustup target add aarch64-unknown-linux-musl
cd ksu-module/rust
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
  cargo build --release --target aarch64-unknown-linux-musl
mkdir -p ../bin && cp target/aarch64-unknown-linux-musl/release/erhai-rehook ../bin/
cd .. && zip -r ../erhai_ota_rehook.zip module.prop customize.sh action.sh bin/erhai-rehook
```

在 KernelSU / SukiSU Ultra 管理器中安装 `erhai_ota_rehook.zip`（模块不包含任何 `service.sh` 开机盲写脚本，全部操作均为手动触发）。

### 日常 OTA 闭环（玩法 1A，支持 A ↔ B 往复循环）

1. **OTA 前交权**：运行 `ERHAI_ACTION=ota-prepare sh /data/adb/modules/erhai_ota_rehook/action.sh`（将当前活动槽还原为纯净原厂 `boot_{slot}`）。
2. **安装更新并保留 Root**：在系统设置中安装更新；弹出「立即重启」时**先不要点重启**，打开 KernelSU 管理器选择 **「安装到未使用的槽位（OTA 后）」** 修补新槽 `init_boot`，完成后再点重启。
3. **等待快照合并**：重启直接进入新版 Android（跳过 UniXNU 菜单属正常），保持亮屏至 `snapshotctl dump` 显示 `Update state: none`。
4. **一键本机 Re-hook**：在管理器点击模块「操作」按钮（或执行 `ERHAI_ACTION=rehook sh /data/adb/modules/erhai_ota_rehook/action.sh`），完成后重启即可恢复 UniXNU 引导菜单，macOS 与新版 Android 均可正常启动。

### ColorOS 17 `abl` 手动降级开关（默认关闭）

仅在已备份原厂 17 版 `abl` 且需要恢复底层 Fastboot（`is-userspace: no`）时手动启用：

```sh
ERHAI_ACTION=downgrade-abl \
ERHAI_C16_ABL=/path/to/c16_abl.img \
ERHAI_CONFIRM_ABL_DOWNGRADE=1 \
sh /data/adb/modules/erhai_ota_rehook/action.sh
```

`erhai-rehook check-arb` 会在写入前解析新旧 `abl` 的 MBN/ELF ARB 版本号，若不一致则直接阻断写入。
