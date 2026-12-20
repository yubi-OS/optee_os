PLATFORM_FLAVOR ?= rk322x

$(call force,CFG_GIC,y)
$(call force,CFG_SECURE_TIME_SOURCE_CNTPCT,y)
$(call force,CFG_8250_UART,y)

CFG_DT ?= y
ifeq ($(PLATFORM_FLAVOR),rk3506)
# DTB sits in non-secure DRAM; map it secure (cf. UART0 in main.c).
CFG_MAP_EXT_DT_SECURE ?= y
endif
CFG_WITH_STATS ?= y
CFG_NUM_THREADS ?= 4

ifneq ($(PLATFORM_FLAVOR),rk322x)
CFG_DTB_MAX_SIZE ?= 0x60000
endif

ifeq ($(PLATFORM_FLAVOR),rk322x)
include ./core/arch/arm/cpu/cortex-a7.mk
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_PSCI_ARM32,y)
$(call force,CFG_BOOT_SECONDARY_REQUEST,y)

CFG_TZDRAM_START ?= 0x68400000
CFG_TZDRAM_SIZE ?= 0x00200000
CFG_SHMEM_START ?= 0x68600000
CFG_SHMEM_SIZE ?= 0x00100000

CFG_EARLY_CONSOLE_BASE ?= UART2_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART2_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000
endif

ifeq ($(PLATFORM_FLAVOR),rv1106)
include ./core/arch/arm/cpu/cortex-a7.mk
$(call force,CFG_TEE_CORE_NB_CORE,1)

# The kernel DT declares psci { method = "smc"; }, so Linux issues a PSCI SMC
# before its console is up. Enable CFG_PSCI_ARM32 so the SMC is answered;
# without a handler it is incorrectly handled and the kernel hangs.
$(call force,CFG_PSCI_ARM32,y)

# No TF-A in the boot chain, so sm_init() must zero CNTVOFF.
$(call force,CFG_INIT_CNTVOFF,y)

# Cortex-A7 supports LPAE; use it for the 2 MB page-directory granule the
# CFG_DYN_CONFIG core layout needs (the 1 MB short-descriptor granule does
# not leave enough room for boot_mem on this platform).
$(call force,CFG_WITH_LPAE,y)

# OP-TEE parses the DTB from non-secure DRAM; a secure master's non-secure
# access is rejected once the MMU is on, so map it secure.
CFG_MAP_EXT_DT_SECURE ?= y

# TEE region. TZDRAM base 0x03d00000 matches the vendor firmware layout
# (rkbin RV1106TOS.ini); non-secure shared memory sits immediately above it.
CFG_TZDRAM_START ?= 0x03d00000
CFG_TZDRAM_SIZE  ?= 0x01000000
CFG_SHMEM_START  ?= 0x04d00000
CFG_SHMEM_SIZE   ?= 0x00100000

# Optional HW isolation of TZDRAM from the non-secure Cortex-A7. The secure
# region alone does not gate the A7 (single core, no DSU firewall); enabling
# this also programs the FW_DDR per-master bank. Off by default: it requires
# the non-secure DTB to reserve TZDRAM (reserved-memory, no-map), or the
# kernel faults on the isolated region. See platform_rv1106.c.
CFG_RV1106_TEE_HW_ISOLATE ?= n

# UART2 debug console (24 MHz ref). Early console is off by default; OP-TEE
# switches to the DT console. Enable with CFG_EARLY_CONSOLE=y.
CFG_EARLY_CONSOLE_BASE ?= UART2_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART2_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000

# Non-secure handoff: enter the NS payload at CFG_NS_ENTRY_ADDR with its DTB at
# CFG_DT_ADDR, and describe the 256 MB DRAM (atags are not passed on).
CFG_DT_ADDR ?= 0x08000000
CFG_NS_ENTRY_ADDR ?= 0x00200000
CFG_DRAM_BASE ?= 0x00000000
CFG_DRAM_SIZE ?= 0x10000000
endif

ifeq ($(PLATFORM_FLAVOR),rk3399)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_TEE_CORE_NB_CORE,6)
$(call force,CFG_ARM_GICV3,y)
CFG_CRYPTO_WITH_CE ?= y

# yubiOS (ADR-038): opt-in HUK from the RK3399 secure eFuse (EFUSE1,
# 0xfffa0000, secure-only by hardware). Off by default: the weak zero stub
# stays in place and RPMB key programming stays refused. When on, the four
# 32-bit words starting at CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD are the HUK; all
# zero means unprovisioned and the HUK call fails instead of using zeros.
# With the HUK on, the word index must be given explicitly: Rockchip
# documents SeFuse words 1..15 and 24..30 only as reserved, so it must be
# chosen and confirmed per chip.
CFG_YUBIOS_RK3399_SEFUSE_HUK ?= n
ifeq ($(CFG_YUBIOS_RK3399_SEFUSE_HUK),y)
ifeq ($(CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD),)
$(error CFG_YUBIOS_RK3399_SEFUSE_HUK=y needs CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD)
endif
ifeq ($(CFG_RPMB_TESTKEY),y)
$(error CFG_YUBIOS_RK3399_SEFUSE_HUK=y must not be combined with CFG_RPMB_TESTKEY=y)
endif
endif

# yubiOS (ADR-038): dry-run HUK. tee_otp_get_hw_unique_key() returns 16
# random bytes drawn once per boot and kept in secure RAM. The HUK still
# counts as not provisioned, so the RPMB key and the RPMB rollback record are
# never written; refused together with CFG_RPMB_WRITE_KEY=y.
CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM ?= n
ifeq ($(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM),y)
ifeq ($(CFG_RPMB_WRITE_KEY),y)
$(error CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM=y must not be combined with CFG_RPMB_WRITE_KEY=y)
endif
endif

# yubiOS (ADR-038): read-only EFUSE1 status/probe PTA
# (7a4e2b91-5c38-4d0f-8e62-1b9c3d57e399). Reads only when invoked.
CFG_YUBIOS_RK3399_SEFUSE_PTA ?= y

# yubiOS (ADR-038): rollback PTA (8f3c1e2a-4b6d-4c1e-9a51-0e7b2d46c388) with
# the RPMB backend. RPMB is never touched until the HUK comes from a
# programmed EFUSE1; until then the PTA reports index 0 and
# FLAG_BLOCKED_HUK. It never programs the RPMB key.
CFG_YUBIOS_RK3399_ROLLBACK_RPMB ?= y
CFG_YUBIOS_ROLLBACK_PTA ?= $(CFG_YUBIOS_RK3399_ROLLBACK_RPMB)

# HUK word base the probe and the rollback gate check (explicit when the
# HUK is on, see above).
ifneq ($(filter y,$(CFG_YUBIOS_RK3399_SEFUSE_PTA) $(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM) $(CFG_YUBIOS_RK3399_ROLLBACK_RPMB)),)
CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD ?= 24
endif

CFG_TZDRAM_START ?= 0x30000000
CFG_TZDRAM_SIZE  ?= 0x02000000
CFG_SHMEM_START  ?= 0x32000000
CFG_SHMEM_SIZE   ?= 0x00400000

CFG_EARLY_CONSOLE_BASE ?= UART2_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART2_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000
endif

ifeq ($(PLATFORM_FLAVOR),px30)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_TEE_CORE_NB_CORE,4)
CFG_CRYPTO_WITH_CE ?= y

CFG_TZDRAM_START ?= 0x30000000
CFG_TZDRAM_SIZE  ?= 0x02000000
CFG_SHMEM_START  ?= 0x32000000
CFG_SHMEM_SIZE   ?= 0x00400000
endif

ifeq ($(PLATFORM_FLAVOR),rk3506)
include ./core/arch/arm/cpu/cortex-a7.mk
$(call force,CFG_TEE_CORE_NB_CORE,3)

# SMP via the OP-TEE-provided ARM32 PSCI back end: the kernel DT uses
# enable-method = "psci" / method = "smc", so OP-TEE implements CPU_ON
# (psci_rk3506.c), as the upstream rk322x port does.
# CFG_BOOT_SECONDARY_REQUEST exports boot_set_core_ns_entry() for it.
$(call force,CFG_PSCI_ARM32,y)
$(call force,CFG_BOOT_SECONDARY_REQUEST,y)

# The RK3506B boot chain leaves CNTVOFF at its reset value; sm_init()
# zeroes it (Monitor mode, SCR.NS=1) on every core via this option, so
# the non-secure virtual counter starts aligned with the physical one.
$(call force,CFG_INIT_CNTVOFF,y)

# TZDRAM can start at a 4 KiB-aligned address, which the ARMv7
# short-descriptor MMU (1 MiB sections) cannot describe; Cortex-A7
# supports LPAE (4 KiB granularity).
$(call force,CFG_WITH_LPAE,y)

# CFG_CORE_ASLR is left at its global default (y, see mk/config.mk) for
# security hardening; it is not required by this port. The early console
# survives the MMU-enable transition via the standard io_pa_or_va()
# remap of its MEM_AREA_IO_SEC mapping (see main.c), not via the ASLR
# relocation path's console re-init.

# Memory layout. Board = 512 MB DRAM at [0, 0x20000000).
# CFG_RK3506_TEE_HW_ISOLATE selects the secure-RAM placement:
#  - n (default): software isolated via reservation in DT, 32 MB.
#    FW_DDR left open; the secure RAM kept off the NS world.
#  - y: hardware isolated via FW_DDR slot-0, 16 MB.
#    Requires matching U-Boot memory-map patch
#    so the NS boot structures sit above the protected region.
CFG_RK3506_TEE_HW_ISOLATE ?= n
ifeq ($(CFG_RK3506_TEE_HW_ISOLATE),y)
CFG_TZDRAM_START ?= 0x00001000
CFG_TZDRAM_SIZE  ?= 0x01000000
else
CFG_TZDRAM_START ?= 0x18000000
CFG_TZDRAM_SIZE  ?= 0x02000000
endif

# Register the full non-secure DRAM; OP-TEE carves the secure TEE_RAM
# out of this range and accepts the remainder as non-secure.
CFG_DRAM_BASE    ?= 0x00000000
CFG_DRAM_SIZE    ?= 0x20000000

# Non-secure entry = the FIT `uboot` load address (U-Boot proper is PIE
# and self-relocates), so it must equal that load address. HW-isolate
# places U-Boot clear of the protected low region.
ifeq ($(CFG_RK3506_TEE_HW_ISOLATE),y)
CFG_NS_ENTRY_ADDR ?= 0x01100000
else
CFG_NS_ENTRY_ADDR ?= 0x00400000
endif

# Shared memory, well clear of the early-boot low DRAM.
CFG_SHMEM_START  ?= 0x10000000
CFG_SHMEM_SIZE   ?= 0x00080000

# Early console: UART0 (115200, 24 MHz xin), already clocked + muxed by
# the SPL. This is the board debug console (U-Boot CONFIG_DEBUG_UART_BASE,
# kernel earlycon uart8250,mmio32,0xff0a0000 and ttyFIQ0 / fiq-debugger
# serial-id 0 all target UART0). The main.c console MEM_AREA mapping is
# gated on it.
CFG_EARLY_CONSOLE ?= y
CFG_EARLY_CONSOLE_BASE ?= UART0_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART0_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000

# UART0 is shared with the non-secure world on the RK3506B.
# Prevent a lockup when the non-secure world is using
# the UART and OP-TEE is trying to flush it.
CFG_8250_UART_FLUSH_TIMEOUT ?= y
endif

ifeq ($(PLATFORM_FLAVOR),rk3588)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_TEE_CORE_NB_CORE,8)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_AUTO_MAX_PA_BITS,y)
$(call force,CFG_CRYPTO_WITH_CE,y)
$(call force,CFG_ROCKCHIP_OTP,y)

CFG_RK_SECURE_BOOT ?= y
# Disable CFG_RK_SECURE_BOOT_SIMULATION to actually fuse the hash into the OTP.
# Enabling this option is necessary to actually enable secure boot, but may
# potentially brick your device.
CFG_RK_SECURE_BOOT_SIMULATION ?= y

# yubiOS (ADR-038): never fuse a HUK into OTP unless this attended ceremony
# flag is set. Upstream generates and fuses one on the first HUK request.
CFG_YUBIOS_RK_HUK_AUTOFUSE ?= n

# yubiOS (ADR-038): anti-rollback counter in secure OTP words 0x54..0x55
# (Rockchip OTP_UBOOT_ROLLBACK layout, unary, 64 steps). The index is read at
# boot, logged as YUBIOS_ROLLBACK and served read-only by a PTA. A target above
# the fused index is fused only when CFG_YUBIOS_RK_ROLLBACK_TARGET > 0 AND
# CFG_YUBIOS_RK_ROLLBACK_SIMULATION=n (attended per-chip ceremony build).
CFG_YUBIOS_RK_ROLLBACK ?= y
CFG_YUBIOS_RK_ROLLBACK_TARGET ?= 0
CFG_YUBIOS_RK_ROLLBACK_SIMULATION ?= y
CFG_YUBIOS_ROLLBACK_PTA ?= $(CFG_YUBIOS_RK_ROLLBACK)

# yubiOS (ADR-038): firmware SVN logged next to the OTP index at boot.
CFG_YUBIOS_FW_SVN ?= 0

# yubiOS (ADR-038): attended OTP fuse ceremony through the rollback PTA
# (FUSE_ARM + FUSE_COMMIT, TRNG challenge, 120 s TTL). Off by default; a
# build with it on can burn OTP bits and must never be published.
CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK ?= n
ifeq ($(CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK),y)
ifneq ($(CFG_YUBIOS_RK_ROLLBACK),y)
$(error CFG_YUBIOS_RK_ROLLBACK_FUSE_UNLOCK=y needs CFG_YUBIOS_RK_ROLLBACK=y)
endif
endif

CFG_TZDRAM_START ?= 0x30000000
CFG_TZDRAM_SIZE ?= 0x02000000
CFG_SHMEM_START ?= 0x32000000
CFG_SHMEM_SIZE ?= 0x00400000

CFG_EARLY_CONSOLE_BASE ?= UART2_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART2_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000
endif

ifeq ($(PLATFORM_FLAVOR),rk3568)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_ARM_GICV3,y)

CFG_IN_TREE_EARLY_TAS += trusted_keys/f04a0fe7-1f5d-4b9b-abf7-619b85b4ce8c

CFG_TZDRAM_START ?= 0x30000000
CFG_TZDRAM_SIZE  ?= 0x02000000
CFG_SHMEM_START  ?= 0x32000000
CFG_SHMEM_SIZE   ?= 0x00400000

CFG_EARLY_CONSOLE ?= y
CFG_EARLY_CONSOLE_BASE ?= UART2_BASE
CFG_EARLY_CONSOLE_SIZE ?= UART2_SIZE
CFG_EARLY_CONSOLE_BAUDRATE ?= 115200
CFG_EARLY_CONSOLE_CLK_IN_HZ ?= 24000000
endif

ifeq ($(PLATFORM_FLAVOR),rk3576)
include core/arch/arm/cpu/cortex-armv8-0.mk
$(call force,CFG_TEE_CORE_NB_CORE,8)
$(call force,CFG_AUTO_MAX_PA_BITS,y)

CFG_TZDRAM_START ?= 0x70000000
CFG_TZDRAM_SIZE  ?= 0x02000000
CFG_SHMEM_START  ?= 0x72000000
CFG_SHMEM_SIZE   ?= 0x00400000
endif

ifeq ($(platform-flavor-armv8),1)
$(call force,CFG_ARM64_core,y)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)
ta-targets = ta_arm64
endif

# Default the early console off; flavors that need it (rk3506) enable it above.
CFG_EARLY_CONSOLE ?= n
