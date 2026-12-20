/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * yubiOS RK3399 secure eFuse (EFUSE1) shared helper (ADR-038, OMN-46).
 */

#ifndef PLAT_ROCKCHIP_RK3399_SEFUSE_H
#define PLAT_ROCKCHIP_RK3399_SEFUSE_H

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>

#define RK3399_SEFUSE_WORDS		32
#define RK3399_SEFUSE_HUK_WORDS		4

/*
 * conf.mk requires an explicit CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD when
 * CFG_YUBIOS_RK3399_SEFUSE_HUK=y and defaults it to 24 for the read-only
 * probe and the rollback gate.
 */
#ifdef CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD
#define RK3399_SEFUSE_HUK_WORD		CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD
#else
#define RK3399_SEFUSE_HUK_WORD		24
#endif

/* Keep the HUK out of the words the boot ROM documents: 0, 16..23, 31 */
#if !((RK3399_SEFUSE_HUK_WORD >= 1 && RK3399_SEFUSE_HUK_WORD + 4 <= 16) || \
      (RK3399_SEFUSE_HUK_WORD >= 24 && RK3399_SEFUSE_HUK_WORD + 4 <= 31))
#error "CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD must place 4 words in 1..15 or 24..30"
#endif

/*
 * Read @count 32-bit words of EFUSE1 starting at @word. Ungates
 * PCLK_EFUSE1024S and deasserts SRST_P_EFUSE_1024S for the duration of the
 * read and restores both afterwards. Never programs a fuse.
 */
TEE_Result rk3399_sefuse_read(uint32_t *out, unsigned int word,
			      unsigned int count);

/*
 * True only when CFG_YUBIOS_RK3399_SEFUSE_HUK=y, the ephemeral HUK
 * simulation is off and all four HUK words in EFUSE1 are non-zero.
 */
bool rk3399_sefuse_huk_is_hardware_provisioned(void);

#endif /* PLAT_ROCKCHIP_RK3399_SEFUSE_H */
