// SPDX-License-Identifier: BSD-2-Clause
/*
 * yubiOS RK3399 secure eFuse (EFUSE1) shared reader (ADR-038, OMN-46).
 *
 * EFUSE1 (0xfffa0000) is an APB slave the RK3399 restricts to the secure
 * world. This file is the only place that maps it, so the HUK code, the
 * read-only probe PTA and the rollback PTA share one MMIO registration.
 *
 * Read sequence: the EFUSE0 sequence of Linux rockchip_rk3399_efuse_read()
 * (CTRL 0x0, DOUT 0x4, A_SHIFT 16, STROBE/LOAD/PGENB/STROBSFTSEL/RSB, then
 * PD|CSB standby). That EFUSE1 uses the same controller registers is an
 * assumption to confirm with the read-only probe PTA on hardware. Nothing
 * here reads EFUSE1 at boot unless CFG_YUBIOS_RK3399_SEFUSE_HUK=y.
 *
 * Clock and reset, from Linux drivers/clk/rockchip/clk-rk3399.c and
 * include/dt-bindings/clock/rk3399-cru.h:
 *   GATE(PCLK_EFUSE1024S, "pclk_efuse1024s", "pclk_perilp1", 0,
 *        RK3399_CLKGATE_CON(22), 15, GFLAGS)
 *   GFLAGS = CLK_GATE_HIWORD_MASK | CLK_GATE_SET_TO_DISABLE
 *   RK3399_CLKGATE_CON(x) = x * 4 + 0x300, RK3399_SOFTRST_CON(x) = x * 4 + 0x400
 *   SRST_P_EFUSE_1024S = 200, 16 resets per hiword-mask register:
 *   SOFTRST_CON(12) bit 8 (bit set = reset asserted)
 * Linux gates pclk_efuse1024s as an unused clock, so the read ungates it
 * and puts back the gate and reset bits it found.
 */

#include <io.h>
#include <kernel/delay.h>
#include <kernel/mutex.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <rk3399_sefuse.h>
#include <string_ext.h>
#include <tee/tee_fs.h>
#include <trace.h>
#include <util.h>

#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM) && defined(CFG_RPMB_WRITE_KEY)
#error "CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM=y must not be combined with CFG_RPMB_WRITE_KEY=y"
#endif
#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK) && defined(CFG_RPMB_TESTKEY)
#error "CFG_YUBIOS_RK3399_SEFUSE_HUK=y must not be combined with CFG_RPMB_TESTKEY=y"
#endif

#define EFUSE_CTRL		0x0000
#define EFUSE_DOUT		0x0004
#define EFUSE_A_SHIFT		16
#define EFUSE_A_MASK		0x3ff
#define EFUSE_STROBSFTSEL	BIT32(9)
#define EFUSE_RSB		BIT32(7)
#define EFUSE_PD		BIT32(5)
#define EFUSE_PGENB		BIT32(3)
#define EFUSE_LOAD		BIT32(2)
#define EFUSE_STROBE		BIT32(1)
#define EFUSE_CSB		BIT32(0)

#define RK3399_CRU_CLKGATE_CON(n)	(0x300 + (n) * 4)
#define RK3399_CRU_SOFTRST_CON(n)	(0x400 + (n) * 4)

#define EFUSE1024S_GATE_REG	RK3399_CRU_CLKGATE_CON(22)
#define EFUSE1024S_GATE_BIT	15
#define EFUSE1024S_RST_REG	RK3399_CRU_SOFTRST_CON(12)
#define EFUSE1024S_RST_BIT	8

/* Hiword-mask CRU write: bits 31..16 select which of bits 15..0 change */
#define HIWORD_SET(bit)		(BIT32((bit) + 16) | BIT32(bit))
#define HIWORD_CLR(bit)		BIT32((bit) + 16)

register_phys_mem_pgdir(MEM_AREA_IO_SEC, SEFUSE_BASE, SEFUSE_SIZE);
register_phys_mem_pgdir(MEM_AREA_IO_SEC, CRU_BASE, CRU_SIZE);

static struct mutex sefuse_mutex = MUTEX_INITIALIZER;

struct sefuse_clk_state {
	bool was_gated;
	bool was_reset;
};

static void sefuse_clk_on(vaddr_t cru, struct sefuse_clk_state *st)
{
	uint32_t gate = io_read32(cru + EFUSE1024S_GATE_REG);
	uint32_t rst = io_read32(cru + EFUSE1024S_RST_REG);

	st->was_gated = gate & BIT32(EFUSE1024S_GATE_BIT);
	st->was_reset = rst & BIT32(EFUSE1024S_RST_BIT);

	if (st->was_gated)
		io_write32(cru + EFUSE1024S_GATE_REG,
			   HIWORD_CLR(EFUSE1024S_GATE_BIT));
	if (st->was_reset)
		io_write32(cru + EFUSE1024S_RST_REG,
			   HIWORD_CLR(EFUSE1024S_RST_BIT));
	if (st->was_gated || st->was_reset)
		udelay(2);
}

static void sefuse_clk_restore(vaddr_t cru, const struct sefuse_clk_state *st)
{
	if (st->was_reset)
		io_write32(cru + EFUSE1024S_RST_REG,
			   HIWORD_SET(EFUSE1024S_RST_BIT));
	if (st->was_gated)
		io_write32(cru + EFUSE1024S_GATE_REG,
			   HIWORD_SET(EFUSE1024S_GATE_BIT));
}

TEE_Result rk3399_sefuse_read(uint32_t *out, unsigned int word,
			      unsigned int count)
{
	vaddr_t base = (vaddr_t)phys_to_virt(SEFUSE_BASE, MEM_AREA_IO_SEC,
					     SEFUSE_SIZE);
	vaddr_t cru = (vaddr_t)phys_to_virt(CRU_BASE, MEM_AREA_IO_SEC,
					    CRU_SIZE);
	struct sefuse_clk_state st = { };
	unsigned int i = 0;

	if (!base || !cru)
		return TEE_ERROR_GENERIC;
	if (!out || !count || word >= RK3399_SEFUSE_WORDS ||
	    count > RK3399_SEFUSE_WORDS - word)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&sefuse_mutex);
	sefuse_clk_on(cru, &st);
	io_write32(base + EFUSE_CTRL, EFUSE_LOAD | EFUSE_PGENB |
		   EFUSE_STROBSFTSEL | EFUSE_RSB);
	udelay(1);
	for (i = 0; i < count; i++) {
		io_write32(base + EFUSE_CTRL, io_read32(base + EFUSE_CTRL) |
			   EFUSE_STROBE |
			   (((word + i) & EFUSE_A_MASK) << EFUSE_A_SHIFT));
		udelay(1);
		out[i] = io_read32(base + EFUSE_DOUT);
		io_write32(base + EFUSE_CTRL, io_read32(base + EFUSE_CTRL) &
			   ~(EFUSE_STROBE | (EFUSE_A_MASK << EFUSE_A_SHIFT)));
		udelay(1);
	}
	io_write32(base + EFUSE_CTRL, EFUSE_PD | EFUSE_CSB);
	sefuse_clk_restore(cru, &st);
	mutex_unlock(&sefuse_mutex);

	return TEE_SUCCESS;
}

bool rk3399_sefuse_huk_is_hardware_provisioned(void)
{
#if defined(CFG_YUBIOS_RK3399_SEFUSE_HUK) && \
	!defined(CFG_YUBIOS_RK3399_SEFUSE_HUK_SIM)
	uint32_t w[RK3399_SEFUSE_HUK_WORDS] = { };
	bool provisioned = true;
	size_t i = 0;

	if (rk3399_sefuse_read(w, RK3399_SEFUSE_HUK_WORD,
			       RK3399_SEFUSE_HUK_WORDS))
		return false;
	for (i = 0; i < RK3399_SEFUSE_HUK_WORDS; i++)
		if (!w[i])
			provisioned = false;
	memzero_explicit(w, sizeof(w));

	return provisioned;
#else
	return false;
#endif
}

#if defined(CFG_RPMB_FS)
/*
 * Defense in depth: even a build that sets CFG_RPMB_WRITE_KEY=y never
 * programs the RPMB key from a zero, simulated or partial HUK.
 */
bool plat_rpmb_key_is_ready(void)
{
	return rk3399_sefuse_huk_is_hardware_provisioned();
}
#endif
