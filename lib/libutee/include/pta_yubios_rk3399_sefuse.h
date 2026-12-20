/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * yubiOS RK3399 secure eFuse (EFUSE1) read-only status PTA ABI
 * (ADR-038, OMN-46).
 *
 * Never returns the values of words 1..15 or 24..30 (where a HUK may sit),
 * only whether each one is non-zero.
 */

#ifndef __PTA_YUBIOS_RK3399_SEFUSE_H
#define __PTA_YUBIOS_RK3399_SEFUSE_H

#define PTA_YUBIOS_RK3399_SEFUSE_UUID \
	{ 0x7a4e2b91, 0x5c38, 0x4d0f, \
	  { 0x8e, 0x62, 0x1b, 0x9c, 0x3d, 0x57, 0xe3, 0x99 } }

/*
 * STATUS
 * [out] value[0].a: HUK state (PTA_YUBIOS_SEFUSE_HUK_*)
 * [out] value[0].b: flags (PTA_YUBIOS_SEFUSE_FLAG_*)
 * [out] value[1].a: word 0 (security enable flags)
 * [out] value[1].b: word 31 (write lock bits)
 */
#define PTA_YUBIOS_RK3399_SEFUSE_CMD_STATUS		0

/*
 * PROBE_PUBLIC
 * [out] value[0].a: word 0
 * [out] value[0].b: word 31
 * [out] value[1].a: word 16
 * [out] value[1].b: word 17
 * [out] value[2].a: non-zero mask of words 1..15 (bit i-1 for word i)
 * [out] value[2].b: non-zero mask of words 24..30 (bit i-24 for word i)
 * [out] value[3].a: non-zero mask of words 16..23 (bit i-16 for word i)
 * [out] value[3].b: HUK word base (CFG_YUBIOS_RK3399_SEFUSE_HUK_WORD)
 */
#define PTA_YUBIOS_RK3399_SEFUSE_CMD_PROBE_PUBLIC	1

#define PTA_YUBIOS_SEFUSE_HUK_UNPROGRAMMED	0
#define PTA_YUBIOS_SEFUSE_HUK_PROVISIONED	1
#define PTA_YUBIOS_SEFUSE_HUK_PARTIAL		2
#define PTA_YUBIOS_SEFUSE_HUK_EPHEMERAL_SIM	3

#define PTA_YUBIOS_SEFUSE_FLAG_WORD0		0x01
#define PTA_YUBIOS_SEFUSE_FLAG_HASH		0x02
#define PTA_YUBIOS_SEFUSE_FLAG_WORD31		0x04
#define PTA_YUBIOS_SEFUSE_FLAG_HUK_CFG		0x08
#define PTA_YUBIOS_SEFUSE_FLAG_HUK_SIM_CFG	0x10
#define PTA_YUBIOS_SEFUSE_FLAG_INSECURE		0x20

#endif /* __PTA_YUBIOS_RK3399_SEFUSE_H */
