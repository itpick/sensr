// SPDX-License-Identifier: GPL-2.0
/*
 * tryboot-flag: ask the Pi firmware to boot tryboot.txt once, at the next reset.
 *
 * Linux learned to do this itself in December 2026 (upstream 8baa5912,
 * "firmware: raspberrypi: Add reboot mode support"). Until the kernel sensr
 * boots has that, `reboot "0 tryboot"` is an ordinary reboot: the firmware
 * never hears of it and starts config.txt again. Loading this module sends the
 * same firmware message; unloading it takes the flag back. The load fails
 * unless the firmware reads the flag back as set.
 */
#include <linux/module.h>
#include <linux/of.h>
#include <soc/bcm2835/raspberrypi-firmware.h>

#define GET_REBOOT_FLAGS 0x00030064
#define SET_REBOOT_FLAGS 0x00038064
#define TRYBOOT 1

static struct rpi_firmware *fw;

static int set_flags(u32 value)
{
	__le32 v = cpu_to_le32(value);

	return rpi_firmware_property(fw, SET_REBOOT_FLAGS, &v, sizeof(v));
}

static int __init tryboot_flag_init(void)
{
	struct device_node *np;
	__le32 v = 0;
	int ret;

	np = rpi_firmware_find_node();
	if (!np)
		return -ENODEV;
	fw = rpi_firmware_get(np);
	of_node_put(np);
	if (!fw)
		return -ENODEV;

	ret = set_flags(TRYBOOT);
	if (!ret)
		ret = rpi_firmware_property(fw, GET_REBOOT_FLAGS, &v, sizeof(v));
	if (!ret && !(le32_to_cpu(v) & TRYBOOT))
		ret = -EIO;
	if (ret) {
		pr_err("tryboot-flag: the firmware did not take the flag (%d)\n", ret);
		rpi_firmware_put(fw);
		return ret;
	}
	pr_info("tryboot-flag: the next reset boots tryboot.txt once\n");
	return 0;
}

static void __exit tryboot_flag_exit(void)
{
	set_flags(0);
	rpi_firmware_put(fw);
}

module_init(tryboot_flag_init);
module_exit(tryboot_flag_exit);
MODULE_DESCRIPTION("Boot tryboot.txt once at the next reset");
MODULE_LICENSE("GPL");
