/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_UAF_LAB_H
#define _UAPI_LINUX_UAF_LAB_H

#include <linux/types.h>

#define UAF_MAX_SLOTS    16
#define UAF_PAYLOAD_SIZE 960


enum crow_uaf_cmd {
    CROW_UAF_CMD_ALLOC = 1,
    CROW_UAF_CMD_FREE = 2,
    CROW_UAF_CMD_READ = 3,
    CROW_UAF_CMD_WRITE = 4,
    CROW_UAF_CMD_CALL = 5,
};

struct crow_uaf_obj {
	__u8 payload[UAF_PAYLOAD_SIZE];
	__u64 fn;
	__u64 cookie;
};

#endif 