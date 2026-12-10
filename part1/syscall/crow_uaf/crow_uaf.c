#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include <uapi/linux/crow_uaf.h>

struct crow_uaf_kobj {
    struct crow_uaf_obj raw;
};

/* Function pointer type */
typedef void (*uaf_fn_t)(void);

/* Default callback */
static void uaf_default_fn(void)
{
    pr_info("crow_uaf: default function executed!\n");
}

/* Slot array: stores pointers to allocated objects */
static struct crow_uaf_kobj *uaf_slots[UAF_MAX_SLOTS];

/* Callback invocation helper */
static void uaf_invoke_fn(struct crow_uaf_kobj *kobj)
{
    uaf_fn_t fn;

    if (!kobj) {
        pr_err("crow_uaf: NULL kernel object\n");
        return;
    }

    fn = (uaf_fn_t)(unsigned long)kobj->raw.fn;

    if (!fn) {
        pr_err("crow_uaf: NULL function pointer\n");
        return;
    }

    pr_info("crow_uaf: invoking callback, cookie=0x%llx\n",
            (unsigned long long)kobj->raw.cookie);

    fn();

    pr_info("crow_uaf: callback execution completed\n");
}
SYSCALL_DEFINE4(crow_uaf, int, cmd, int, slot,
                void __user *, ubuf, size_t, len)
{
    struct crow_uaf_kobj *kobj;

    pr_info("crow_uaf: syscall entered cmd=%d slot=%d len=%zu\n",
            cmd, slot, len);

    if (slot < 0 || slot >= UAF_MAX_SLOTS) {
        pr_err("crow_uaf: invalid slot=%d (max=%d)\n",
               slot, UAF_MAX_SLOTS);
        return -EINVAL;
    }

    switch (cmd) {
    case CROW_UAF_CMD_ALLOC:
        pr_info("crow_uaf: ALLOC requested for slot=%d len=%zu\n",
                slot, len);


        kobj = kzalloc(sizeof(struct crow_uaf_kobj), GFP_KERNEL);
        if (!kobj) {
            pr_err("crow_uaf: allocation failed for slot=%d len=%zu\n",
                   slot, len);
            return -ENOMEM;
        }

        kobj->raw.fn = (__u64)(uintptr_t)uaf_default_fn;
        kobj->raw.cookie = 0x4142434445464748ULL;
        uaf_slots[slot] = kobj;

        pr_info("crow_uaf: allocation successful slot=%d size=%zu\n",
                slot, len);

        pr_info("crow_uaf: object=%px fn=%llx cookie=%llx\n",
                kobj,
                (unsigned long long)kobj->raw.fn,
                (unsigned long long)kobj->raw.cookie);

        return 0;

    case CROW_UAF_CMD_FREE:
        pr_info("crow_uaf: FREE requested for slot=%d\n", slot);

        kobj = uaf_slots[slot];
        if (!kobj) {
            pr_warn("crow_uaf: FREE failed, slot=%d is empty\n", slot);
            return -ENOENT;
        }

        pr_info("crow_uaf: freeing object slot=%d object=%px\n",
                slot, kobj);

        kfree(kobj);

        pr_info("crow_uaf: object freed slot=%d\n", slot);

        /* Intentional flaw: dangling pointer left in uaf_slots[slot] */
        pr_warn("crow_uaf: slot=%d still contains a dangling pointer\n",
                slot);

        return 0;

    case CROW_UAF_CMD_WRITE:
        pr_info("crow_uaf: WRITE requested slot=%d len=%zu\n",
                slot, len);

        kobj = uaf_slots[slot];
        if (!kobj) {
            pr_warn("crow_uaf: WRITE failed, slot=%d is empty\n", slot);
            return -ENOENT;
        }

        if (len == 0 || len > sizeof(*kobj)) {
            pr_err("crow_uaf: invalid WRITE length=%zu\n", len);
            return -EINVAL;
        }

        pr_info("crow_uaf: copying %zu bytes into object=%px\n",
                len, kobj);

        if (copy_from_user(kobj, ubuf, len)) {
            pr_err("crow_uaf: copy_from_user failed slot=%d\n", slot);
            return -EFAULT;
        }

        pr_info("crow_uaf: WRITE completed slot=%d len=%zu\n",
                slot, len);

        return 0;

    case CROW_UAF_CMD_READ:
        pr_info("crow_uaf: READ requested slot=%d len=%zu\n",
                slot, len);

        kobj = uaf_slots[slot];
        if (!kobj) {
            pr_warn("crow_uaf: READ failed, slot=%d is empty\n", slot);
            return -ENOENT;
        }

        if (len == 0 || len > sizeof(*kobj)) {
            pr_err("crow_uaf: invalid READ length=%zu\n", len);
            return -EINVAL;
        }

        pr_info("crow_uaf: copying %zu bytes from object=%px\n",
                len, kobj);

        if (copy_to_user(ubuf, kobj, len)) {
            pr_err("crow_uaf: copy_to_user failed slot=%d\n", slot);
            return -EFAULT;
        }

        pr_info("crow_uaf: READ completed slot=%d len=%zu\n",
                slot, len);

        return len;

    case CROW_UAF_CMD_CALL:
        pr_info("crow_uaf: CALL requested for slot=%d\n", slot);

        kobj = uaf_slots[slot];
        if (!kobj) {
            pr_warn("crow_uaf: CALL failed, slot=%d is empty\n", slot);
            return -ENOENT;
        }

        pr_info("crow_uaf: invoking function pointer object=%px fn=%llx\n",
                kobj, (unsigned long long)kobj->raw.fn);

        uaf_invoke_fn(kobj);

        pr_info("crow_uaf: CALL completed for slot=%d\n", slot);

        return 0;

    default:
        pr_err("crow_uaf: unknown command=%d slot=%d\n", cmd, slot);
        return -EINVAL;
    }
}
