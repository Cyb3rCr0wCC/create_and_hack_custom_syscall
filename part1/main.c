
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <errno.h>
#include <stdint.h>

#include <linux/crow_uaf.h>

#ifndef __NR_crow_uaf
#define __NR_crow_uaf 451
#endif

#define SLOT 1

static long crow_call(int cmd, int slot, void *buf, size_t len)
{
    long ret = syscall(__NR_crow_uaf, cmd, slot, buf, len);

    if (ret < 0) {
        perror("crow_uaf syscall");
    }

    return ret;
}

int main(void)
{
    struct crow_uaf_obj obj;
    struct crow_uaf_obj write_obj;

    memset(&obj, 0, sizeof(obj));
    memset(&write_obj, 0, sizeof(write_obj));

    printf("\n===== CROW UAF SYSCALL TEST =====\n");

    /* 1. ALLOC */
    printf("\n[1] ALLOC\n");

    if (crow_call(CROW_UAF_CMD_ALLOC, SLOT, NULL, 1024) < 0)
        return EXIT_FAILURE;

    printf("[+] Allocation successful\n");

    /* 2. READ */
    printf("\n[2] READ\n");

    if (crow_call(CROW_UAF_CMD_READ, SLOT,
                  &obj, sizeof(obj)) < 0)
        goto cleanup;

    printf("[+] Read successful\n");
    printf("    fn     = 0x%llx\n",
           (unsigned long long)obj.fn);
    printf("    cookie = 0x%llx\n",
           (unsigned long long)obj.cookie);

    /* 3. WRITE */
    printf("\n[3] WRITE\n");

    write_obj.fn = obj.fn;
    write_obj.cookie = 0x1122334455667788ULL;

    if (crow_call(CROW_UAF_CMD_WRITE, SLOT,
                  &write_obj, sizeof(write_obj)) < 0)
        goto cleanup;

    printf("[+] Write successful\n");

    /* Verify WRITE with READ */
    memset(&obj, 0, sizeof(obj));

    if (crow_call(CROW_UAF_CMD_READ, SLOT,
                  &obj, sizeof(obj)) < 0)
        goto cleanup;

    printf("[+] Verified cookie = 0x%llx\n",
           (unsigned long long)obj.cookie);

    /* 4. CALL */
    printf("\n[4] CALL\n");

    if (crow_call(CROW_UAF_CMD_CALL, SLOT, NULL, 0) < 0)
        goto cleanup;

    printf("[+] CALL successful\n");

    /* 5. FREE */
    printf("\n[5] FREE\n");

    if (crow_call(CROW_UAF_CMD_FREE, SLOT, NULL, 0) < 0)
        return EXIT_FAILURE;

    printf("[+] FREE successful\n");

    printf("\n===== TEST COMPLETED =====\n");

    return EXIT_SUCCESS;

cleanup:
    fprintf(stderr, "[-] Test failed; attempting cleanup\n");

    /*
     * Do not issue another syscall on this slot if its state
     * is uncertain: the kernel implementation leaves dangling
     * pointers after FREE.
     */

    return EXIT_FAILURE;
}
