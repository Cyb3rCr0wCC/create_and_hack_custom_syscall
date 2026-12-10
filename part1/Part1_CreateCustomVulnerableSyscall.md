# Part 1: Building a Custom Linux Kernel Syscall — From Source Code to Testing

## Introduction

The Linux kernel is the heart of every Linux-based system. It manages hardware, memory, processes, and provides the interface between user-space applications and the underlying system through system calls.

But what happens when we introduce our own system call into the kernel? What if that system call contains a security vulnerability?

In this 3-part series, we will:

- Create a custom vulnerable syscall to hack.
- Explain the bug (Use-After-Free) in our custom-built kernel.
- Patch it.

The main reason I started this project is to practice my exploitation skills and build something helpful for newcomers. When I first started out, I couldn't find simple, easy-to-understand examples—I had to read  hard-to-follow write-ups and spend half my time trying to figure out what was actually going on.

## Lab Setup & Target Architecture

We are building and testing on an ARM64 kernel tree specifically `deprecated/android14-6.1-2024-04` branch, targeting `arm64` (AArch64) with a user-space test harness that exercises our syscall commands (`ALLOC`, `READ`, `WRITE`, `CALL`, and `FREE`) on a target slot.

When I first started studying Android kernel exploitation I thought I had to build the entire Android OS—both the kernel and the full system image—which demands a heavy setup with around **64 GB** of RAM and **400+ GB** of storage that my laptop simply couldn't handle. Later, I realized that for kernel research specifically, I only needed to compile the kernel itself and emulate it with **QEMU**. That cut my requirements down to something I could comfortably build on my laptop using just **2–5 GB** of storage.

#### Getting Kernel

You could get specific kernel branch from [android.googlesource.com](https://android.googlesource.com/kernel/common/+refs).

For this series, I am using the `deprecated/android14-6.1-2024-04` branch. You can clone it with a shallow, single-branch checkout like this:

```bash
git clone --depth 1 --single-branch --branch deprecated/android14-6.1-2024-04 https://android.googlesource.com/kernel/common.git
```

Using `--depth 1` and `--single-branch` pulls only the latest commit on that single branch instead of downloading the entire Git history, which saves a lot of disk space.

So how to compile and emulate that kernel I won't explain it here but there's how-to blogpost for that:

<<<<<<< HEAD
https://streypaws.github.io/posts/Android-Kernel-Build-Debugging/#emulate-the-android-kernel-using-qemu

So now we get our kernel now let's create our first custom vulnerable syscall.

## Step 1: Define the UAPI Header

Both kernel space and user space need matching command enums and object layout definitions. Create `include/uapi/linux/crow_uaf.h`:

```
=======
https://streypaws.github.io/posts/Android-Kernel-Build-Debugging/

#### Installing package we need

``````c
sudo apt update && sudo apt install -y \
  git build-essential make flex bison bc \
  libssl-dev libelf-dev dwarves libncurses-dev \
  gcc-aarch64-linux-gnu g++-aarch64-linux-gnu \
  qemu-system-arm cpio
``````

So now we get our kernel now let's create our first custom vulnerable syscall.

Artifacts for this series is available in my github repo:

https://github.com/Cyb3rCr0wCC/create_hack_vulnerable_syscall

## Step 1: Define the UAPI Header

Both kernel space and user space need matching command enums and object layout definitions. Stuffs like structs enums that will be visible and usable by userspace program need to be defined in include/uapi/linux.  Create `include/uapi/linux/crow_uaf.h`:

```c
>>>>>>> 73dab2c (Complete: part1)
/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_CROW_UAF_H
#define _UAPI_LINUX_CROW_UAF_H

#include <linux/types.h>

enum crow_uaf_cmd {
	CROW_UAF_CMD_ALLOC = 1,
	CROW_UAF_CMD_FREE  = 2,
	CROW_UAF_CMD_READ  = 3,
	CROW_UAF_CMD_WRITE = 4,
	CROW_UAF_CMD_CALL  = 5,
};

struct crow_uaf_obj {
	__u64 fn;
	__u64 cookie;
};

#endif /* _UAPI_LINUX_CROW_UAF_H */
```

<<<<<<< HEAD
## Step 2: Implement the Custom Syscall (`kernel/crow_uaf.c`)

Create `kernel/crow_uaf.c` with `SYSCALL_DEFINE4(crow_uaf, ...)` managing a small table of heap-allocated objects (`slots[MAX_SLOTS]`). Each object stores a function pointer (`fn`) and a 64-bit `cookie`.

C

```
=======
We will use `crow_uaf_cmd` commands when we call syscall from userspace. 

## Step 2: Implement the Custom Syscall (`crow_uaf/crow_uaf.c`)

Create folder called `crow_uaf` at root of our kernel project dir then create `crow_uaf/crow_uaf.c` with `SYSCALL_DEFINE4(crow_uaf, ...)` managing a small table of heap-allocated objects (`slots[MAX_SLOTS]`). Each object stores a function pointer (`fn`) and a 64-bit `cookie`.

```c
>>>>>>> 73dab2c (Complete: part1)
// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/crow_uaf.h>

#define MAX_SLOTS 16

struct crow_internal_obj {
	void (*fn)(struct crow_internal_obj *obj);
	u64 cookie;
	char pad[1008];
};

static struct crow_internal_obj *slots[MAX_SLOTS];

static void crow_default_fn(struct crow_internal_obj *obj)
{
	pr_info("crow_uaf: callback invoked, cookie=0x%llx\n", obj->cookie);
}

SYSCALL_DEFINE4(crow_uaf, int, cmd, int, slot, void __user *, buf, size_t, len)
{
	struct crow_internal_obj *obj;
	struct crow_uaf_obj uobj;

	if (slot < 0 || slot >= MAX_SLOTS)
		return -EINVAL;

	switch (cmd) {
	case CROW_UAF_CMD_ALLOC:
		if (len != sizeof(struct crow_internal_obj))
			return -EINVAL;

		obj = kzalloc(sizeof(*obj), GFP_KERNEL);
		if (!obj)
			return -ENOMEM;

		obj->fn = crow_default_fn;
		obj->cookie = 0xdeadbeefcafebabeULL;
		slots[slot] = obj;
		return 0;

	case CROW_UAF_CMD_FREE:
		obj = slots[slot];
		if (!obj)
			return -ENOENT;

		kfree(obj);
		/* Intentionally left dangling for Part 2 */
		return 0;

	case CROW_UAF_CMD_READ:
		obj = slots[slot];
		if (!obj)
			return -ENOENT;
		if (len < sizeof(uobj) || !buf)
			return -EINVAL;

		uobj.fn = (u64)obj->fn;
		uobj.cookie = obj->cookie;

		if (copy_to_user(buf, &uobj, sizeof(uobj)))
			return -EFAULT;
		return 0;

	case CROW_UAF_CMD_WRITE:
		obj = slots[slot];
		if (!obj)
			return -ENOENT;
		if (len < sizeof(uobj) || !buf)
			return -EINVAL;

		if (copy_from_user(&uobj, buf, sizeof(uobj)))
			return -EFAULT;

		obj->cookie = uobj.cookie;
		return 0;

	case CROW_UAF_CMD_CALL:
		obj = slots[slot];
		if (!obj)
			return -ENOENT;

		if (obj->fn)
			obj->fn(obj);
		return 0;

	default:
		return -EINVAL;
	}
}
```

Notice what happens during `CROW_UAF_CMD_FREE`: `kfree(obj)` releases the allocation back to the slab allocator, but `slots[slot]` still holds the freed pointer. We will examine and exploit this Use-After-Free condition in Part 2.

## Step 3: Wire the Syscall into the Kernel Tree

<<<<<<< HEAD
Wire `crow_uaf` into the build system, syscall prototypes, and ARM64/generic syscall table:

1. **Build object:** Add `crow_uaf.o` to `obj-y` in `kernel/Makefile`:

   Makefile
=======
Wire `crow_uaf` into the build system, syscall and ARM64/generic syscall table:

1. **Build object:** Add `crow_uaf.o` to `obj-y` in `crow_uaf/Makefile`:
>>>>>>> 73dab2c (Complete: part1)

   ```
   obj-y += crow_uaf.o
   ```

<<<<<<< HEAD
2. **Syscall prototype:** Declare `sys_crow_uaf` in `include/linux/syscalls.h`:

   C

   ```
   asmlinkage long sys_crow_uaf(int cmd, int slot, void __user *buf, size_t len);
   ```

3. **Syscall table entry:** Assign syscall number `451` (`__NR_crow_uaf`) in `include/uapi/asm-generic/unistd.h` (used by `arm64`) and increment `__NR_syscalls` accordingly:

   C

   ```
   #define __NR_crow_uaf 451
   __SYSCALL(__NR_crow_uaf, sys_crow_uaf)
   ```

## Step 4: Build the ARM64 Kernel

From `/home/cybercrow/android-kernel-lab/android14-6.1-deprecated`, configure and build for `arm64`:

Bash

```
cd /home/cybercrow/android-kernel-lab/android14-6.1-deprecated
=======
2. **Syscall table entry:** Assign syscall number `451` (`__NR_crow_uaf`) in `include/uapi/asm-generic/unistd.h` (used by `arm64`) and increment `__NR_syscalls` accordingly, but if we look at that file:

   ![image-20261210101433700](./imgs/unistd.h.png)

   As you can see there's next available syscall number which is **451** now we will use it and increment it.

   ``````c
   #define __NR_crow_uaf 451
   __SYSCALL(__NR_crow_uaf, sys_crow_uaf)
   
   #undef __NR_syscalls
   #define __NR_syscalls 452
   ``````

Result will be like this:

![image-20261210101856176](./imgs/dir.png)

And our `include/uapi/asm-generic/unistd.h`  looks like this

![image-20261210102028874](./imgs/image-20261210102028874.png)

## Step 4: Build the ARM64 Kernel

From kernel source code root directory,  configure and build for `arm64`:

```
>>>>>>> 73dab2c (Complete: part1)
export ARCH=arm64
export SUBARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-

make defconfig
<<<<<<< HEAD
make -j"$(nproc)" Image
```

## Step 5: Write and Run the User-Space Test Harness

Our test binary exercises `CROW_UAF_CMD_ALLOC`, `CROW_UAF_CMD_READ`, `CROW_UAF_CMD_WRITE`, `CROW_UAF_CMD_CALL`, and `CROW_UAF_CMD_FREE` on `SLOT 1` and includes the cleanup guard comment when a command fails:

C

```
=======
make -j"$(nproc)"
```

## Step 5. Exporting Sanitized UAPI Headers (`headers_install`)

When compiling user-space test or exploit code against a custom kernel, pointing your compiler directly at raw kernel headers inside `include/uapi/` can cause issues. Those files still rely on kernel build transformations and contain macros meant only for kernel code.

To generate clean, user-space-safe headers—including our new `<linux/crow_uaf.h>` and syscall number `451`—we run `headers_install`:

```bash
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  INSTALL_HDR_PATH=/tmp/uapi_hdr headers_install
```

## Step 6: Write and Run the User-Space program

Our test binary exercises `CROW_UAF_CMD_ALLOC`, `CROW_UAF_CMD_READ`, `CROW_UAF_CMD_WRITE`, `CROW_UAF_CMD_CALL`, and `CROW_UAF_CMD_FREE` on `SLOT 1` and includes the cleanup guard comment when a command fails:

`main.c`

```c
>>>>>>> 73dab2c (Complete: part1)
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
<<<<<<< HEAD
- Do not issue another syscall on this slot if its state
- is uncertain: the kernel implementation leaves dangling
- pointers after FREE.
=======
     * Do not issue another syscall on this slot if its state
     * is uncertain: the kernel implementation leaves dangling
     * pointers after FREE.
>>>>>>> 73dab2c (Complete: part1)
     */

    return EXIT_FAILURE;
}
<<<<<<< HEAD
=======

>>>>>>> 73dab2c (Complete: part1)
```

Compile statically for `arm64` using the kernel's UAPI header path and run it inside your ARM64 test environment:

<<<<<<< HEAD
Bash

```
aarch64-linux-gnu-gcc -static \
    -I/home/cybercrow/android-kernel-lab/android14-6.1-deprecated/include/uapi \
    test_crow_uaf.c -o test_crow_uaf
```

Once your test harness runs cleanly end-to-end (`ALLOC` -> `READ` -> `WRITE` -> `CALL` -> `FREE`), you have a working baseline syscall ready for **Part 2: Hacking the Use-After-Free**.
=======
```bash
aarch64-linux-gnu-gcc -Wall -O2 \
  -I/tmp/uapi_hdr/include \
  main.c -o main
```

## Step 7: Emulate kernel

Now we have everything we need in order to test our linux kernel. 
In this blogpost I dont want to copy paste existing contents to show how to compile and android kernel with qemu. So you need to check

https://streypaws.github.io/posts/Android-Kernel-Build-Debugging/

After reading and doing steps shown in **streypaws** blogpost you will get something like this terminal

![image-20261210104429451](./imgs/image-20261210104429451.png)



## Step 8 Test it 

Compile and upload our userspace code to emulated kernel.

![image-20261210104636069](./imgs/compile_and_upload.png)

Compilation command shown in **Step 6.**

Now connect to emulated kernel with ssh as shown in that **streypaws** blogpost. And run that binary.

![image-20261210104825960](./imgs/run_binary.png)

If we look at the terminal where we emulated our kernel.

![image-20261210104910914](./imgs/image-20261210104910914.png)

We got some kernel messages showing that our syscall from userspace was successfully.

## Conclusion

That wraps up Part 1. We have a custom ARM64 Android kernel (`deprecated/android14-6.1-2024-04`) built and running in emulation, wired up with our `crow_uaf` syscall (`__NR_crow_uaf` 451), sanitized UAPI headers exported to `/tmp/uapi_hdr`, and a user-space harness confirming that `ALLOC`, `READ`, `WRITE`, `CALL`, and `FREE` all reach kernel space as expected.

More importantly, the plumbing for our bug is now in place: `CROW_UAF_CMD_FREE` releases the heap object with `kfree()` while leaving a stale pointer behind in `slots[slot]`. In **Part 2**, we will turn that dangling pointer into an actual exploit—analyzing the slab behavior, leaking kernel addresses, and hijacking control flow.
>>>>>>> 73dab2c (Complete: part1)
