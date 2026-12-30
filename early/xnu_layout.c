// Compile only with the pinned, patched XNU source and an ARM64 Darwin target.
#include <stdbool.h>
#include "handoff.h"
#include <mach/arm/vm_types.h>
#include <pexpert/arm64/board_config.h>
#include <pexpert/arm64/boot.h>

#define MATCH(ours, theirs) \
    _Static_assert(offsetof(struct args64,ours)==offsetof(boot_args,theirs) && \
                   sizeof(((struct args64 *)0)->ours)==sizeof(((boot_args *)0)->theirs), #theirs)
MATCH(revision,Revision);
MATCH(version,Version);
MATCH(virt,virtBase);
MATCH(phys,physBase);
MATCH(size,memSize);
MATCH(top,topOfKernelData);
MATCH(video,Video);
MATCH(machine,machineType);
MATCH(tree,deviceTreeP);
MATCH(tree_bytes,deviceTreeLength);
MATCH(command,CommandLine);
MATCH(flags,bootFlags);
MATCH(actual,memSizeActual);
_Static_assert(sizeof(boot_args)==sizeof(struct args64), "boot_args size");
_Static_assert(kBootArgsRevision2==2 && kBootArgsVersion2==2, "boot version");
_Static_assert(MAX_CPUS==8 && MAX_CPU_CLUSTERS==2 && __ARM_AMP__==1, "SM8250 topology");
