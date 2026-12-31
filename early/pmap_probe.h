enum pm_op { PM_INIT, PM_RW, PM_RO, PM_REMOVE, PM_FINISH };
struct pm_counts { unsigned enters, flushes, pages, nodes; };
extern void pm_call(unsigned op, uintptr_t addr, uintptr_t arg);

enum vm_stage { VM_BOOT_CHECK, VM_ZONE_CHECK, VM_MAP_CHECK, VM_FAULT_SETUP,
                VM_FAULT_RESOLVE, VM_FAULT_RELEASE, VM_HASH_CHECK, VM_TASK_SETUP, VM_INTERNAL };
extern void vmboot_call(uintptr_t,uint64_t *,enum vm_stage);
