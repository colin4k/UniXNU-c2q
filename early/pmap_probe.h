enum pm_op { PM_INIT, PM_RW, PM_RO, PM_REMOVE, PM_FINISH };
struct pm_counts { unsigned enters, flushes, pages, nodes; };
extern void pm_call(unsigned op, uintptr_t addr, uintptr_t arg);
