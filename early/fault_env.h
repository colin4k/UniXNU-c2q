// No pager daemon, VM statistics service or physical aperture on QEMU.
static unsigned zero_count;
static unsigned long vm_pmap_enter_retried;
extern void fixture_fault_mapped(uintptr_t,uintptr_t,bool);
#undef counter_inc
#define counter_inc(c) ((void)0)
#undef VM_DYNAMIC_PAGING_ENABLED
#define VM_DYNAMIC_PAGING_ENABLED() true
#define vm_fault_enqueue_throttled_locked(m) resident_failed()
#undef DEBUG4K_FAULT
#define DEBUG4K_FAULT(...) resident_failed()
static uintptr_t fill_frame;
static void zero_frame(ppnum_t page)
{
    boot_check(fill_frame && fill_frame == ((uintptr_t)page << 12));
    ++zero_count;
    __builtin_memset((void *)fill_frame,0,4096);
}
#define pmap_zero_page zero_frame
extern pmap_paddr_t pmap_vtophys(pmap_t,addr64_t);
