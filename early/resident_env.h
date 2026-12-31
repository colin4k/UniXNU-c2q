// Single CPU, no VM clients before startup. All native entry points are
// called on the high alias so XNU's packed queue heads are representable.
extern void resident_failed(void) __attribute__((noreturn));
static void require_vm(int ok) { if (!ok) resident_failed(); }
#undef assert
#define assert(x) require_vm(!!(x))
#undef panic
#define panic(...) resident_failed()
#undef printf
#define printf(...) ((void)0)
#undef kprintf
#define kprintf(...) ((void)0)
#undef bzero
#define bzero(p,n) __builtin_memset((p),0,(n))
#define PE_parse_boot_argn(...) FALSE
#define kernel_debug_string_early(...) ((void)0)
#define kernel_startup_initialize_upto(...) ((void)0)
#define vm_tag_init() ((void)0)
#define ml_get_booter_memory_size() 0
#define absolutetime_to_nanoseconds(t,v) (*(v)=0)
#define fillPage(...) resident_failed()
#define patch_low_glo_vm_page_info(...) ((void)0)
#undef VM_CHECK_MEMORYSTATUS
#define VM_CHECK_MEMORYSTATUS ((void)0)
#define lck_mtx_init(...) ((void)0)
#define lck_spin_init(...) ((void)0)

pmap_paddr_t first_avail, avail_end;
uint64_t max_mem;
vm_size_t page_size = 4096, page_mask = 4095;
int page_shift = 12;
unsigned int vm_first_phys_ppnum;
unsigned int vm_page_free_count, vm_page_free_wanted, vm_page_free_wanted_privileged;
unsigned int vm_page_stolen_count, vm_page_wire_count, vm_page_wire_count_initial;
unsigned int vm_lopage_free_limit, vm_lopage_free_count;
ppnum_t max_valid_low_ppnum = PPNUM_MAX;
uint64_t booter_size;
boolean_t vm_himemory_mode;
struct purgeable_q purgeable_queues[PURGEABLE_Q_TYPE_MAX];
queue_head_t purgeable_nonvolatile_queue;
int purgeable_nonvolatile_count;
struct vm_speculative_age_q vm_page_queue_speculative[VM_PAGE_MAX_SPECULATIVE_AGE_Q+1];
vm_page_queue_head_t vm_lopage_queue_free VM_PAGE_PACKED_ALIGNED;
vm_page_queue_head_t vm_page_queue_cleaned VM_PAGE_PACKED_ALIGNED;
#if CONFIG_SECLUDED_MEMORY
unsigned int vm_page_free_wanted_secluded, vm_page_secluded_target;
unsigned int vm_page_secluded_count, vm_page_secluded_count_free, secluded_mem_mb;
uint64_t secluded_shutoff_trigger, secluded_shutoff_headroom;
#endif

int PAGE_SHIFT_CONST = 12;
#define FIRST_FRAME 0x40200000UL
#define ARENA_START (FIRST_FRAME - 2*4096)
#define ARENA_END (FIRST_FRAME + 32*4096)
static uintptr_t kva_bias;
static unsigned stolen_maps;
static void arena_space(vm_offset_t *start, vm_offset_t *end)
{
    *start = kva_bias+ARENA_START;
    *end = kva_bias+ARENA_END;
}

// pmap_steal_memory uses the existing boot mapping. Verify each translation,
// including write access, before returning the mapped address to XNU.
static kern_return_t arena_enter(uintptr_t va, ppnum_t ppn)
{
    uintptr_t pa = (uintptr_t)ppn << 12;
    require_vm(pa == ARENA_START + stolen_maps*4096 && pa < FIRST_FRAME);
    require_vm(va == kva_bias+pa);
    uint64_t par;
    __asm__ volatile("at s1e1w, %1; isb; mrs %0, par_el1" : "=r"(par) : "r"(va) : "memory");
    require_vm(!(par & 1) && (par & 0x0000fffffffff000UL) == pa);
    ++stolen_maps;
    return KERN_SUCCESS;
}
#define pmap_virtual_space arena_space
#define pmap_enter(map,va,pn,...) arena_enter(va,pn)
void vm_packing_pointer_invalid(vm_offset_t ptr, vm_packing_params_t params)
{
    resident_failed();
}

// One CPU and one magazine. Sleep, pressure, pageout and non-kernel clients
// are outside this experiment. Stop if an unexpected path is taken.
static vm_page_t local_free_pages;
static int local_start_color;
static unsigned preempt_level, free_lock, grab_count;
static struct { unsigned vm_page_pages_freed; } release_stats;
static void locked_free(void) { require_vm(!free_lock); free_lock = 1; }
static void unlocked_free(void) { require_vm(free_lock); free_lock = 0; }
#undef PERCPU_GET
#undef PERCPU_GET_WITH_BASE
#define PERCPU_GET(name) (&local_##name)
#define PERCPU_GET_WITH_BASE(base,name) PERCPU_GET(name)
#define current_percpu_base() 0
#undef disable_preemption
#undef enable_preemption
#define disable_preemption() (++preempt_level)
#define enable_preemption() require_vm(preempt_level-- == 1)
#undef LCK_MTX_ASSERT
#define LCK_MTX_ASSERT(...) ((void)0)
#define vm_free_page_lock_spin locked_free
#define vm_free_page_lock locked_free
#define vm_free_page_unlock unlocked_free
#define vm_page_lock_queues() resident_failed()
#define vm_page_unlock_queues() resident_failed()
#define vm_page_trylock_queues() (resident_failed(),0)
#define vm_page_grab_diags() ((void)0)
#define vm_page_validate_no_references(...) ((void)0)
#define pmap_is_noencrypt(...) FALSE
#define pmap_clear_noencrypt(...) ((void)0)
#define vm_check_refs_on_free FALSE
#define vm_pageout_vminfo release_stats
#define vm_pageout_running FALSE
#define vm_get_delayed_page(...) (resident_failed(),VM_PAGE_NULL)
#define current_task_early() TASK_NULL
#define vm_page_assign_special_state(...) resident_failed()
#define task_can_use_secluded_mem(...) (resident_failed(),FALSE)
#define num_tasks_can_use_secluded_mem 0
#define vm_page_grab_secluded() (resident_failed(),VM_PAGE_NULL)
#define vps_dynamic_priority_enabled FALSE
#define wakeup_one_with_inheritor(...) resident_failed()
#undef thread_wakeup
#undef thread_wakeup_one
#define thread_wakeup(...) resident_failed()
#define thread_wakeup_one(...) resident_failed()
#undef VM_PAGE_WAIT
#define VM_PAGE_WAIT() resident_failed()
#undef counter_inc
#undef counter_inc_preemption_disabled
#define counter_inc(...) resident_failed()
#define counter_inc_preemption_disabled(...) (++grab_count)
#undef VM_DEBUG_EVENT
#undef VM_DEBUG_CONSTANT_EVENT
#define VM_DEBUG_EVENT(...) ((void)0)
#define VM_DEBUG_CONSTANT_EVENT(...) ((void)0)
boolean_t vm_lopage_refill;
struct vm_page_secluded_data vm_page_secluded;
unsigned int vm_page_secluded_count_over_target;
unsigned int vm_page_free_min, vm_page_free_reserved, vm_page_free_target, vm_page_realtime_count;
