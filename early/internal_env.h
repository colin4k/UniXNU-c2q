// QEMU single-page, anonymous fault path. Unexpected pager, copy and
// submap operations are fatal so the probe cannot silently fall back.
#undef assert
#define assert(x) boot_check(!!(x))
#undef assertf
#define assertf(x,...) assert(x)
#undef KDBG_RELEASE
#define KDBG_RELEASE(...) ((void)0)
#undef KDBG_FILTERED
#define KDBG_FILTERED(...) ((void)0)
#define ktriage_record(...) ((void)0)
#define vm_page_lookup resident_lookup
#define get_preemption_level() 0
#define kernel_map fault_map
#define compressor_map VM_MAP_NULL
static unsigned long vm_pmap_enter_blocked, vm_fault_collapse_total, vm_fault_collapse_skipped;
static unsigned vm_copied_on_read;
#define vm_page_guard_addr ((ppnum_t)-2)
#define vm_protect_privileged_from_untrusted 0
#define current_proc_is_privileged() (resident_failed(),false)
#define vm_pageout_protect_realtime 0
#define MUST_ASK_PAGER(...) (resident_failed(),false)
#define vm_compressor_options_t int
#define C_KEEP 0
#define C_DONT_BLOCK 0
#define vm_compressor_pager_get(...) (resident_failed(),0)
#define vm_compressor_pager_count(...) (resident_failed(),0)
#define VM_STAT_DECOMPRESSIONS(...) resident_failed()
#define vm_fault_is_sequential(...) ((void)0)
#define vm_fault_deactivate_behind(...) ((void)0)
#define throttle_lowpri_io(...) resident_failed()
#define vm_page_throttled(...) 0
#define __VM_FAULT_THROTTLE_FOR_PAGEOUT_SCAN__(...) resident_failed()
#define vm_record_rtfault(...) resident_failed()
#define vm_fault_page(...) (resident_failed(),KERN_FAILURE)
#define current_task() (current_thread()->t_tro->tro_task)
#define vm_fault_cs_handle_violation(...) (resident_failed(),KERN_FAILURE)
#define vm_page_validate_cs(...) resident_failed()
#define pmap_get_vm_map_cs_enforced(...) (resident_failed(),false)
#define cs_debug 0
static unsigned vm_cs_revalidates;
#define vm_fault_enqueue_page(o,m,w,ch,tag,nc,kind,kr) \
    boot_check((o)==fault_object && (m)==fault_page && !(w) && !(ch) && !(nc) && (kr)==KERN_SUCCESS)
#undef DTRACE_VM2
#undef DTRACE_VM3
#undef DTRACE_VM5
#undef DTRACE_VM6
#define DTRACE_VM2(...) ((void)0)
#define DTRACE_VM3(...) ((void)0)
#define DTRACE_VM5(...) ((void)0)
#define DTRACE_VM6(...) ((void)0)

// No lock contention on one CPU. In the retry case deliberately lose the
// first shared-to-exclusive conversion, including the shared lock itself.
static bool map_held, lose_upgrade;
static unsigned object_level, map_reads, upgrades, lost, allocations;
enum { OBJ_READ = 1, OBJ_WRITE = 2 };
static bool upgrade(vm_object_t o)
{
    boot_check(o == fault_object && map_held && object_level == OBJ_READ);
    ++upgrades;
    if (lose_upgrade) {
        boot_check(!allocations && !fill_frame);
        lose_upgrade = false;
        object_level = 0;
        ++lost;
        return false;
    }
    object_level = OBJ_WRITE;
    return true;
}
static void lock_object(vm_object_t o, unsigned level)
{
    boot_check(o == fault_object && map_held && !object_level);
    object_level = level;
}
static void map_read(vm_map_t map, bool enter)
{
    boot_check(map == fault_map && !object_level && enter != map_held);
    map_held = enter;
    if (enter) ++map_reads;
}
#undef DTRACE_VM
#define DTRACE_VM(...) ((void)0)
#undef vm_map_lock_read
#undef vm_map_unlock_read
#undef vm_map_lock_assert_held
#undef vm_map_lock_assert_shared
#undef vm_map_lock_assert_exclusive
#undef vm_map_lock
#undef vm_map_unlock
#undef vm_map_lock_write_to_read
#define vm_map_lock_read(m) map_read(m,true)
#define vm_map_unlock_read(m) map_read(m,false)
#define vm_map_lock_assert_held(m) boot_check(map_held && (m)==fault_map)
#define vm_map_lock_assert_shared(m) vm_map_lock_assert_held(m)
#define vm_map_lock_assert_exclusive(m) resident_failed()
#define vm_map_lock(...) resident_failed()
#define vm_map_unlock(...) resident_failed()
#define vm_map_lock_read_to_write(m) (resident_failed(),0)
#define vm_map_lock_write_to_read(...) resident_failed()
#undef vm_object_lock_assert_held
#undef vm_object_lock_assert_exclusive
#undef vm_object_lock_assert_shared
#define vm_object_lock_assert_held(o) boot_check((o)==fault_object && object_level)
#define vm_object_lock_assert_exclusive(o) boot_check((o)==fault_object && object_level==OBJ_WRITE)
#define vm_object_lock_assert_shared(o) boot_check((o)==fault_object && object_level==OBJ_READ)
#define vm_object_lock_shared(o) lock_object(o,OBJ_READ)
#define vm_object_lock(o) lock_object(o,OBJ_WRITE)
#define vm_object_lock_check_contended(o) (lock_object(o,OBJ_WRITE),false)
#define vm_object_unlock(o) do { vm_object_lock_assert_held(o); object_level = 0; } while (0)
#define vm_object_lock_upgrade(o) upgrade(o)
#undef LCK_MTX_ASSERT
#define LCK_MTX_ASSERT(l,s) boot_check((s)==LCK_MTX_ASSERT_NOTOWNED)
typedef uintptr_t (*frame_request_t)(void);
static frame_request_t request_frame;
static vm_page_t supplied_page(int options)
{
    boot_check(object_level == OBJ_WRITE && !options && !allocations && !fault_page);
    boot_check(request_frame && !fill_frame && map_held);
    fill_frame = request_frame();
    request_frame = NULL;
    boot_check(fill_frame && !(fill_frame & 4095));
    unsigned index = (fill_frame>>12)-vm_first_phys_ppnum;
    boot_check(index < 32);
    fault_page = &vm_pages[index];
    boot_check(VM_PAGE_GET_PHYS_PAGE(fault_page)==(fill_frame>>12) && fault_page->vmp_busy);
    ++allocations;
    return fault_page;
}
#define vm_page_grab_options(f) supplied_page(f)
#define vm_page_insert(m,o,off) resident_insert(o,m,off)

// These paths require an external pager, a shadow chain, page queues or
// execution permissions. They cannot occur on the read-only fixture.
#define override_nx(...) false
#define log_stack_execution_failure(...) resident_failed()
#define pmap_enforces_execute_only(...) (resident_failed(),false)
#define pmap_disconnect(...) resident_failed()
#define pmap_lock_phys_page(...) resident_failed()
#define pmap_unlock_phys_page(...) resident_failed()
#define pmap_sync_page_data_phys(...) resident_failed()
#define task_update_logical_writes(...) resident_failed()
#define vnode_pager_dirtied(...) resident_failed()
#define vm_object_collapse(...) resident_failed()
#define vm_page_copy(...) resident_failed()
#define vm_pageout_steal_laundry(...) resident_failed()
#define vm_pageout_throttle_up(...) resident_failed()
#define vm_page_lockspin_queues() resident_failed()
#undef vm_page_lock_queues
#undef vm_page_unlock_queues
#define vm_page_lock_queues() resident_failed()
#define vm_page_unlock_queues() resident_failed()
#undef VM_PAGE_CONSUME_CLUSTERED
#define VM_PAGE_CONSUME_CLUSTERED(...) resident_failed()
#undef VM_CONFIG_COMPRESSOR_IS_PRESENT
#define VM_CONFIG_COMPRESSOR_IS_PRESENT false
#undef VM_KERNEL_ADDRHIDE
#define VM_KERNEL_ADDRHIDE(addr) (addr)
#define set_thread_pagein_error(...) resident_failed()
#define mach_continuous_time() (resident_failed(),0)
#define thread_block(...) (resident_failed(),THREAD_INTERRUPTED)
#define assert_wait(...) (resident_failed(),THREAD_INTERRUPTED)
#define thread_wakeup_prim(...) (resident_failed(),KERN_FAILURE)
static uint64_t tracking_reads, tracking_writes;
#define vm_object_access_tracking_reads tracking_reads
#define vm_object_access_tracking_writes tracking_writes
#define vm_object_wakeup(...) resident_failed()
