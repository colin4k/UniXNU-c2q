extern void queue_failed(void) __attribute__((noreturn));
static void pm_check(int ok) { if (!ok) queue_failed(); }
#undef panic
#define panic(...) queue_failed()
#undef PMAP_TRACE
#define PMAP_TRACE(...) ((void)0)
static pt_entry_t wimg_to_pte(unsigned int wimg, pmap_paddr_t pa);
static struct pmap kernel_pmap_store;
#define kernel_pmap (&kernel_pmap_store)
static const bool nx_enabled = true;
static vm_offset_t physmap_base, physmap_end;
#define zone_spans_ro_va(...) false
#define pmap_expand(...) (queue_failed(),KERN_FAILURE)
#define pmap_phys_write_disable(...) queue_failed()
#define pmap_verify_preemptible() pm_check(__builtin_arm_rsr64("daif") & 0x80)
#define PMAP_FOOTPRINT_SUSPENDED(...) false

// One kernel pmap, IRQs masked. One extra PV node for the alias test. Keep XNU's
// lock bit in the packed pointer, but do not call the SMP lock subsystem.
static uintptr_t alias_bias;
static pv_entry_t *heads[32];
static pp_attr_t attributes[32];
pv_entry_t **pv_head_table = heads;
volatile pp_attr_t *pp_attr_table = attributes;
pmap_paddr_t vm_first_phys, vm_last_phys;
const ppnum_t vm_page_fictitious_addr = (ppnum_t)-1;
static unsigned lock_depth, pv_depth, tlb_calls, tlb_pages;
static pmap_lock_mode_t held;
static struct { pv_free_list_t pv_free; } cpu_fixture;

static bool pm_lock(pmap_t p, pmap_lock_mode_t mode)
{
    pm_check(p == kernel_pmap && !lock_depth && !pv_depth);
    lock_depth = 1;
    held = mode;
    return true;
}
static void pm_unlock(pmap_t p, pmap_lock_mode_t mode)
{
    pm_check(p == kernel_pmap && lock_depth && held == mode && !pv_depth);
    lock_depth = 0;
}
static bool pm_upgrade(pmap_t p)
{
    pm_unlock(p,PMAP_LOCK_SHARED);
    return pm_lock(p,PMAP_LOCK_EXCLUSIVE);
}
static void pm_pv_lock(unsigned i)
{
    pm_check(i < 32 && lock_depth && !pv_depth && !((uintptr_t)heads[i] & PVH_FLAG_LOCK));
    heads[i] = (pv_entry_t *)((uintptr_t)heads[i] | PVH_FLAG_LOCK);
    pv_depth = i+1;
}
static void pm_pv_unlock(unsigned i)
{
    pm_check(pv_depth == i+1 && lock_depth);
    pvh_assert_locked(i);
    heads[i] = (pv_entry_t *)((uintptr_t)heads[i] & ~PVH_FLAG_LOCK);
    pv_depth = 0;
}

vm_map_address_t phystokv(pmap_paddr_t pa)
{
    pm_check(pa_valid(pa) && !(pa & 4095));
    return alias_bias+pa;
}

// XNU supplies the range and orders the writes and completion barriers.
// No ASIDs in this fixture. Invalidate each requested page at EL1.
static void flush_range(vm_offset_t va,size_t length,pmap_t p,bool leaf,bool strong)
{
    pm_check(p == kernel_pmap && va >= p->min && va < p->max);
    pm_check(length && length <= p->max-va && !((va|length) & 4095));
    ++tlb_calls;
    for (size_t i=0;i<length;i+=4096) {
        __asm__ volatile("tlbi vaae1is, %0" :: "r"(((va+i)>>12)&0xfffffffffffUL) : "memory");
        ++tlb_pages;
    }
}
const struct page_table_ops native_pt_ops = {
    .wimg_to_pte = wimg_to_pte,
    .flush_tlb_region_async = flush_range,
};

#undef validate_pmap_mutable
#define validate_pmap_mutable(p) pm_check((p) == kernel_pmap)
#define pmap_lock_preempt pm_lock
#define pmap_lock pm_lock
#define pmap_unlock pm_unlock
#define pmap_lock_shared_to_exclusive pm_upgrade
#define pmap_assert_locked(p,m) pm_check((p) == kernel_pmap && lock_depth && held == (m))
#define pvh_lock pm_pv_lock
#define pvh_unlock pm_pv_unlock
#define get_preemption_level() pv_depth
#undef pmap_pending_preemption
#define pmap_pending_preemption() false
#define pmap_get_cpu_data() (&cpu_fixture)
#define pmap_flush_noncoherent_page(...) queue_failed()
#define pmap_set_ptov_ap(...) queue_failed()
#define pmap_cache_attributes(pn) (pm_check(pa_valid((uintptr_t)(pn)<<12)), VM_WIMG_COPYBACK)
#define pmap_tte_deallocate(...) queue_failed()
#define pmap_ledger_credit(...) queue_failed()
static size_t removed_bytes;
#define pmap_ledger_debit(p,key,bytes) do { pm_check((p) == kernel_pmap); removed_bytes += (bytes); } while (0)
#define ptep_get_pmap(...) (queue_failed(),PMAP_NULL)
#define ptep_get_va(...) (queue_failed(),0)
#define OSAddAtomic16(...) (queue_failed(),0)
#define testbit(...) (queue_failed(),0)
#undef is_dram_addr
#define is_dram_addr(pa) pa_valid(pa)
#define ptep_get_info(...) (queue_failed(),(ptd_info_t *)0)
#define kern_feature_override(...) 0

// Reserved, naturally aligned storage. The list conversion, insertion and
// collapse are XNU's. No VM allocation is allowed while holding a PV lock.
static pv_entry_t nodes[2] __attribute__((aligned(64)));
static unsigned used_nodes, node_allocs;
pv_alloc_return_t pv_alloc(pmap_t p, unsigned i, pmap_lock_mode_t mode,
                           unsigned options, pv_entry_t **out)
{
    pm_check(p == kernel_pmap && pv_depth == i+1 && lock_depth && held == mode);
    for (unsigned j=0;j<2;j++) {
        if (used_nodes & (1u<<j)) continue;
        *out = (pv_entry_t *)(alias_bias+(uintptr_t)&nodes[j]);
        used_nodes |= 1u<<j;
        ++node_allocs;
        --cpu_fixture.pv_free.count;
        return PV_ALLOC_SUCCESS;
    }
    return PV_ALLOC_FAIL;
}
void pv_free(pv_entry_t *node)
{
    pm_check(lock_depth && pv_depth);
    for (unsigned j=0;j<2;j++) {
        if ((uintptr_t)node != alias_bias+(uintptr_t)&nodes[j]) continue;
        pm_check(used_nodes & (1u<<j));
        used_nodes &= ~(1u<<j);
        ++cpu_fixture.pv_free.count;
        return;
    }
    queue_failed();
}
