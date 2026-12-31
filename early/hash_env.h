// The test uses internal, non-purgeable objects on one IRQ-masked CPU.
// Keep track of object ownership and each visit to a bucket lock.
static vm_object_t held_object;
static lck_spin_t *held_bucket;
static unsigned bucket_visits;
static void bucket_acquire(lck_spin_t *p)
{
    require_vm(held_object && !held_bucket);
    require_vm(p >= vm_page_bucket_locks && p < vm_page_bucket_locks+vm_page_bucket_lock_count);
    held_bucket = p;
    ++bucket_visits;
}
static void bucket_release(lck_spin_t *p)
{
    require_vm(held_bucket == p);
    held_bucket = NULL;
}
#undef vm_object_lock_assert_held
#undef vm_object_lock_assert_exclusive
#define vm_object_lock_assert_held(o) require_vm(held_object == (o))
#define vm_object_lock_assert_exclusive(o) vm_object_lock_assert_held(o)
#undef lck_spin_lock_grp
#undef lck_spin_unlock
#define lck_spin_lock_grp(p,g) bucket_acquire(p)
#define lck_spin_unlock(p) bucket_release(p)
#undef LCK_MTX_ASSERT
#define LCK_MTX_ASSERT(p,m) require_vm((m) == LCK_MTX_ASSERT_NOTOWNED)
#undef PMAP_SET_CACHE_ATTR
#define PMAP_SET_CACHE_ATTR(...) resident_failed()
#define pmap_set_cache_attributes(...) resident_failed()
#define vm_object_cache_remove(...) resident_failed()
#define vm_object_ledger_tag_ledgers(...) resident_failed()
#define vm_page_deactivate(...) resident_failed()
#undef VM_OBJECT_WIRED_PAGE_UPDATE_START
#undef VM_OBJECT_WIRED_PAGE_UPDATE_END
#undef VM_OBJECT_WIRED_PAGE_ADD
#undef VM_OBJECT_WIRED_PAGE_REMOVE
#define VM_OBJECT_WIRED_PAGE_UPDATE_START(...) resident_failed()
#define VM_OBJECT_WIRED_PAGE_UPDATE_END(...) resident_failed()
#define VM_OBJECT_WIRED_PAGE_ADD(...) resident_failed()
#define VM_OBJECT_WIRED_PAGE_REMOVE(...) resident_failed()
#define vm_object_tracking_btlog NULL
#undef OSAddAtomic
#define OSAddAtomic(n,p) __atomic_fetch_add((p),(n),__ATOMIC_RELAXED)
#undef assertf
#define assertf(test,...) require_vm(!!(test))
#define ledger_credit(...) resident_failed()
#define ledger_debit(...) resident_failed()
static struct { unsigned reusable_count, reused_remove; } vm_page_stats_reusable;
static const struct memory_object_pager_ops shared_region_pager_ops;
static int shared_region_pagers_resident_count, shared_region_pagers_resident_peak;
#undef OSCompareAndSwap
#define OSCompareAndSwap(...) (resident_failed(),false)
#define vm_page_lockspin_queues() resident_failed()
unsigned int vm_page_internal_count, vm_page_external_count;
unsigned int vm_page_purgeable_count, vm_page_purgeable_wired_count;
unsigned int vm_page_xpmapped_external_count;
