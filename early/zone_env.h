// Four contiguous virtual pages. Queue heads are offsets in the registration
// array instead of Mach-O __DATA. Metadata uses XNU's biased page-number base.
static struct zone_page_metadata metadata[COPIES];
static struct zone_stats stats[COPIES];
static bitmap_t external_bits[COPIES * 2];
static struct { struct zone_page_metadata *zi_meta_base; } zone_info;
#define zba_slot_base() external_bits
#define zone_pageq_base() ((zone_pva_t *)registrations)
#define zone_has_index(z,i) ((i)<COPIES && (z)==&registrations[i])
#define from_zone_map(a,n) ((uintptr_t)(a)-backing[OBJECTS] <= COPIES*4096-(n))
#define zone_page_metadata_index_confusion_panic(...) resident_failed()
#define zone_page_metadata_list_corruption(...) resident_failed()
#define zone_invalid_element_panic(...) resident_failed()
#define zone_meta_double_free_panic(...) resident_failed()
#define zone_page_meta_accounting_panic(...) resident_failed()
#define zone_accounting_panic(...) resident_failed()
#define zone_nofail_panic(...) resident_failed()
#define zone_wakeup_exhausted_waiters(...) resident_failed()
#undef zpercpu_count
#define zpercpu_count() 1
#undef zpercpu_get_cpu
#define zpercpu_get_cpu(p,cpu) (p)
#undef zpercpu_get
#define zpercpu_get(p) (p)
#undef zpercpu_foreach
#define zpercpu_foreach(it,p) for (zone_stats_t it=(p);it;it=NULL)
#undef cpu_number
#define cpu_number() 0
#define zone_caching_disabled 0
#define zone_early_scramble_rr(...) resident_failed()
#define zone_share_always 1
#define zone_early_thres_mul 1
#define zone_expand_locked(...) resident_failed()
#define zone_expand_async_schedule_if_allowed(z) boot_check(held_zone==(z))
#define ZALLOC_LOG(...) ((void)0)
#undef ZALLOC_ENABLE_ZERO_CHECK
#define ZALLOC_ENABLE_ZERO_CHECK 0
#undef DTRACE_VM2
#define DTRACE_VM2(...) ((void)0)

static zone_t held_zone;
#define zone_unlock fixture_unlock
#define zba_extra_ref_ptr(...) (resident_failed(),(vm_tag_t *)NULL)
#define pgz_sample(...) (resident_failed(),false)
#define pgz_protect(...) (resident_failed(),0)
static void zone_lock_nopreempt_check_contention(zone_t z)
{
    boot_check(!held_zone && (__builtin_arm_rsr64("daif") & 0x80));
    held_zone = z;
}
static void zone_unlock(zone_t z)
{
    boot_check(z && held_zone == z);
    held_zone = NULL;
}
