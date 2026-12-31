// Single CPU, no startup daemons or dynamically growing zone maps.
extern void resident_failed(void) __attribute__((noreturn));
static void boot_check(int ok) { if (!ok) resident_failed(); }
#undef panic
#define panic(...) resident_failed()
#undef printf
#define printf(...) ((void)0)
#define PE_parse_boot_argn(...) FALSE
#define ml_early_cpu_max_number() 0
#define sane_size (512ULL << 20)
static unsigned zpercpu_early_count, random_inits, scheduled;
uint16_t _zc_mag_size = 8;
#undef zpercpu_foreach_cpu
#define zpercpu_foreach_cpu(i) for (unsigned i=0;i<zpercpu_early_count;i++)
#define random_bool_init(...) (++random_inits)
#define thread_call_setup_with_options(...) (++scheduled)
static unsigned pgz_dummy;
#undef PERCPU_GET_MASTER
#define PERCPU_GET_MASTER(...) (&pgz_dummy)
zone_security_flags_t zone_security_array[MAX_ZONES];
// Fixed test inputs for the submap selection loop. No entropy service.
static unsigned submap_inputs;
#define zalloc_random_uniform32(min,max) (submap_inputs++ % (max))

static struct { struct vm_object obj; } VM_PAGE_PACKED_ALIGNED special[4];
#define kernel_object_default (&special[0].obj)
#define compressor_object (&special[1].obj)
#define retired_pages_object (&special[2].obj)
#define exclaves_object (&special[3].obj)
static zone_t vm_object_zone;
static queue_head_t vm_object_cached_list, vm_object_reaper_queue;
#undef vm_object_lock_init
#define vm_object_lock_init(...) ((void)0)
#define vm_object_tracking_btlog NULL
#define vm_map_range_map_init() ((void)0)
static int malloc_no_cow = 1;
uint64_t vm_memory_malloc_no_cow_mask;
static vm_offset_t map_data, kentry_data, map_holes_data;
static vm_size_t map_data_size, kentry_data_size, map_holes_data_size;
#undef VM_PAGE_MOVE_STOLEN
#define VM_PAGE_MOVE_STOLEN(n) boot_check((n)==3)

// Only the zone registration interface is modeled. Backing pages come from
// the resident VM experiment, with one page per supported element type.
enum { OBJECTS, MAPS, ENTRIES, HOLES, COPIES, GROUPS };
static struct zone registrations[GROUPS];
static unsigned created, crammed, allocated;
static uintptr_t backing[GROUPS];
#undef vm_map_zone
#undef vm_map_entry_zone
#undef vm_map_holes_zone
#define vm_map_zone (&registrations[MAPS])
#define vm_map_entry_zone (&registrations[ENTRIES])
#define vm_map_holes_zone (&registrations[HOLES])
void *_NSConcreteGlobalBlock;

static zone_t register_type(unsigned kind, vm_size_t size, zone_create_flags_t flags)
{
    boot_check(kind == created && kind < GROUPS && size && size <= 4096);
    boot_check((flags & ZC_NOENCRYPT) && (kind == COPIES || (flags & ZC_VM)));
    zone_t z = &registrations[created++];
    z->z_elem_size = size;
    return z;
}
#define zone_create(name,size,flags) register_type(OBJECTS,size,flags)
zone_t zone_create_ext(const char *name, vm_size_t size, zone_create_flags_t flags,
                       zone_id_t zid, void (^setup)(zone_t))
{
    unsigned kind = zid == ZONE_ID_VM_MAP ? MAPS : zid == ZONE_ID_VM_MAP_ENTRY ? ENTRIES :
                    zid == ZONE_ID_VM_MAP_HOLES ? HOLES : zid == ZONE_ID_VM_MAP_COPY ? COPIES : GROUPS;
    zone_t z = register_type(kind,size,flags);
    if (setup) setup(z);
    return z;
}
static void bind_zone(zone_t z, uintptr_t address, vm_size_t length)
{
    unsigned kind = ++crammed;
    boot_check(kind <= HOLES && z == &registrations[kind] && length == 4096);
    boot_check(address == backing[OBJECTS]+kind*4096);
    backing[kind] = address;
    z->z_elems_free = length / z->z_elem_size;
}
#define zone_cram_early bind_zone

static void *early_element(zone_t z)
{
    unsigned kind = z-registrations;
    boot_check(kind < GROUPS && backing[kind] && z->z_elems_free);
    unsigned offset = 4096/z->z_elem_size - z->z_elems_free--;
    ++allocated;
    return (void *)(backing[kind] + offset*z->z_elem_size);
}
#undef zalloc_flags
#define zalloc_flags(zone,flags) early_element(zone)
