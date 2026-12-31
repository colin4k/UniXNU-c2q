// The root and two lower tables already exist. Only the 64-page window
// belongs to this pmap. Check XNU's walk against TTBR1 and the fixture.
static unsigned enters, new_mappings;
static uintptr_t unwired_leaf;

static void bind_tables(uintptr_t start, uintptr_t first, uintptr_t bias)
{
    alias_bias = bias;
    physmap_base = bias+0x40000000UL;
    physmap_end = physmap_base+0x20000000UL;
    vm_first_phys = first;
    vm_last_phys = first+32*4096;
    pm_check(PAGE_SIZE == 4096 && PAGE_RATIO == 1 && !lock_depth);
    pm_check(start > physmap_end && !(start & 0x1fffff));
    uintptr_t root = __builtin_arm_rsr64("ttbr1_el1") & 0x0000fffffffff000UL;
    pm_check(root == 0x40011000);
    kernel_pmap->tte = (tt_entry_t *)(bias+root);
    kernel_pmap->min = start;
    kernel_pmap->max = start+64*4096;
    kernel_pmap->type = PMAP_TYPE_KERNEL;
    kernel_pmap->nx_enabled = true;
    cpu_fixture.pv_free.count = 2;
    pm_check(!pmap_pte(kernel_pmap,start-4096) && !pmap_pte(kernel_pmap,kernel_pmap->max));
    pm_check(pmap_pte(kernel_pmap,start) != PT_ENTRY_NULL);
}

static void audit_heads(void)
{
    pm_check(!lock_depth && !pv_depth);
    unsigned refs[32] = {0};
    for (uintptr_t va=kernel_pmap->min;va<kernel_pmap->max;va+=4096) {
        pt_entry_t *slot = pmap_pte(kernel_pmap,va);
        pm_check(slot != PT_ENTRY_NULL);
        if (!*slot) {
            pm_check(!pmap_vtophys(kernel_pmap,va));
            continue;
        }
        uintptr_t pa = pte_to_pa(*slot);
        pm_check(pmap_vtophys(kernel_pmap,va+4095) == pa+4095);
        pm_check(pa_valid(pa) && !!pte_is_wired(*slot) == (va != unwired_leaf));
        unsigned i = pa_index(pa);
        ++refs[i];
        pv_entry_t **h = pai_to_pvh(i);
        if (pvh_test_type(h,PVH_TYPE_PTEP)) pm_check(pvh_ptep(h) == slot);
        else {
            pm_check(pvh_test_type(h,PVH_TYPE_PVEP));
            pm_check(pve_find_ptep_index(pvh_pve_list(h),slot) >= 0);
        }
    }
    for (unsigned i=0;i<32;i++) {
        pm_check(refs[i] <= 2);
        unsigned type = refs[i] == 2 ? PVH_TYPE_PVEP : refs[i] ? PVH_TYPE_PTEP : PVH_TYPE_NULL;
        pm_check(pvh_test_type(pai_to_pvh(i),type));
    }
}

void pm_dispatch(unsigned op, uintptr_t addr, uintptr_t arg, uintptr_t bias)
{
    pm_check(__builtin_arm_rsr64("daif") & 0x80);
    if (op == PM_INIT) {
        bind_tables(addr,arg,bias);
    } else if (op == PM_FINISH) {
        pm_check(!unwired_leaf && removed_bytes == new_mappings*4096UL);
        pm_check(!used_nodes && cpu_fixture.pv_free.count == 2);
        for (unsigned i=0;i<32;i++) pm_check(!heads[i]);
        struct pm_counts *c = (void *)addr;
        c->enters = enters;
        c->flushes = tlb_calls;
        c->pages = tlb_pages;
        c->nodes = node_allocs;
    } else {
        pm_check(addr >= kernel_pmap->min && addr < kernel_pmap->max && !(addr & 4095));
        if (op == PM_REMOVE) {
            pm_check(arg && arg <= (kernel_pmap->max-addr)/4096);
            pmap_remove(kernel_pmap,addr,addr+arg*4096);
            if (addr == unwired_leaf) unwired_leaf = 0;
            for (unsigned i=0;i<arg;i++) pm_check(!*pmap_pte(kernel_pmap,addr+i*4096));
        } else {
            pm_check((op == PM_RW || op == PM_RO) && pa_valid(arg) && !(arg & 4095));
            vm_prot_t prot = VM_PROT_READ | (op == PM_RW ? VM_PROT_WRITE : 0);
            if (pte_to_pa(*pmap_pte(kernel_pmap,addr)) != arg) ++new_mappings;
            kern_return_t kr = pmap_enter(kernel_pmap,addr,arg>>12,prot,VM_PROT_NONE,
                                          VM_WIMG_COPYBACK,TRUE,PMAP_MAPPING_TYPE_INFER);
            pm_check(kr == KERN_SUCCESS);
            pt_entry_t value = *pmap_pte(kernel_pmap,addr);
            pm_check(pte_to_pa(value) == arg && (value & ARM_PTE_AF));
            pm_check((value & (ARM_PTE_PNX | ARM_PTE_NX)) == (ARM_PTE_PNX | ARM_PTE_NX));
            pm_check(ppattr_pa_test_bits(arg,PP_ATTR_REFERENCED));
            if (op == PM_RW) pm_check(ppattr_pa_test_bits(arg,PP_ATTR_MODIFIED));
            ++enters;
        }
    }
    audit_heads();
}

// Called through the same high alias as the leaf operations.
pmap_t fixture_pmap(void)
{
    pm_check(kernel_pmap->tte && !lock_depth && !pv_depth);
    return kernel_pmap;
}

// vm_fault_pmap_enter has already installed this leaf outside pm_dispatch.
void fixture_fault_mapped(uintptr_t va, uintptr_t pa, bool wired)
{
    pm_check(pa_valid(pa) && pmap_vtophys(kernel_pmap,va) == pa);
    pt_entry_t pte = *pmap_pte(kernel_pmap,va);
    pm_check(!unwired_leaf && !!pte_is_wired(pte) == wired);
    if (!wired) unwired_leaf = va;
    pm_check((pte & (ARM_PTE_AF|ARM_PTE_NX|ARM_PTE_PNX)) == (ARM_PTE_AF|ARM_PTE_NX|ARM_PTE_PNX));
    ++enters;
    ++new_mappings;
    audit_heads();
}
