extern void create_fault_map(uintptr_t, vm_map_t);

static void finish_task(volatile uint64_t *report)
{
    task_t t = kernel_task;
    task_check(t && t->active && t->map == kernel_map && !kernel_map->hdr.nentries);
    task_check(tasks_count == 1 && os_atomic_load(&t->ref_count.ref_count,relaxed) == TASK_REF_COUNT_INITIAL);
    task_check(!t->thread_count && !t->active_thread_count && queue_empty(&t->threads));
    close_space(t,report);
    // Dispose the fixture only after recording all live-task invariants.
    queue_remove(&tasks,t,task_t,tasks);
    task_check(queue_empty(&tasks));
    --tasks_count;
    kernel_task = NULL;
    kernproc = NULL;
    release_boot_map(kernel_map);
    kernel_map = NULL;
}

// Run task_init once on the bootstrap CPU. The temporary map and the final
// map are distinct VM objects sharing this experiment's single kernel pmap.
void taskboot_dispatch(uintptr_t base, volatile uint64_t *report, uintptr_t demand, uintptr_t worker_end)
{
    if (!base) return finish_task(report);
    task_check(!kernel_task && !kernproc && !tasks_count && !kernel_map);
    task_check((__builtin_arm_rsr64("daif") & 0x80) && !(base & 4095));
    queue_init(&tasks);
    storage = base+4*4096;
    task_ledger_template = &ledger_marker;
    uintptr_t end = worker_end ? worker_end : (demand ? demand+4096 : base+8*4096);
    kernel_map = vm_map_create_options(fixture_pmap(),base,end,
                                       VM_MAP_CREATE_DISABLE_HOLELIST);
    task_init();
    task_t t = kernel_task;
    task_check(t && (uintptr_t)kernproc == storage && (uintptr_t)t == storage+proc_struct_size);
    task_check(!((uintptr_t)t % task_alignment) && !((uintptr_t)kernproc % proc_alignment));
    task_check((uintptr_t)t+sizeof(*t) <= storage+proc_and_task_size);
    task_check(proc_task_hold(kernproc) && task_get_proc_raw(t) == kernproc);
    task_check(tasks_count == 1 && queue_first(&tasks) == (queue_entry_t)t);
    task_check(queue_last(&tasks) == (queue_entry_t)t && t->tasks.prev == &tasks && t->tasks.next == &tasks);
    task_check(t->active && !t->halting && !t->thread_count && !t->active_thread_count);
    task_check(queue_empty(&t->threads) && queue_empty(&t->task_objq) && queue_empty(&t->semaphore_list));
    task_check(task_has_64Bit_addr(t) && task_has_64Bit_data(t));
    task_check(t->task_uniqueid == 0 && next_taskuniqueid == 1);
    task_check(t->bsd_info_ro == &task_ro && task_ro.pr_task == t);
    task_check(task_ro.task_data.task_tokens.sec_token.val[1] == KERNEL_SECURITY_TOKEN.val[1]);
    task_check(t->ledger == (ledger_t)&ledger_marker && ipc_phase == 2 && counters == 5);
    task_check(t->map == kernel_map && map_drops == 1 && requested_pmap == 1);
    task_check(t->map->pmap == fixture_pmap() && !t->map->hdr.entries_pageable);
    task_check(t->map->min_offset == base && t->map->max_offset == end);
    task_check(t->priority == BASEPRI_KERNEL && t->max_priority == MAXPRI_KERNEL);
    report[0] = tasks_count;
    report[1] = os_atomic_load(&t->ref_count.ref_count,relaxed);
    report[2] = t->priority;
    report[3] = t->max_priority;
    if (demand) {
        task_check(demand+4096 <= end && demand >= base+8*4096 && !(demand & 4095));
        create_fault_map(demand,t->map);
        task_check(t->map->hdr.nentries == 1);
    } else if (!worker_end) {
        finish_task(NULL);
    }
}
