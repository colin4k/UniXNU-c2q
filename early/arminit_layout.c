// Compile-only layout checks for the arm_init chain host model.
// Built with the pinned XNU headers; never linked into a QEMU image.
#include <stdbool.h>
#include <arm/cpu_data_internal.h>
#include <arm/machine_routines.h>
#include <pexpert/pexpert.h>
#include <pexpert/arm64/boot.h>
#include <pexpert/arm64/board_config.h>

#define SIZE(type, byte) _Static_assert(sizeof(type)==(byte), #type " size")
#define AT(type, field, byte) _Static_assert(__builtin_offsetof(type, field)==(byte), #field)

SIZE(cpu_data_t, 0x500);
SIZE(cpu_data_entry_t, 0x10);
SIZE(PE_state_t, 0xb0);
SIZE(clock_frequency_info_t, 0xc8);
SIZE(ml_topology_info_t, 0x58);
SIZE(ml_topology_cpu_t, 0x78);
SIZE(ml_topology_cluster_t, 0x48);
SIZE(boot_args, 0x480);
_Static_assert(MAX_CPUS==8 && MAX_CPU_CLUSTERS==2, "SM8250 topology");
_Static_assert(CPU_TOPOLOGY_VERSION==1, "topology version");
_Static_assert(CLUSTER_TYPE_SMP==0 && CLUSTER_TYPE_E==1 && CLUSTER_TYPE_P==2,
               "cluster type values");

AT(cpu_data_t, cpu_number, 0x0);
AT(cpu_data_t, cpu_flags, 0x2);
AT(cpu_data_t, cpu_type, 0x4);
AT(cpu_data_t, cpu_subtype, 0x8);
AT(cpu_data_t, cpu_threadtype, 0xc);
AT(cpu_data_t, istackptr, 0x10);
AT(cpu_data_t, intstack_top, 0x18);
AT(cpu_data_t, excepstack_top, 0x20);
AT(cpu_data_t, cpu_active_thread, 0x28);
AT(cpu_data_t, cpu_active_stack, 0x30);
AT(cpu_data_t, cpu_id, 0x38);
AT(cpu_data_t, cpu_signal, 0x40);
AT(cpu_data_t, cpu_pending_ast, 0x44);
AT(cpu_data_t, cpu_cache_dispatch, 0x48);
AT(cpu_data_t, cpu_base_timebase, 0x50);
AT(cpu_data_t, cpu_timebase, 0x58);
AT(cpu_data_t, cpu_decrementer, 0x64);
AT(cpu_data_t, cpu_get_decrementer_func, 0x68);
AT(cpu_data_t, cpu_set_decrementer_func, 0x70);
AT(cpu_data_t, cpu_get_fiq_handler, 0x78);
AT(cpu_data_t, cpu_tbd_hardware_addr, 0x80);
AT(cpu_data_t, cpu_tbd_hardware_val, 0x88);
AT(cpu_data_t, cpu_idle_notify, 0x90);
AT(cpu_data_t, cpu_idle_latency, 0x98);
AT(cpu_data_t, cpu_idle_pop, 0xa0);
AT(cpu_data_t, cpu_reset_handler, 0xa8);
AT(cpu_data_t, cpu_reset_assist, 0xb0);
AT(cpu_data_t, cpu_reset_type, 0xb8);
AT(cpu_data_t, interrupt_source, 0xbc);
AT(cpu_data_t, cpu_int_state, 0xc0);
AT(cpu_data_t, interrupt_handler, 0xc8);
AT(cpu_data_t, interrupt_nub, 0xd0);
AT(cpu_data_t, interrupt_target, 0xd8);
AT(cpu_data_t, interrupt_refCon, 0xe0);
AT(cpu_data_t, rtcPop, 0x100);
AT(cpu_data_t, rtclock_timer, 0x108);
AT(cpu_data_t, rtclock_datap, 0x150);
AT(cpu_data_t, cpu_user_debug, 0x158);
AT(cpu_data_t, debugger_active, 0x168);
AT(cpu_data_t, PAB_active, 0x16c);
AT(cpu_data_t, cpu_xcall_p0, 0x170);
AT(cpu_data_t, cpu_xcall_p1, 0x178);
AT(cpu_data_t, cpu_imm_xcall_p0, 0x180);
AT(cpu_data_t, cpu_imm_xcall_p1, 0x188);
AT(cpu_data_t, coresight_base, 0x190);
AT(cpu_data_t, cpu_regmap_paddr, 0x1b0);
AT(cpu_data_t, cpu_phys_id, 0x1b8);
AT(cpu_data_t, cpu_l2_access_penalty, 0x1bc);
AT(cpu_data_t, platform_error_handler, 0x1c0);
AT(cpu_data_t, cpu_sleep_token, 0x1cc);
AT(cpu_data_t, cpu_sleep_token_last, 0x1d0);
AT(cpu_data_t, cpu_cluster_type, 0x1d4);
AT(cpu_data_t, cpu_cluster_id, 0x1d8);
AT(cpu_data_t, cpu_l2_id, 0x1dc);
AT(cpu_data_t, cpu_l2_size, 0x1e0);
AT(cpu_data_t, cpu_l3_id, 0x1e4);
AT(cpu_data_t, cpu_l3_size, 0x1e8);
AT(cpu_data_t, halt_status, 0x1ec);
AT(cpu_data_t, cpu_kpc_buf, 0x1f0);
AT(cpu_data_t, cpu_kpc_shadow, 0x200);
AT(cpu_data_t, cpu_kpc_reload, 0x208);
AT(cpu_data_t, cpu_pmap_cpu_data, 0x260);
AT(cpu_data_t, cpu_pmap_cpu_data.cpu_number, 0x280);
AT(cpu_data_t, ipi_pc, 0x4d8);
AT(cpu_data_t, ipi_lr, 0x4e0);
AT(cpu_data_t, ipi_fp, 0x4e8);
AT(cpu_data_t, cpu_tpidr_el0, 0x4f0);

AT(cpu_data_entry_t, cpu_data_paddr, 0x0);
AT(cpu_data_entry_t, cpu_data_vaddr, 0x8);

AT(PE_state_t, initialized, 0x0);
AT(PE_state_t, video.v_baseAddr, 0x8);
AT(PE_state_t, video.v_rowBytes, 0x10);
AT(PE_state_t, video.v_width, 0x18);
AT(PE_state_t, video.v_height, 0x20);
AT(PE_state_t, video.v_depth, 0x28);
AT(PE_state_t, video.v_display, 0x30);
AT(PE_state_t, video.v_pixelFormat, 0x38);
AT(PE_state_t, video.v_offset, 0x78);
AT(PE_state_t, video.v_length, 0x80);
AT(PE_state_t, video.v_rotate, 0x88);
AT(PE_state_t, video.v_scale, 0x89);
AT(PE_state_t, deviceTreeHead, 0x98);
AT(PE_state_t, bootArgs, 0xa0);
AT(PE_state_t, deviceTreeSize, 0xa8);

AT(clock_frequency_info_t, bus_clock_rate_hz, 0x0);
AT(clock_frequency_info_t, cpu_clock_rate_hz, 0x8);
AT(clock_frequency_info_t, dec_clock_rate_hz, 0x10);
AT(clock_frequency_info_t, bus_clock_rate_num, 0x18);
AT(clock_frequency_info_t, bus_clock_rate_den, 0x20);
AT(clock_frequency_info_t, bus_to_cpu_rate_num, 0x28);
AT(clock_frequency_info_t, bus_to_cpu_rate_den, 0x30);
AT(clock_frequency_info_t, bus_to_dec_rate_num, 0x38);
AT(clock_frequency_info_t, bus_to_dec_rate_den, 0x40);
AT(clock_frequency_info_t, timebase_frequency_hz, 0x48);
AT(clock_frequency_info_t, timebase_frequency_num, 0x50);
AT(clock_frequency_info_t, timebase_frequency_den, 0x58);
AT(clock_frequency_info_t, bus_frequency_hz, 0x60);
AT(clock_frequency_info_t, bus_frequency_min_hz, 0x68);
AT(clock_frequency_info_t, bus_frequency_max_hz, 0x70);
AT(clock_frequency_info_t, cpu_frequency_hz, 0x78);
AT(clock_frequency_info_t, cpu_frequency_min_hz, 0x80);
AT(clock_frequency_info_t, cpu_frequency_max_hz, 0x88);
AT(clock_frequency_info_t, prf_frequency_hz, 0x90);
AT(clock_frequency_info_t, prf_frequency_min_hz, 0x98);
AT(clock_frequency_info_t, prf_frequency_max_hz, 0xa0);
AT(clock_frequency_info_t, mem_frequency_hz, 0xa8);
AT(clock_frequency_info_t, mem_frequency_min_hz, 0xb0);
AT(clock_frequency_info_t, mem_frequency_max_hz, 0xb8);
AT(clock_frequency_info_t, fix_frequency_hz, 0xc0);

AT(ml_topology_info_t, version, 0x0);
AT(ml_topology_info_t, num_cpus, 0x4);
AT(ml_topology_info_t, max_cpu_id, 0x8);
AT(ml_topology_info_t, num_clusters, 0xc);
AT(ml_topology_info_t, max_cluster_id, 0x10);
AT(ml_topology_info_t, max_die_id, 0x14);
AT(ml_topology_info_t, cpus, 0x18);
AT(ml_topology_info_t, clusters, 0x20);
AT(ml_topology_info_t, boot_cpu, 0x28);
AT(ml_topology_info_t, boot_cluster, 0x30);
AT(ml_topology_info_t, chip_revision, 0x38);
AT(ml_topology_info_t, cluster_types, 0x3c);
AT(ml_topology_info_t, cluster_type_num_cpus, 0x40);
AT(ml_topology_info_t, cluster_type_num_clusters, 0x4c);

AT(ml_topology_cpu_t, cpu_id, 0x0);
AT(ml_topology_cpu_t, phys_id, 0x4);
AT(ml_topology_cpu_t, cluster_id, 0x8);
AT(ml_topology_cpu_t, die_id, 0xc);
AT(ml_topology_cpu_t, cluster_type, 0x10);
AT(ml_topology_cpu_t, l2_access_penalty, 0x14);
AT(ml_topology_cpu_t, l2_cache_size, 0x18);
AT(ml_topology_cpu_t, l2_cache_id, 0x1c);
AT(ml_topology_cpu_t, l3_cache_size, 0x20);
AT(ml_topology_cpu_t, l3_cache_id, 0x24);
AT(ml_topology_cpu_t, cpu_IMPL_regs, 0x28);
AT(ml_topology_cpu_t, cpu_IMPL_pa, 0x30);
AT(ml_topology_cpu_t, cpu_IMPL_len, 0x38);
AT(ml_topology_cpu_t, cpu_UTTDBG_regs, 0x40);
AT(ml_topology_cpu_t, cpu_UTTDBG_pa, 0x48);
AT(ml_topology_cpu_t, cpu_UTTDBG_len, 0x50);
AT(ml_topology_cpu_t, coresight_regs, 0x58);
AT(ml_topology_cpu_t, coresight_pa, 0x60);
AT(ml_topology_cpu_t, coresight_len, 0x68);
AT(ml_topology_cpu_t, die_cluster_id, 0x70);
AT(ml_topology_cpu_t, cluster_core_id, 0x74);

AT(ml_topology_cluster_t, cluster_id, 0x0);
AT(ml_topology_cluster_t, cluster_type, 0x4);
AT(ml_topology_cluster_t, num_cpus, 0x8);
AT(ml_topology_cluster_t, first_cpu_id, 0xc);
AT(ml_topology_cluster_t, cpu_mask, 0x10);
AT(ml_topology_cluster_t, acc_IMPL_regs, 0x18);
AT(ml_topology_cluster_t, acc_IMPL_pa, 0x20);
AT(ml_topology_cluster_t, acc_IMPL_len, 0x28);
AT(ml_topology_cluster_t, cpm_IMPL_regs, 0x30);
AT(ml_topology_cluster_t, cpm_IMPL_pa, 0x38);
AT(ml_topology_cluster_t, cpm_IMPL_len, 0x40);

AT(boot_args, Revision, 0x0);
AT(boot_args, Version, 0x2);
AT(boot_args, virtBase, 0x8);
AT(boot_args, physBase, 0x10);
AT(boot_args, memSize, 0x18);
AT(boot_args, topOfKernelData, 0x20);
AT(boot_args, Video, 0x28);
AT(boot_args, machineType, 0x58);
AT(boot_args, deviceTreeP, 0x60);
AT(boot_args, deviceTreeLength, 0x68);
AT(boot_args, CommandLine, 0x6c);
AT(boot_args, bootFlags, 0x470);
AT(boot_args, memSizeActual, 0x478);
