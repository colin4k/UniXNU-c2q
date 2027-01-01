"""Bounded single-CPU task port namespace from the pinned XNU sources."""
from pathlib import Path

EARLY = Path(__file__).resolve().parent/'early'


def functions(text, *signatures):
    # Each selected definition ends with an unindented closing brace.
    for signature in signatures:
        start = text.index('\n'+signature.replace(' ', '\n', 1)+'(')+1
        yield text[start:text.index('\n}',start)+2]


def unit(src):
    from xnu_queue import part
    ipc = src/'osfmk/ipc'
    space = (ipc/'ipc_space.c').read_text()
    refs = (src/'libkern/os/refcnt.c').read_text()
    port = (ipc/'ipc_port.c').read_text()
    right = (ipc/'ipc_right.c').read_text()
    return '\n'.join([
        part(space,'#define CONFIG_SEMI_RANDOM_ENTRIES','os_refgrp_decl('),
        (EARLY/'ipc_env.h').read_text(),
        part(refs,'static inline void\nos_ref_check_underflow(', 'static inline void\nos_ref_check_overflow('),
        part(refs,'static inline os_ref_count_t\n_os_ref_release_inline(', '\n#if OS_REFCNT_DEBUG\n__attribute__((noinline))'),
        *functions(refs,'void os_ref_init_count_mask','uint32_t os_ref_release_barrier_mask_internal'),
        *functions(space,'void ipc_space_release','ipc_entry_bits_t ipc_space_get_rollpoint',
                   'void ipc_space_rand_freelist','kern_return_t ipc_space_create','void ipc_space_terminate'),
        *functions((ipc/'ipc_entry.c').read_text(),'ipc_entry_t ipc_entry_lookup',
                   'kern_return_t ipc_entries_hold','kern_return_t ipc_entry_claim','kern_return_t ipc_entry_alloc',
                   'void ipc_entry_dealloc','void ipc_entry_modified'),
        *functions(right,'kern_return_t ipc_right_lookup_read','kern_return_t ipc_right_lookup_write'),
        *functions((ipc/'ipc_object.c').read_text(),'kern_return_t ipc_object_translate','kern_return_t ipc_object_alloc'),
        '#define waitq_init port_waitq_init',
        *functions((src/'osfmk/kern/waitq.c').read_text(),'void waitq_init'),
        *functions((ipc/'ipc_mqueue.c').read_text(),'void ipc_mqueue_init'),
        *functions(port,'kern_return_t ipc_port_translate_send','kern_return_t ipc_port_translate_receive',
                   'boolean_t ipc_port_clear_receiver'),
        part(port,'static kern_return_t\nipc_port_init_validate_flags(', '/*\n *\tRoutine:\tipc_port_alloc_name'),
        *functions(right,'kern_return_t ipc_right_destroy'),
        *messages(src),
        (EARLY/'ipc_probe.c').read_text(),
        (EARLY/'chain_ipc.c').read_text(),
    ])


def messages(src):
    from xnu_queue import part
    ipc = src/'osfmk/ipc'
    kmsg = (ipc/'ipc_kmsg.c').read_text()
    queue = (ipc/'ipc_mqueue.c').read_text()
    refs = (src/'libkern/os/refcnt.c').read_text()
    return [
        (EARLY/'port_wait.h').read_text(),
        (EARLY/'message_env.h').read_text(),
        (EARLY/'port_ipc.h').read_text(),
        part(refs,'#define OS_REFCNT_MAX_COUNT ', '\n'),
        part(refs,'static inline void\nos_ref_check_retain(', '\n#if OS_REFCNT_DEBUG'),
        part(refs,'static inline void\n__os_ref_retain(', 'void\nos_ref_retain_floor_internal('),
        *functions((ipc/'ipc_object.c').read_text(),'void ipc_object_reference','void ipc_object_release'),
        *functions((ipc/'ipc_port.c').read_text(),'void ipc_port_copy_send_any_locked',
                   'void ipc_port_release_send_and_unlock','void ipc_port_release_send'),
        part(kmsg,'#define KERNEL_DESC_SIZE ', '#define mach_validate_desc_type('),
        part(kmsg,'static inline bool\nikm_is_linear(', '/*\n * Returns start address of user data'),
        part(kmsg,'inline mach_msg_header_t *\nikm_header(', 'static inline mach_msg_aux_header_t *'),
        *functions(kmsg,'mach_msg_trailer_size_t ipc_kmsg_trailer_size'),
        part(kmsg,'mach_msg_max_trailer_t *\nipc_kmsg_get_trailer(', 'void\nipc_kmsg_set_voucher_port('),
        part(kmsg,'__abortlike\nstatic void\n__ikm_signature_check_panic(', 'void\nipc_kmsg_sign_descriptors('),
        *functions(kmsg,'mach_msg_size_t ipc_kmsg_copyout_size','bool ipc_kmsg_enqueue_qos'),
        part(queue,'static bool\nipc_mqueue_msg_too_large(', '/*\n *\tRoutine:\tipc_mqueue_add_locked'),
        *functions(queue,'bool ipc_port_has_klist','void ipc_mqueue_release_msgcount'),
        part(queue,'static void\nipc_mqueue_post(', 'static void\nipc_mqueue_receive_results('),
        *functions(queue,'mach_msg_return_t ipc_mqueue_send_locked','void ipc_mqueue_select_on_thread_locked',
                   'wait_result_t ipc_mqueue_receive_on_thread_and_unlock'),
        part(queue,'static void\nipc_mqueue_receive_results(', 'void\nipc_mqueue_receive_continue('),
        *functions(queue,'void ipc_mqueue_receive'),
        (EARLY/'message_probe.c').read_text(),
        (EARLY/'dual_ipc.c').read_text(),
    ]
