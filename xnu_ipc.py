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
        (EARLY/'ipc_probe.c').read_text(),
    ])
