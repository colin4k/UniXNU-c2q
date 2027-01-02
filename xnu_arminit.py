"""Build and verify the fixed-layout QEMU-only arm_init chain images.

Every reference of a retained XNU text range resolves to a real object
function, a declared test data symbol, a declared stop point or a literal from
the same object.  The linker is driven by the declarative RELOC_CONTRACT below
and rejects any difference in sections, symbol scope, relocation order,
flags, addends, opcodes, register flow or retained-range edges.

The host model is independent of the generator: it shares only the
declarative constants in this file, the raw object bytes and this round's
inputs (mock ADT, boot arguments).  It computes symbol addresses, the initial
window, data pointers, GOT slots, patched instruction encodings, events and
expected frames on its own, and cross-checks the linked ELF by decoding it
back.
"""
from pathlib import Path
import os
import re
import selectors
import signal
import struct
import subprocess
import sys
import tempfile
import time

import build_manifest
import xnu_objects
import xnu_smp
from adt_check import read_adt
from xnu_identify import clock_tree
from xnu_cold import OUT, ROOT, helper, read_constants
from xnu_platform import BASE, platform_args
from xnu_bootstrap import PAGE, relocate, expected_tables

RAM = 0x40000000
SIZE = 512 << 20
V = BASE
F = V + SIZE
LINK = 0xfffffff007004000
M64 = (1 << 64) - 1

HEADER = 0x0
ENTRY = 0x1000
ENTRY_SIZE = 0x20
START = 0x4000
TTB = 0x8000
ARGS = 0x9000
ARGS_SIZE = 0x480
SYSREGS = 0xa000
VECTORS = 0xb000
VECTORS_SIZE = 0x800
TREE = 0xc000
POOL_OFF = 0x10000
EXCEP_STACK = 0x32000
INT_STACK = 0x36000
A_OFF = 0x38780
A_SIZE = 0xab4
CODE = 0x39400
WINDOW = 0x50000
WINDOW_SIZE = 0x10000
BUF = 0x60000
GOT = 0x7c000
EMPTY = 0x7c800
STOP_TABLE = 0x7c840
STOP_COUNT = 7
TRAP = 0x7c880
STOP_ENTRY = 0x7c8c0
IDENTITY = 0x7c90c
IDENTITY_END = 0x7c96c
REPORT_END = 0x7cc40
REPORT = 0x7d000
IMAGE_END = 0x80000
S0 = INT_STACK - 0xc0
LAYOUT_VERSION = 1

# Boot arguments and video header layout (pinned by early/arminit_layout.c).
BA_REVISION = 0
BA_VERSION = 2
BA_VIRT_BASE = 0x8
BA_PHYS_BASE = 0x10
BA_MEM_SIZE = 0x18
BA_TOP_OF_KERNEL_DATA = 0x20
BA_VIDEO = 0x28
BA_MACHINE_TYPE = 0x58
BA_DEVICE_TREE = 0x60
BA_DEVICE_TREE_LENGTH = 0x68
BA_COMMAND_LINE = 0x6c
BA_BOOT_FLAGS = 0x470
BA_MEM_SIZE_ACTUAL = 0x478
VIDEO_BASE_ADDR = BA_VIDEO
VIDEO_DISPLAY = BA_VIDEO + 0x8
VIDEO_ROW_BYTES = BA_VIDEO + 0x10
VIDEO_WIDTH = BA_VIDEO + 0x18
VIDEO_HEIGHT = BA_VIDEO + 0x20
VIDEO_DEPTH = BA_VIDEO + 0x28
BOOT_VIDEO_DEPTH_MASK = 0xff
BOOT_VIDEO_DEPTH_SHIFT = 0
BOOT_VIDEO_ROTATE_SHIFT = 8
BOOT_VIDEO_SCALE_SHIFT = 16
BOOT_VIDEO_BOOT_ROTATE_SHIFT = 24
KPE_CAN_HAS_ASSERTIONS = 0x1
KPE_CAN_HAS_STATISTICS = 0x2
KPE_CAN_HAS_DIAGNOSTIC_API = 0x4
MACH_ASSERT = True
DEVELOPMENT = True

# Boundary guard words: two stacks, the page table pool and the report buffers.
GUARD_MAGIC = 0x5a5aa5a55a5aa5a5
GUARD_OFFSETS = (0xfff8, 0x2c000, 0x32000, 0x36000,
                 0x60100, 0x60408, 0x60510, 0x60610)
GUARD_ADDRS = tuple(RAM + off for off in GUARD_OFFSETS)
GUARD_MASK = (1 << len(GUARD_ADDRS)) - 1
ARM_INIT_BURST = 0x6c4

STOPS = {
    '_thread_bootstrap': 1, '_panic': 2, '_Assert': 3, '_kprintf': 4,
    '_paniclog_append_noflush': 5, '_pe_arm_init_debug': 6, '_io_map': 7,
}
SYNTHETIC = {
    '__mh_execute_header': HEADER,
    'section$start$__TEXT$__thread_starts': EMPTY,
    'section$end$__TEXT$__thread_starts': EMPTY,
}
TEST_ADDR = {'_intstack_top': INT_STACK, '_excepstack_top': EXCEP_STACK}
ALIASES = {'_memmove': '_memcpy'}
CASES = ('arminit', 'arminitargs', 'arminitmap', 'arminitreloc', 'arminittree')
NEGATIVE_CASES = ('arminitmap', 'arminitreloc', 'arminittree')
SCENARIO = {name: index for index, name in enumerate(CASES)}
FUNCTIONS = (
    ('arm_vm_init', '_arm_set_kernel_tbi'),
    ('machine', '_set_mmu_ttb'),
    ('bcopy', '_memcpy'),
    ('strings', '_strlcpy'),
    ('strings', '_strcmp'),
    ('strncmp', '_strncmp'),
    ('strnlen', '_strlen'),
    ('cpu', '_cpu_data_init'),
    ('pe', '_PE_init_platform'),
    ('pe', '_PE_i_can_has_debugger'),
    ('pe_identify_machine', '_pe_identify_machine'),
    ('pe_identify_machine', '_pe_arm_get_soc_base_phys'),
    ('pe_identify_machine', '_pe_arm_init_interrupts'),
    ('pe_gen', '_pe_init_debug'),
    ('pe_bootargs', '_PE_boot_args'),
    ('debug', '_platform_stall_panic_or_spin'),
    ('machine_routines_apple', '_configure_timer_apple_regs'),
    ('machine_routines_apple', '_configure_misc_apple_boot_args'),
    ('machine_routines_apple', '_configure_misc_apple_regs'),
    ('bootargs', '_PE_parse_boot_argn'),
    ('bootargs', '_PE_parse_boot_argn_internal'),
    ('bootargs', '_argnumcpy'),
    ('routines', '_ml_page_protection_type'),
    ('routines', '_wfe_timeout_configure'),
    ('routines', '_wfe_timeout_init'),
    ('routines', '_ml_parse_cpu_topology'),
    ('routines', '_ml_readprop'),
    ('routines', '_ml_get_boot_cpu_number'),
    ('routines', '_ml_get_max_cpu_number'),
    ('routines', '_ml_init_timebase'),
    ('routines', '_ml_io_map'),
    ('dt_reader', '_SecureDTInit'),
    ('dt_reader', '_SecureDTFindEntry'),
    ('dt_reader', '_find_entry'),
    ('dt_reader', '_SecureDTLookupEntry'),
    ('dt_reader', '_SecureDTInitEntryIterator'),
    ('dt_reader', '_SecureDTIterateEntries'),
    ('dt_reader', '_SecureDTGetProperty'),
    ('dt_reader', '_SecureDTGetPropertyInternal'),
    ('dt_reader', '_skipProperties'),
    ('dt_reader', '_skipTree'),
    ('loose_ends', '_flsll'),
)
A_RANGES = ((0, 0xf4), (0x578, 0x6c8), (0x9d0, 0x9e8), (0xa18, 0xa28),
            (0xa50, 0xa68), (0xaac, 0xab4))
# The static-kernelcache TBZ at 0x38 branches to the dropped fileset range; it is
# checked to stay an explicit boundary edge and is never taken for this input.
A_OUT_EDGES = {0x38: 0xf4}
W_SYMBOLS = (
    ('_const_boot_args', 'arm_init', '__const', 0x480, 16, 'obj'),
    ('_BootArgs', 'arm_init', '__const', 8, 8, 'obj'),
    ('_static_kernelcache', 'arm_init', '__const', 4, 4, 'obj'),
    ('_page_shift_user32', 'arm_init', '__common', 4, 4, 'obj'),
    ('_vm_kernel_slide', 'arm_vm_init', '__const', 8, 8, 'obj'),
    ('_PAGE_SHIFT_CONST', 'arm_vm_init', '__const', 4, 4, 'obj'),
    ('_percpu_slot_cpu_data', 'cpu_common', '__percpu', 0x500, 16, 'obj'),
    ('_CpuDataEntries', 'cpu_common', '__common', 0x80, 8, 'obj'),
    ('_master_cpu', None, None, 4, 4, 'test'),
    ('_RTClockData', None, None, 0x40, 8, 'test'),
    ('_startup_phase', None, None, 4, 4, 'test'),
    ('_PE_state', 'pe', '__const', 0xb0, 8, 'obj'),
    ('_page_protection_type', 'pe', '__const', 4, 4, 'obj'),
    ('_gPEClockFrequencyInfo', 'pe', '__common', 0xc8, 8, 'obj'),
    ('_debug_enabled', 'pe', '__const', 4, 4, 'obj'),
    ('_iBoot_version', 'pe', '__common', 0x80, 8, 'obj'),
    ('_iBoot_Stage_2_version', 'pe', '__common', 0x80, 8, 'obj'),
    ('_gTargetTypeBuffer', 'pe', '__common', 0x10, 8, 'obj'),
    ('_gModelTypeBuffer', 'pe', '__common', 0x20, 8, 'obj'),
    ('_gPlatformECID', 'pe', '__common', 8, 8, 'obj'),
    ('_gPlatformMemoryID', 'pe', '__common', 8, 8, 'obj'),
    ('_gPESoCDeviceTypeBuffer', 'pe_identify_machine', '__bss', 0x20, 8, 'obj'),
    ('_gPESoCDeviceType', 'pe_identify_machine', '__bss', 8, 8, 'obj'),
    ('_gPESoCBasePhys', 'pe_identify_machine', '__bss', 8, 8, 'obj'),
    ('_gSocPhys', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gPicBase', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gTimerBase', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gPEKernelConfigurationBitmask', 'pe_gen', '__const', 8, 8, 'obj'),
    ('_debug_cpu_performance_degradation_factor', 'pe_gen', '__data', 4, 4, 'obj'),
    ('_debug_boot_arg', 'debug', '__const', 4, 4, 'obj'),
    ('_xnu_platform_stall_value', 'debug', '__common', 8, 8, 'obj'),
    ('_arm64_eventi', 'routines', '__const', 4, 4, 'obj'),
    ('_cpu_config_correct', 'routines', '__const', 4, 4, 'obj'),
    ('_topology_cpu_array', 'routines', '__const', 0x3c0, 16, 'obj'),
    ('_topology_cluster_array', 'routines', '__const', 0x90, 16, 'obj'),
    ('_topology_info', 'routines', '__const', 0x58, 8, 'obj'),
    ('_cluster_offsets', 'routines', '__const', 0x10, 8, 'obj'),
    ('_DTRootNode', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTSize', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTEnd', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTInitialized', 'dt_reader', '__const', 4, 4, 'obj'),
    ('_startingP', 'dt_reader', '__bss', 8, 8, 'obj'),
)
OBJECTS = sorted({name for name, _ in FUNCTIONS} | {w[1] for w in W_SYMBOLS if w[1]})
BRANCH26, PAGE21, PAGEOFF12, GOT_PAGE21, GOT_PAGEOFF12, ADDEND = 2, 3, 4, 5, 6,10
DATA_RELOC_CONTRACT = {
    ('routines', '_topology_info'): (
        (0x18, 0, '_topology_cpu_array', 0),
        (0x20, 0, '_topology_cluster_array', 0),
    ),
}
HASH_LABELS = ('args', 'copy', 'header', 'sysregs', 'vectors', 'tree', 'pool', 'got', 'empty',
               'arminit', 'code', 'start', 'ttb')
SUCCESS_MARK = 'ok=0000000000000001'
FRAME_ORDER = ('scenario', 'version', 'length', 'kind', 'ok', 'sctlr', 'tcr', 'ttbr0',
               'ttbr1', 'mair', 'vbar', 'cpacr', 'sp', 'lr', 'cnktctl', 'elr', 'esr', 'far',
               'guards')
FRAME_FIELDS = FRAME_ORDER + HASH_LABELS
HARNESS_HEX = (
    '2a4038d50b5238d50c6038d50de138d5124138d5090180d21000001400000000000000000000000000000000000000000000'
    '0000000000000000000000000000e90310aaf20300910a0080d20b0080d20c0080d20de138d5001038d5412038d5022038d5'
    '232038d504a238d505c038d5461038d5d90000105a10005839031acb1a00a8d239031a8b20031fd69f3f03d5191038d539fb'
    '7f9239fb7d9239fb7392191018d5df3f03d51f2003d5b9b6f110200700a9220f01a9241702a9267b03a9322704a92a2f05a9'
    '2c3300f92d3700f91f2003d560d5f1101f0000911f2003d500b5f110a7010094b60000940000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000008f0ffffff0000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '000000000000000000007f2003d5ffffff170000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000')

# Declarative relocation contract: unit -> tuple of pinned records
# (rel, kind, pcrel, extern, width, branch, target, addend, word)
# kind: 2 BRANCH26, 3 PAGE21, 4 PAGEOFF12, 5 GOT_PAGE21, 6 GOT_PAGEOFF12, 10 ADDEND
# pcrel/extern/width are the Mach-O r_pcrel/r_extern/r_length bits; branch is
# 0 B, 1 BL, -1 not a branch; addend is the adjacent signed 24-bit ADDEND value;
# word is the complete original 32-bit instruction at a site (0 for ADDEND).
RELOC_CONTRACT = {
    ('arm_vm_init', '_arm_set_kernel_tbi'): (
    ),
    ('machine', '_set_mmu_ttb'): (
    ),
    ('bcopy', '_memcpy'): (
    ),
    ('strings', '_strlcpy'): (
        (84, 2, 1, 1, 2, 1, '_memcpy', 0, 0x94000000),
        (56, 2, 1, 1, 2, 1, '_memcpy', 0, 0x94000000),
        (28, 2, 1, 1, 2, 1, '_strlen', 0, 0x94000000),
    ),
    ('strings', '_strcmp'): (
    ),
    ('strncmp', '_strncmp'): (
    ),
    ('strnlen', '_strlen'): (
    ),
    ('cpu', '_cpu_data_init'): (
        (32, 6, 0, 1, 2, -1, '_RTClockData', 0, 0xf9400129),
        (28, 5, 1, 1, 2, -1, '_RTClockData', 0, 0x90000009),
    ),
    ('pe', '_PE_init_platform'): (
        (872, 2, 1, 1, 2, 1, '_pe_init_debug', 0, 0x94000000),
        (868, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (864, 4, 0, 1, 2, -1, '_gPlatformMemoryID', 0, 0x91000000),
        (860, 3, 1, 1, 2, -1, '_gPlatformMemoryID', 0, 0x90000000),
        (820, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (808, 4, 0, 1, 2, -1, 'l_.str.27', 0, 0x91000021),
        (804, 3, 1, 1, 2, -1, 'l_.str.27', 0, 0x90000001),
        (796, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (792, 4, 0, 1, 2, -1, '_gPlatformECID', 0, 0x91000000),
        (788, 3, 1, 1, 2, -1, '_gPlatformECID', 0, 0x90000000),
        (748, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (736, 4, 0, 1, 2, -1, 'l_.str.26', 0, 0x91000021),
        (732, 3, 1, 1, 2, -1, 'l_.str.26', 0, 0x90000001),
        (716, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (704, 4, 0, 1, 2, -1, '_iBoot_Stage_2_version', 0, 0x91000273),
        (700, 3, 1, 1, 2, -1, '_iBoot_Stage_2_version', 0, 0x90000013),
        (664, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (652, 4, 0, 1, 2, -1, 'l_.str.25', 0, 0x91000021),
        (648, 3, 1, 1, 2, -1, 'l_.str.25', 0, 0x90000001),
        (632, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (620, 4, 0, 1, 2, -1, '_iBoot_version', 0, 0x91000273),
        (616, 3, 1, 1, 2, -1, '_iBoot_version', 0, 0x90000013),
        (580, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (568, 4, 0, 1, 2, -1, 'l_.str.24', 0, 0x91000021),
        (564, 3, 1, 1, 2, -1, 'l_.str.24', 0, 0x90000001),
        (556, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (552, 4, 0, 1, 2, -1, '_debug_enabled', 0, 0x91000000),
        (548, 3, 1, 1, 2, -1, '_debug_enabled', 0, 0x90000000),
        (508, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (496, 4, 0, 1, 2, -1, 'l_.str.23', 0, 0x91000021),
        (492, 3, 1, 1, 2, -1, 'l_.str.23', 0, 0x90000001),
        (476, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0, 0x94000000),
        (464, 4, 0, 1, 2, -1, 'l_.str.22', 0, 0x91000021),
        (460, 3, 1, 1, 2, -1, 'l_.str.22', 0, 0x90000001),
        (448, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (436, 4, 0, 1, 2, -1, '_gModelTypeBuffer', 0, 0x91000273),
        (432, 3, 1, 1, 2, -1, '_gModelTypeBuffer', 0, 0x90000013),
        (396, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (384, 4, 0, 1, 2, -1, 'l_.str.21', 0, 0x91000021),
        (380, 3, 1, 1, 2, -1, 'l_.str.21', 0, 0x90000001),
        (364, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0, 0x94000000),
        (356, 4, 0, 1, 2, -1, 'l_.str.19', 0, 0x91000021),
        (352, 3, 1, 1, 2, -1, 'l_.str.19', 0, 0x90000001),
        (348, 4, 0, 1, 2, -1, 'l_.str.18', 0, 0x91000000),
        (344, 3, 1, 1, 2, -1, 'l_.str.18', 0, 0x90000000),
        (332, 2, 1, 1, 2, 1, '_memmove', 0, 0x94000000),
        (320, 4, 0, 1, 2, -1, '_gTargetTypeBuffer', 0, 0x91000273),
        (316, 3, 1, 1, 2, -1, '_gTargetTypeBuffer', 0, 0x90000013),
        (280, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (268, 4, 0, 1, 2, -1, 'l_.str.20', 0, 0x91000021),
        (264, 3, 1, 1, 2, -1, 'l_.str.20', 0, 0x90000001),
        (248, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0, 0x94000000),
        (240, 4, 0, 1, 2, -1, 'l_.str.19', 0, 0x91000021),
        (236, 3, 1, 1, 2, -1, 'l_.str.19', 0, 0x90000001),
        (232, 4, 0, 1, 2, -1, 'l_.str.18', 0, 0x91000000),
        (228, 3, 1, 1, 2, -1, 'l_.str.18', 0, 0x90000000),
        (224, 2, 1, 1, 2, 1, '_pe_identify_machine', 0, 0x94000000),
        (216, 2, 1, 1, 2, 1, '_SecureDTInit', 0, 0x94000000),
        (204, 10, 0, 0, 2, -1, '', 152, 0),
        (204, 4, 0, 1, 2, -1, '_PE_state', 152, 0x91000108),
        (200, 10, 0, 0, 2, -1, '', 152, 0),
        (200, 3, 1, 1, 2, -1, '_PE_state', 152, 0x90000008),
        (192, 2, 1, 1, 2, 1, '_strlcpy', 0, 0x94000000),
        (96, 4, 0, 1, 2, -1, '_page_protection_type', 0, 0xb9000180),
        (88, 4, 0, 1, 2, -1, 'l_.str.17', 0, 0x91000021),
        (84, 3, 1, 1, 2, -1, 'l_.str.17', 0, 0x90000001),
        (76, 3, 1, 1, 2, -1, '_page_protection_type', 0, 0x9000000c),
        (72, 4, 0, 1, 2, -1, '_PE_state', 0, 0x91000108),
        (68, 3, 1, 1, 2, -1, '_PE_state', 0, 0x90000008),
        (64, 2, 1, 1, 2, 1, '_ml_page_protection_type', 0, 0x94000000),
        (60, 2, 1, 1, 2, 0, '_pe_arm_init_debug', 0, 0x14000000),
        (40, 2, 1, 1, 2, 1, '_pe_arm_init_interrupts', 0, 0x94000000),
        (24, 4, 0, 1, 2, -1, '_PE_state', 0, 0xb9400108),
        (12, 3, 1, 1, 2, -1, '_PE_state', 0, 0x90000008),
    ),
    ('pe', '_PE_i_can_has_debugger'): (
        (80, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (72, 4, 0, 1, 2, -1, 'l_.str.28', 0, 0x91000042),
        (68, 3, 1, 1, 2, -1, 'l_.str.28', 0, 0x90000002),
        (64, 4, 0, 1, 2, -1, 'l_.str.8', 0, 0x91000000),
        (60, 3, 1, 1, 2, -1, 'l_.str.8', 0, 0x90000000),
        (48, 4, 0, 1, 2, -1, '_debug_enabled', 0, 0xb9400100),
        (28, 4, 0, 1, 2, -1, '_debug_enabled', 0, 0xb940010a),
        (24, 6, 0, 1, 2, -1, '_debug_boot_arg', 0, 0xf9400129),
        (20, 5, 1, 1, 2, -1, '_debug_boot_arg', 0, 0x90000009),
        (12, 4, 0, 1, 2, -1, '_startup_phase', 0, 0xb9400129),
        (8, 3, 1, 1, 2, -1, '_startup_phase', 0, 0x90000009),
        (0, 3, 1, 1, 2, -1, '_debug_enabled', 0, 0x90000008),
    ),
    ('pe_identify_machine', '_pe_identify_machine'): (
        (872, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (864, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000042),
        (860, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000002),
        (856, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (852, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (848, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (840, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000042),
        (836, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000002),
        (832, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (828, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (760, 4, 0, 1, 2, -1, 'lCPI0_1', 0, 0x3dc00180),
        (752, 3, 1, 1, 2, -1, 'lCPI0_1', 0, 0x9000000c),
        (700, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (640, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (568, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (496, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (412, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (340, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (316, 2, 1, 1, 2, 1, '_strncmp', 0, 0x94000000),
        (292, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (264, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0, 0x94000000),
        (228, 4, 0, 1, 2, -1, 'l_.str.10', 0, 0x9100035a),
        (224, 3, 1, 1, 2, -1, 'l_.str.10', 0, 0x9000001a),
        (216, 4, 0, 1, 2, -1, 'l_.str.9', 0, 0x91000339),
        (212, 3, 1, 1, 2, -1, 'l_.str.9', 0, 0x90000019),
        (208, 4, 0, 1, 2, -1, 'l_.str.8', 0, 0x91000318),
        (204, 3, 1, 1, 2, -1, 'l_.str.8', 0, 0x90000018),
        (200, 4, 0, 1, 2, -1, 'l_.str.7', 0, 0x910002f7),
        (196, 3, 1, 1, 2, -1, 'l_.str.7', 0, 0x90000017),
        (192, 4, 0, 1, 2, -1, 'l_.str.6', 0, 0x910002d6),
        (188, 3, 1, 1, 2, -1, 'l_.str.6', 0, 0x90000016),
        (184, 4, 0, 1, 2, -1, 'l_.str.5', 0, 0x910002b5),
        (180, 3, 1, 1, 2, -1, 'l_.str.5', 0, 0x90000015),
        (176, 4, 0, 1, 2, -1, 'l_.str.4', 0, 0x91000294),
        (172, 3, 1, 1, 2, -1, 'l_.str.4', 0, 0x90000014),
        (168, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000273),
        (164, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000013),
        (152, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0, 0x94000000),
        (132, 2, 1, 1, 2, 1, '_SecureDTInitEntryIterator', 0, 0x94000000),
        (112, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0, 0x94000000),
        (92, 4, 0, 1, 2, -1, 'lCPI0_0', 0, 0x3dc00101),
        (88, 3, 1, 1, 2, -1, 'lCPI0_0', 0, 0x90000008),
        (60, 4, 0, 1, 2, -1, 'l_.str', 0, 0x91000021),
        (56, 3, 1, 1, 2, -1, 'l_.str', 0, 0x90000001),
        (48, 6, 0, 1, 2, -1, '_gPEClockFrequencyInfo', 0, 0xf940037b),
        (40, 5, 1, 1, 2, -1, '_gPEClockFrequencyInfo', 0, 0x9000001b),
        (28, 2, 1, 1, 2, 1, '_pe_arm_get_soc_base_phys', 0, 0x94000000),
    ),
    ('pe_identify_machine', '_pe_arm_get_soc_base_phys'): (
        (164, 4, 0, 1, 2, -1, '_gPESoCBasePhys', 0, 0xf9000100),
        (160, 3, 1, 1, 2, -1, '_gPESoCBasePhys', 0, 0x90000008),
        (148, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (144, 4, 0, 1, 2, -1, '_gPESoCDeviceType', 0, 0xf9000293),
        (132, 4, 0, 1, 2, -1, 'l_.str.14', 0, 0x91000021),
        (128, 3, 1, 1, 2, -1, 'l_.str.14', 0, 0x90000001),
        (120, 2, 1, 1, 2, 1, '_strlcpy', 0, 0x94000000),
        (108, 4, 0, 1, 2, -1, '_gPESoCDeviceTypeBuffer', 0, 0x91000273),
        (104, 3, 1, 1, 2, -1, '_gPESoCDeviceTypeBuffer', 0, 0x90000013),
        (96, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (84, 4, 0, 1, 2, -1, 'l_.str.13', 0, 0x91000021),
        (80, 3, 1, 1, 2, -1, 'l_.str.13', 0, 0x90000001),
        (60, 4, 0, 1, 2, -1, '_gPESoCBasePhys', 0, 0xf9400100),
        (56, 3, 1, 1, 2, -1, '_gPESoCBasePhys', 0, 0x90000008),
        (48, 4, 0, 1, 2, -1, '_gPESoCDeviceType', 0, 0xf9400288),
        (44, 3, 1, 1, 2, -1, '_gPESoCDeviceType', 0, 0x90000014),
        (32, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0, 0x94000000),
        (24, 4, 0, 1, 2, -1, 'l_.str.12', 0, 0x91000021),
        (20, 3, 1, 1, 2, -1, 'l_.str.12', 0, 0x90000001),
        (16, 4, 0, 1, 2, -1, 'l_.str.11', 0, 0x91000000),
        (12, 3, 1, 1, 2, -1, 'l_.str.11', 0, 0x90000000),
    ),
    ('pe_identify_machine', '_pe_arm_init_interrupts'): (
        (372, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (368, 4, 0, 1, 2, -1, 'l_.str.26', 0, 0x91000000),
        (364, 3, 1, 1, 2, -1, 'l_.str.26', 0, 0x90000000),
        (356, 4, 0, 1, 2, -1, 'l_.str.22', 0, 0x91000000),
        (352, 3, 1, 1, 2, -1, 'l_.str.22', 0, 0x90000000),
        (340, 2, 1, 1, 2, 1, '_ml_init_timebase', 0, 0x94000000),
        (308, 4, 0, 1, 2, -1, '_gTimerBase', 0, 0xf94002a8),
        (304, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (296, 4, 0, 1, 2, -1, 'l_.str.25', 0, 0x91000000),
        (292, 3, 1, 1, 2, -1, 'l_.str.25', 0, 0x90000000),
        (288, 4, 0, 1, 2, -1, '_gTimerBase', 0, 0xf90002a0),
        (280, 2, 1, 1, 2, 1, '_ml_io_map', 0, 0x94000000),
        (264, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (252, 4, 0, 1, 2, -1, 'l_.str.20', 0, 0x91000021),
        (248, 3, 1, 1, 2, -1, 'l_.str.20', 0, 0x90000001),
        (240, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (236, 4, 0, 1, 2, -1, 'l_.str.24', 0, 0x91000000),
        (232, 3, 1, 1, 2, -1, 'l_.str.24', 0, 0x90000000),
        (224, 3, 1, 1, 2, -1, '_gTimerBase', 0, 0x90000015),
        (216, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0, 0x94000000),
        (208, 4, 0, 1, 2, -1, 'l_.str.23', 0, 0x91000021),
        (204, 3, 1, 1, 2, -1, 'l_.str.23', 0, 0x90000001),
        (200, 4, 0, 1, 2, -1, 'l_.str.13', 0, 0x91000000),
        (196, 3, 1, 1, 2, -1, 'l_.str.13', 0, 0x90000000),
        (188, 4, 0, 1, 2, -1, '_gPicBase', 0, 0xf94002a8),
        (184, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (176, 4, 0, 1, 2, -1, 'l_.str.21', 0, 0x91000000),
        (172, 3, 1, 1, 2, -1, 'l_.str.21', 0, 0x90000000),
        (168, 4, 0, 1, 2, -1, '_gPicBase', 0, 0xf90002a0),
        (160, 2, 1, 1, 2, 1, '_ml_io_map', 0, 0x94000000),
        (144, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (132, 4, 0, 1, 2, -1, 'l_.str.20', 0, 0x91000021),
        (128, 3, 1, 1, 2, -1, 'l_.str.20', 0, 0x90000001),
        (120, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (116, 4, 0, 1, 2, -1, 'l_.str.19', 0, 0x91000000),
        (112, 3, 1, 1, 2, -1, 'l_.str.19', 0, 0x90000000),
        (104, 3, 1, 1, 2, -1, '_gPicBase', 0, 0x90000015),
        (96, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0, 0x94000000),
        (88, 4, 0, 1, 2, -1, 'l_.str.18', 0, 0x91000021),
        (84, 3, 1, 1, 2, -1, 'l_.str.18', 0, 0x90000001),
        (80, 4, 0, 1, 2, -1, 'l_.str.17', 0, 0x91000000),
        (76, 3, 1, 1, 2, -1, 'l_.str.17', 0, 0x90000000),
        (68, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (60, 4, 0, 1, 2, -1, 'l_.str.16', 0, 0x91000000),
        (56, 3, 1, 1, 2, -1, 'l_.str.16', 0, 0x90000000),
        (52, 4, 0, 1, 2, -1, '_gSocPhys', 0, 0xf9000100),
        (44, 3, 1, 1, 2, -1, '_gSocPhys', 0, 0x90000008),
        (40, 2, 1, 1, 2, 1, '_pe_arm_get_soc_base_phys', 0, 0x94000000),
        (32, 2, 1, 1, 2, 1, '_kprintf', 0, 0x94000000),
        (24, 4, 0, 1, 2, -1, 'l_.str.15', 0, 0x91000000),
        (20, 3, 1, 1, 2, -1, 'l_.str.15', 0, 0x90000000),
    ),
    ('pe_gen', '_pe_init_debug'): (
        (364, 4, 0, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0, 0xb9000109),
        (356, 3, 1, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0, 0x90000008),
        (344, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (324, 4, 0, 1, 2, -1, 'l_.str.5', 0, 0x91000021),
        (320, 3, 1, 1, 2, -1, 'l_.str.5', 0, 0x90000001),
        (304, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0, 0x94000000),
        (292, 4, 0, 1, 2, -1, 'l_.str.4', 0, 0x91000021),
        (288, 3, 1, 1, 2, -1, 'l_.str.4', 0, 0x90000001),
        (280, 4, 0, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0, 0xb9000128),
        (276, 3, 1, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0, 0x90000009),
        (264, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (256, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9000268),
        (236, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000000),
        (232, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000000),
        (228, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9400269),
        (176, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (164, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (160, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (152, 2, 1, 1, 2, 1, '_PE_i_can_has_debugger', 0, 0x94000000),
        (148, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9000268),
        (136, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9400269),
        (96, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (92, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9000268),
        (76, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (72, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (68, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb9400269),
        (36, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (32, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0xb900027f),
        (20, 4, 0, 1, 2, -1, 'l_.str', 0, 0x91000000),
        (16, 3, 1, 1, 2, -1, 'l_.str', 0, 0x90000000),
        (12, 3, 1, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0, 0x90000013),
    ),
    ('pe_bootargs', '_PE_boot_args'): (
        (4, 6, 0, 1, 2, -1, '_PE_state', 0, 0xf9400108),
        (0, 5, 1, 1, 2, -1, '_PE_state', 0, 0x90000008),
    ),
    ('debug', '_platform_stall_panic_or_spin'): (
        (80, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (76, 4, 0, 1, 2, -1, 'l_.str.44', 0, 0x91000000),
        (72, 3, 1, 1, 2, -1, 'l_.str.44', 0, 0x90000000),
        (48, 2, 1, 1, 2, 1, '_paniclog_append_noflush', 0, 0x94000000),
        (40, 4, 0, 1, 2, -1, 'l_.str.45', 0, 0x91000000),
        (36, 3, 1, 1, 2, -1, 'l_.str.45', 0, 0x90000000),
        (16, 4, 0, 1, 2, -1, '_xnu_platform_stall_value', 0, 0xf9400129),
        (8, 3, 1, 1, 2, -1, '_xnu_platform_stall_value', 0, 0x90000009),
    ),
    ('machine_routines_apple', '_configure_timer_apple_regs'): (
    ),
    ('machine_routines_apple', '_configure_misc_apple_boot_args'): (
    ),
    ('machine_routines_apple', '_configure_misc_apple_regs'): (
    ),
    ('bootargs', '_PE_parse_boot_argn'): (
        (56, 2, 1, 1, 2, 0, '_PE_parse_boot_argn_internal', 0, 0x14000000),
        (24, 2, 1, 1, 2, 1, '_PE_boot_args', 0, 0x94000000),
    ),
    ('bootargs', '_PE_parse_boot_argn_internal'): (
        (1512, 2, 1, 1, 2, 1, '_argnumcpy', 0, 0x94000000),
        (1312, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000108),
        (1308, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000008),
        (524, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x9100014a),
        (520, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x9000000a),
        (244, 2, 1, 1, 2, 1, '_strlen', 0, 0x94000000),
        (232, 2, 1, 1, 2, 1, '_strncmp', 0, 0x94000000),
    ),
    ('bootargs', '_argnumcpy'): (
    ),
    ('routines', '_ml_page_protection_type'): (
    ),
    ('routines', '_wfe_timeout_configure'): (
        (168, 4, 0, 1, 2, -1, '_arm64_eventi', 0, 0xb9000128),
        (156, 3, 1, 1, 2, -1, '_arm64_eventi', 0, 0x90000009),
        (120, 2, 1, 1, 2, 1, '_flsll', 0, 0x94000000),
        (104, 6, 0, 1, 2, -1, '_gPEClockFrequencyInfo', 0, 0xf9400129),
        (100, 5, 1, 1, 2, -1, '_gPEClockFrequencyInfo', 0, 0x90000009),
        (32, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (16, 4, 0, 1, 2, -1, 'l_.str.60', 0, 0x91000000),
        (12, 3, 1, 1, 2, -1, 'l_.str.60', 0, 0x90000000),
    ),
    ('routines', '_wfe_timeout_init'): (
        (80, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (68, 4, 0, 1, 2, -1, 'l_.str.75', 0, 0x91000000),
        (64, 3, 1, 1, 2, -1, 'l_.str.75', 0, 0x90000000),
        (60, 4, 0, 1, 2, -1, 'l___FUNCTION__._enable_timebase_event_stream', 0, 0x9100016b),
        (56, 3, 1, 1, 2, -1, 'l___FUNCTION__._enable_timebase_event_stream', 0, 0x9000000b),
        (52, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (48, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (4, 4, 0, 1, 2, -1, '_arm64_eventi', 0, 0xb9400108),
        (0, 3, 1, 1, 2, -1, '_arm64_eventi', 0, 0x90000008),
    ),
    ('routines', '_ml_parse_cpu_topology'): (
        (2948, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2940, 4, 0, 1, 2, -1, 'l_.str.27', 0, 0x91000108),
        (2936, 3, 1, 1, 2, -1, 'l_.str.27', 0, 0x90000008),
        (2924, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2920, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2912, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2908, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2900, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2892, 4, 0, 1, 2, -1, 'l_.str.23', 0, 0x91000108),
        (2888, 3, 1, 1, 2, -1, 'l_.str.23', 0, 0x90000008),
        (2876, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2872, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2864, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2860, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2852, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2844, 4, 0, 1, 2, -1, 'l_.str.22', 0, 0x91000108),
        (2840, 3, 1, 1, 2, -1, 'l_.str.22', 0, 0x90000008),
        (2828, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2824, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2816, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2812, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2804, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2796, 4, 0, 1, 2, -1, 'l_.str.21', 0, 0x91000108),
        (2792, 3, 1, 1, 2, -1, 'l_.str.21', 0, 0x90000008),
        (2780, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2776, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2768, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2764, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2756, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2748, 4, 0, 1, 2, -1, 'l_.str.20', 0, 0x91000108),
        (2744, 3, 1, 1, 2, -1, 'l_.str.20', 0, 0x90000008),
        (2732, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2728, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2720, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2716, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2708, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2700, 4, 0, 1, 2, -1, 'l_.str.19', 0, 0x91000108),
        (2696, 3, 1, 1, 2, -1, 'l_.str.19', 0, 0x90000008),
        (2684, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (2680, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (2672, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (2668, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (2660, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2652, 4, 0, 1, 2, -1, 'l_.str.33', 0, 0x91000108),
        (2648, 3, 1, 1, 2, -1, 'l_.str.33', 0, 0x90000008),
        (2640, 4, 0, 1, 2, -1, 'l_.str.72', 0, 0x91000000),
        (2636, 3, 1, 1, 2, -1, 'l_.str.72', 0, 0x90000000),
        (2632, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (2628, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (2620, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2612, 4, 0, 1, 2, -1, 'l_.str.32', 0, 0x91000108),
        (2608, 3, 1, 1, 2, -1, 'l_.str.32', 0, 0x90000008),
        (2600, 4, 0, 1, 2, -1, 'l_.str.72', 0, 0x91000000),
        (2596, 3, 1, 1, 2, -1, 'l_.str.72', 0, 0x90000000),
        (2592, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (2588, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (2580, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2572, 4, 0, 1, 2, -1, 'l_.str.26', 0, 0x91000108),
        (2568, 3, 1, 1, 2, -1, 'l_.str.26', 0, 0x90000008),
        (2560, 4, 0, 1, 2, -1, 'l_.str.72', 0, 0x91000000),
        (2556, 3, 1, 1, 2, -1, 'l_.str.72', 0, 0x90000000),
        (2552, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (2548, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (2540, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2532, 4, 0, 1, 2, -1, 'l_.str.25', 0, 0x91000108),
        (2528, 3, 1, 1, 2, -1, 'l_.str.25', 0, 0x90000008),
        (2520, 4, 0, 1, 2, -1, 'l_.str.72', 0, 0x91000000),
        (2516, 3, 1, 1, 2, -1, 'l_.str.72', 0, 0x90000000),
        (2512, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (2508, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (2500, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2492, 4, 0, 1, 2, -1, 'l_.str.24', 0, 0x91000108),
        (2488, 3, 1, 1, 2, -1, 'l_.str.24', 0, 0x90000008),
        (2480, 4, 0, 1, 2, -1, 'l_.str.72', 0, 0x91000000),
        (2476, 3, 1, 1, 2, -1, 'l_.str.72', 0, 0x90000000),
        (2472, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (2468, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (2460, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2452, 4, 0, 1, 2, -1, 'l_.str.68', 0, 0x91000000),
        (2448, 3, 1, 1, 2, -1, 'l_.str.68', 0, 0x90000000),
        (2440, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000108),
        (2436, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000008),
        (2432, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2424, 4, 0, 1, 2, -1, 'l_.str.39', 0, 0x91000042),
        (2420, 3, 1, 1, 2, -1, 'l_.str.39', 0, 0x90000002),
        (2416, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2412, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2408, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2400, 4, 0, 1, 2, -1, 'l_.str.38', 0, 0x91000042),
        (2396, 3, 1, 1, 2, -1, 'l_.str.38', 0, 0x90000002),
        (2392, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2388, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2384, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2376, 4, 0, 1, 2, -1, 'l_.str.37', 0, 0x91000042),
        (2372, 3, 1, 1, 2, -1, 'l_.str.37', 0, 0x90000002),
        (2368, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2364, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2360, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2352, 4, 0, 1, 2, -1, 'l_.str.16', 0, 0x91000042),
        (2348, 3, 1, 1, 2, -1, 'l_.str.16', 0, 0x90000002),
        (2344, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2340, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2336, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2328, 4, 0, 1, 2, -1, 'l_.str.16', 0, 0x91000042),
        (2324, 3, 1, 1, 2, -1, 'l_.str.16', 0, 0x90000002),
        (2320, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2316, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2312, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2304, 4, 0, 1, 2, -1, 'l_.str.31', 0, 0x91000042),
        (2300, 3, 1, 1, 2, -1, 'l_.str.31', 0, 0x90000002),
        (2296, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2292, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2288, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2280, 4, 0, 1, 2, -1, 'l_.str.30', 0, 0x91000042),
        (2276, 3, 1, 1, 2, -1, 'l_.str.30', 0, 0x90000002),
        (2272, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2268, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2264, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2256, 4, 0, 1, 2, -1, 'l_.str.29', 0, 0x91000042),
        (2252, 3, 1, 1, 2, -1, 'l_.str.29', 0, 0x90000002),
        (2248, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2244, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2240, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2232, 4, 0, 1, 2, -1, 'l_.str.17', 0, 0x91000042),
        (2228, 3, 1, 1, 2, -1, 'l_.str.17', 0, 0x90000002),
        (2224, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2220, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2136, 4, 0, 1, 2, -1, '_cluster_offsets', 0, 0xf900013f),
        (2132, 10, 0, 0, 2, -1, '', 40, 0),
        (2132, 4, 0, 1, 2, -1, '_topology_info', 40, 0xf9400108),
        (2128, 3, 1, 1, 2, -1, '_cluster_offsets', 0, 0x90000009),
        (2124, 10, 0, 0, 2, -1, '', 40, 0),
        (2124, 3, 1, 1, 2, -1, '_topology_info', 40, 0x90000008),
        (2120, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2112, 4, 0, 1, 2, -1, 'l_.str.36', 0, 0x91000042),
        (2108, 3, 1, 1, 2, -1, 'l_.str.36', 0, 0x90000002),
        (2104, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000000),
        (2100, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000000),
        (2092, 10, 0, 0, 2, -1, '', 40, 0),
        (2092, 4, 0, 1, 2, -1, '_topology_info', 40, 0xf9400108),
        (2088, 10, 0, 0, 2, -1, '', 40, 0),
        (2088, 3, 1, 1, 2, -1, '_topology_info', 40, 0x90000008),
        (2056, 10, 0, 0, 2, -1, '', 4, 0),
        (2056, 4, 0, 1, 2, -1, '_topology_info', 4, 0x910002d6),
        (2052, 10, 0, 0, 2, -1, '', 4, 0),
        (2052, 3, 1, 1, 2, -1, '_topology_info', 4, 0x90000016),
        (2040, 4, 0, 1, 2, -1, 'l_.str.69', 0, 0x91000273),
        (2036, 3, 1, 1, 2, -1, 'l_.str.69', 0, 0x90000013),
        (2032, 4, 0, 1, 2, -1, 'l_.str.67', 0, 0x91000294),
        (2028, 3, 1, 1, 2, -1, 'l_.str.67', 0, 0x90000014),
        (2004, 2, 1, 1, 2, 1, '_ml_readprop', 0, 0x94000000),
        (1988, 4, 0, 1, 2, -1, 'l_.str.35', 0, 0x91000021),
        (1984, 3, 1, 1, 2, -1, 'l_.str.35', 0, 0x90000001),
        (1972, 2, 1, 1, 2, 1, '_ml_readprop', 0, 0x94000000),
        (1964, 4, 0, 1, 2, -1, 'l_.str.34', 0, 0x91000021),
        (1960, 3, 1, 1, 2, -1, 'l_.str.34', 0, 0x90000001),
        (1900, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (1896, 4, 0, 1, 2, -1, 'l_.str.33', 0, 0x91000021),
        (1892, 3, 1, 1, 2, -1, 'l_.str.33', 0, 0x90000001),
        (1832, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (1812, 4, 0, 1, 2, -1, 'l_.str.32', 0, 0x91000021),
        (1808, 3, 1, 1, 2, -1, 'l_.str.32', 0, 0x90000001),
        (1780, 4, 0, 1, 2, -1, '_topology_info', 0, 0x91000129),
        (1776, 3, 1, 1, 2, -1, '_topology_info', 0, 0x90000009),
        (1688, 10, 0, 0, 2, -1, '', 12, 0),
        (1688, 4, 0, 1, 2, -1, '_topology_info', 12, 0x910001ad),
        (1684, 10, 0, 0, 2, -1, '', 12, 0),
        (1684, 3, 1, 1, 2, -1, '_topology_info', 12, 0x9000000d),
        (1668, 10, 0, 0, 2, -1, '', 12, 0),
        (1668, 4, 0, 1, 2, -1, '_topology_info', 12, 0xb940016b),
        (1664, 10, 0, 0, 2, -1, '', 12, 0),
        (1664, 3, 1, 1, 2, -1, '_topology_info', 12, 0x9000000b),
        (1644, 10, 0, 0, 2, -1, '', 32, 0),
        (1644, 4, 0, 1, 2, -1, '_topology_info', 32, 0xf940017a),
        (1636, 10, 0, 0, 2, -1, '', 32, 0),
        (1636, 3, 1, 1, 2, -1, '_topology_info', 32, 0x9000000b),
        (1560, 4, 0, 1, 2, -1, '_topology_info', 0, 0x9100014a),
        (1556, 3, 1, 1, 2, -1, '_topology_info', 0, 0x9000000a),
        (1124, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (1112, 4, 0, 1, 2, -1, 'l_.str.27', 0, 0x91000021),
        (1108, 3, 1, 1, 2, -1, 'l_.str.27', 0, 0x90000001),
        (1048, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (1044, 4, 0, 1, 2, -1, 'l_.str.26', 0, 0x91000021),
        (1040, 3, 1, 1, 2, -1, 'l_.str.26', 0, 0x90000001),
        (980, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (976, 4, 0, 1, 2, -1, 'l_.str.25', 0, 0x91000021),
        (972, 3, 1, 1, 2, -1, 'l_.str.25', 0, 0x90000001),
        (916, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (904, 4, 0, 1, 2, -1, 'l_.str.24', 0, 0x91000021),
        (900, 3, 1, 1, 2, -1, 'l_.str.24', 0, 0x90000001),
        (832, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (820, 4, 0, 1, 2, -1, 'l_.str.23', 0, 0x91000021),
        (816, 3, 1, 1, 2, -1, 'l_.str.23', 0, 0x90000001),
        (748, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (736, 4, 0, 1, 2, -1, 'l_.str.22', 0, 0x91000021),
        (732, 3, 1, 1, 2, -1, 'l_.str.22', 0, 0x90000001),
        (664, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (652, 4, 0, 1, 2, -1, 'l_.str.21', 0, 0x91000021),
        (648, 3, 1, 1, 2, -1, 'l_.str.21', 0, 0x90000001),
        (580, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (568, 4, 0, 1, 2, -1, 'l_.str.20', 0, 0x91000021),
        (564, 3, 1, 1, 2, -1, 'l_.str.20', 0, 0x90000001),
        (484, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (480, 4, 0, 1, 2, -1, 'l_.str.19', 0, 0x91000021),
        (476, 3, 1, 1, 2, -1, 'l_.str.19', 0, 0x90000001),
        (456, 2, 1, 1, 2, 1, '_ml_readprop', 0, 0x94000000),
        (424, 4, 0, 1, 2, -1, 'l_.str.18', 0, 0x91000021),
        (420, 3, 1, 1, 2, -1, 'l_.str.18', 0, 0x90000001),
        (408, 10, 0, 0, 2, -1, '', 8, 0),
        (408, 4, 0, 1, 2, -1, '_topology_info', 8, 0x91000129),
        (404, 10, 0, 0, 2, -1, '', 8, 0),
        (404, 3, 1, 1, 2, -1, '_topology_info', 8, 0x90000009),
        (332, 4, 0, 1, 2, -1, '_cpu_config_correct', 0, 0x3900011f),
        (328, 3, 1, 1, 2, -1, '_cpu_config_correct', 0, 0x90000008),
        (296, 2, 1, 1, 2, 1, '_strncmp', 0, 0x94000000),
        (272, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (244, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0, 0x94000000),
        (228, 10, 0, 0, 2, -1, '', 40, 0),
        (228, 4, 0, 1, 2, -1, '_topology_info', 40, 0x91000108),
        (224, 10, 0, 0, 2, -1, '', 40, 0),
        (224, 3, 1, 1, 2, -1, '_topology_info', 40, 0x90000008),
        (212, 10, 0, 0, 2, -1, '', 4, 0),
        (212, 4, 0, 1, 2, -1, '_topology_info', 4, 0x910002d6),
        (208, 10, 0, 0, 2, -1, '', 4, 0),
        (208, 3, 1, 1, 2, -1, '_topology_info', 4, 0x90000016),
        (204, 4, 0, 1, 2, -1, 'l_.str.69', 0, 0x91000273),
        (200, 3, 1, 1, 2, -1, 'l_.str.69', 0, 0x90000013),
        (196, 4, 0, 1, 2, -1, 'l_.str.67', 0, 0x91000294),
        (192, 3, 1, 1, 2, -1, 'l_.str.67', 0, 0x90000014),
        (180, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0, 0x94000000),
        (160, 4, 0, 1, 2, -1, '_cluster_offsets', 0, 0x91000108),
        (156, 3, 1, 1, 2, -1, '_cluster_offsets', 0, 0x90000008),
        (140, 2, 1, 1, 2, 1, '_SecureDTInitEntryIterator', 0, 0x94000000),
        (120, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0, 0x94000000),
        (108, 4, 0, 1, 2, -1, 'l_.str.15', 0, 0x91000021),
        (104, 3, 1, 1, 2, -1, 'l_.str.15', 0, 0x90000001),
        (100, 4, 0, 1, 2, -1, '_cpu_config_correct', 0, 0x3900011f),
        (96, 3, 1, 1, 2, -1, '_cpu_config_correct', 0, 0x90000008),
        (84, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (72, 4, 0, 1, 2, -1, 'l_.str.14', 0, 0x91000000),
        (68, 3, 1, 1, 2, -1, 'l_.str.14', 0, 0x90000000),
        (60, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0, 0x94000000),
        (40, 4, 0, 1, 2, -1, 'l_.str.13', 0, 0x91000000),
        (36, 3, 1, 1, 2, -1, 'l_.str.13', 0, 0x90000000),
    ),
    ('routines', '_ml_readprop'): (
        (220, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (208, 4, 0, 1, 2, -1, 'l_.str.70', 0, 0x91000000),
        (204, 3, 1, 1, 2, -1, 'l_.str.70', 0, 0x90000000),
        (196, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (192, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (116, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (104, 4, 0, 1, 2, -1, 'l_.str.71', 0, 0x91000000),
        (100, 3, 1, 1, 2, -1, 'l_.str.71', 0, 0x90000000),
        (96, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (92, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (28, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
    ),
    ('routines', '_ml_get_boot_cpu_number'): (
        (4, 10, 0, 0, 2, -1, '', 40, 0),
        (4, 4, 0, 1, 2, -1, '_topology_info', 40, 0xf9400108),
        (0, 10, 0, 0, 2, -1, '', 40, 0),
        (0, 3, 1, 1, 2, -1, '_topology_info', 40, 0x90000008),
    ),
    ('routines', '_ml_get_max_cpu_number'): (
        (4, 10, 0, 0, 2, -1, '', 8, 0),
        (4, 4, 0, 1, 2, -1, '_topology_info', 8, 0xb9400100),
        (0, 10, 0, 0, 2, -1, '', 8, 0),
        (0, 3, 1, 1, 2, -1, '_topology_info', 8, 0x90000008),
    ),
    ('routines', '_ml_init_timebase'): (
        (20, 6, 0, 1, 2, -1, '_RTClockData', 0, 0xf9400108),
        (16, 5, 1, 1, 2, -1, '_RTClockData', 0, 0x90000008),
        (4, 6, 0, 1, 2, -1, '_percpu_slot_cpu_data', 0, 0xf9400108),
        (0, 5, 1, 1, 2, -1, '_percpu_slot_cpu_data', 0, 0x90000008),
    ),
    ('routines', '_ml_io_map'): (
        (12, 2, 1, 1, 2, 0, '_io_map', 0, 0x14000000),
    ),
    ('dt_reader', '_SecureDTInit'): (
        (100, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (84, 4, 0, 1, 2, -1, 'l_.str', 0, 0x91000108),
        (80, 3, 1, 1, 2, -1, 'l_.str', 0, 0x90000008),
        (72, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x91000129),
        (68, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x90000009),
        (48, 4, 0, 1, 2, -1, '_DTInitialized', 0, 0xb9000128),
        (40, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf900010a),
        (36, 3, 1, 1, 2, -1, '_DTInitialized', 0, 0x90000009),
        (32, 4, 0, 1, 2, -1, '_DTSize', 0, 0xf9000121),
        (24, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000008),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9000100),
        (12, 3, 1, 1, 2, -1, '_DTSize', 0, 0x90000009),
        (8, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000008),
    ),
    ('dt_reader', '_SecureDTFindEntry'): (
        (28, 2, 1, 1, 2, 0, '_find_entry', 0, 0x14000000),
        (24, 4, 0, 1, 2, -1, '_startingP', 0, 0xf9000128),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400108),
        (16, 3, 1, 1, 2, -1, '_startingP', 0, 0x90000009),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000008),
        (4, 4, 0, 1, 2, -1, '_DTInitialized', 0, 0xb9400108),
        (0, 3, 1, 1, 2, -1, '_DTInitialized', 0, 0x90000008),
    ),
    ('dt_reader', '_find_entry'): (
        (560, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (548, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (544, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (540, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (536, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (528, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (520, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (508, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (504, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (500, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (496, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (492, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (484, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (464, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000108),
        (460, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000008),
        (452, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (448, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (444, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (436, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (424, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (420, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (416, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (412, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100016b),
        (408, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000b),
        (396, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000108),
        (392, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000008),
        (380, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (376, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (264, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (252, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400348),
        (240, 2, 1, 1, 2, 1, '_strcmp', 0, 0x94000000),
        (220, 2, 1, 1, 2, 1, '_strcmp', 0, 0x94000000),
        (216, 4, 0, 1, 2, -1, '_startingP', 0, 0xf9000368),
        (124, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (120, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf940034a),
        (116, 4, 0, 1, 2, -1, '_startingP', 0, 0xf9400360),
        (92, 4, 0, 1, 2, -1, '_startingP', 0, 0xf9000377),
        (48, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (44, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400348),
        (40, 4, 0, 1, 2, -1, '_startingP', 0, 0xf9400378),
        (36, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000019),
        (32, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x9000001a),
        (28, 3, 1, 1, 2, -1, '_startingP', 0, 0x9000001b),
    ),
    ('dt_reader', '_SecureDTLookupEntry'): (
        (524, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (512, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (508, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (504, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (500, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (496, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (488, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (476, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (472, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (468, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (464, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100016b),
        (460, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000b),
        (368, 2, 1, 1, 2, 1, '_SecureDTGetPropertyInternal', 0, 0x94000000),
        (344, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (340, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400304),
        (336, 2, 1, 1, 2, 1, '_skipTree', 0, 0x94000000),
        (308, 2, 1, 1, 2, 1, '_strcmp', 0, 0x94000000),
        (284, 2, 1, 1, 2, 1, '_SecureDTGetPropertyInternal', 0, 0x94000000),
        (260, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (256, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400304),
        (252, 2, 1, 1, 2, 1, '_skipProperties', 0, 0x94000000),
        (228, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400329),
        (212, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400309),
        (116, 4, 0, 1, 2, -1, 'l_.str.4', 0, 0x910002d6),
        (112, 3, 1, 1, 2, -1, 'l_.str.4', 0, 0x90000016),
        (68, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400328),
        (52, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400308),
        (48, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000019),
        (40, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000018),
        (32, 4, 0, 1, 2, -1, '_DTInitialized', 0, 0xb9400108),
        (28, 3, 1, 1, 2, -1, '_DTInitialized', 0, 0x90000008),
    ),
    ('dt_reader', '_SecureDTInitEntryIterator'): (
        (24, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400108),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000008),
        (4, 4, 0, 1, 2, -1, '_DTInitialized', 0, 0xb9400108),
        (0, 3, 1, 1, 2, -1, '_DTInitialized', 0, 0x90000008),
    ),
    ('dt_reader', '_SecureDTIterateEntries'): (
        (188, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (176, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (172, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (168, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400129),
        (164, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100016b),
        (160, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000b),
        (120, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf940012a),
        (112, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000009),
        (104, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400129),
        (92, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000009),
        (88, 2, 1, 1, 2, 1, '_skipProperties', 0, 0x94000000),
        (60, 2, 1, 1, 2, 1, '_skipTree', 0, 0x94000000),
    ),
    ('dt_reader', '_SecureDTGetProperty'): (
        (20, 2, 1, 1, 2, 0, '_SecureDTGetPropertyInternal', 0, 0x14000000),
        (12, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400128),
        (8, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf9400104),
        (4, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000009),
        (0, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000008),
    ),
    ('dt_reader', '_SecureDTGetPropertyInternal'): (
        (404, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (392, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000000),
        (388, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000000),
        (384, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (380, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (364, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (360, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (356, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400108),
        (352, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (348, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (340, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000008),
        (336, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (324, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (320, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (316, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400129),
        (312, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100016b),
        (308, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000b),
        (300, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000009),
        (176, 2, 1, 1, 2, 1, '_strcmp', 0, 0x94000000),
    ),
    ('dt_reader', '_skipProperties'): (
        (264, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000108),
        (260, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000008),
        (252, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (248, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (240, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400129),
        (236, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (216, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000108),
        (212, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000008),
        (200, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (196, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (188, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (176, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (172, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (164, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400128),
        (160, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100014a),
        (156, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000a),
        (40, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf940012b),
        (28, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000009),
        (24, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf940012a),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000009),
    ),
    ('dt_reader', '_skipTree'): (
        (136, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (124, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000000),
        (120, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000000),
        (116, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf9400129),
        (112, 4, 0, 1, 2, -1, 'l_.str.1', 0, 0x9100016b),
        (108, 3, 1, 1, 2, -1, 'l_.str.1', 0, 0x9000000b),
        (48, 2, 1, 1, 2, 1, '_skipProperties', 0, 0x94000000),
        (24, 4, 0, 1, 2, -1, '_DTEnd', 0, 0xf940012b),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0, 0xf940010a),
        (16, 3, 1, 1, 2, -1, '_DTEnd', 0, 0x90000009),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0, 0x90000008),
    ),
    ('loose_ends', '_flsll'): (
    ),
    ('arm_init', '_arm_init'): (
        (2736, 2, 1, 1, 2, 1, '_panic', 0, 0x94000000),
        (2652, 4, 0, 1, 2, -1, 'l_.str.3', 0, 0x91000000),
        (2648, 3, 1, 1, 2, -1, 'l_.str.3', 0, 0x90000000),
        (2644, 4, 0, 1, 2, -1, 'l___FUNCTION__.arm_init', 0, 0x9100014a),
        (2640, 3, 1, 1, 2, -1, 'l___FUNCTION__.arm_init', 0, 0x9000000a),
        (2588, 4, 0, 1, 2, -1, 'l_.str', 0, 0x91000108),
        (2584, 3, 1, 1, 2, -1, 'l_.str', 0, 0x90000008),
        (2532, 2, 1, 1, 2, 1, '_Assert', 0, 0x94000000),
        (2524, 4, 0, 1, 2, -1, 'l_.str.5', 0, 0x91000042),
        (2520, 3, 1, 1, 2, -1, 'l_.str.5', 0, 0x90000002),
        (2516, 4, 0, 1, 2, -1, 'l_.str', 0, 0x91000000),
        (2512, 3, 1, 1, 2, -1, 'l_.str', 0, 0x90000000),
        (1732, 2, 1, 1, 2, 1, '_thread_bootstrap', 0, 0x94000000),
        (1700, 10, 0, 0, 2, -1, '', 8, 0),
        (1700, 4, 0, 1, 2, -1, '_const_boot_args', 8, 0x91000108),
        (1696, 10, 0, 0, 2, -1, '', 8, 0),
        (1696, 3, 1, 1, 2, -1, '_const_boot_args', 8, 0x90000008),
        (1688, 6, 0, 1, 2, -1, '_CpuDataEntries', 0, 0xf940016b),
        (1680, 6, 0, 1, 2, -1, '_excepstack_top', 0, 0xf940014a),
        (1672, 6, 0, 1, 2, -1, '_intstack_top', 0, 0xf9400108),
        (1668, 5, 1, 1, 2, -1, '_CpuDataEntries', 0, 0x9000000b),
        (1664, 5, 1, 1, 2, -1, '_excepstack_top', 0, 0x9000000a),
        (1660, 5, 1, 1, 2, -1, '_intstack_top', 0, 0x90000008),
        (1648, 2, 1, 1, 2, 1, '_ml_get_max_cpu_number', 0, 0x94000000),
        (1632, 6, 0, 1, 2, -1, '_master_cpu', 0, 0xf94002b5),
        (1628, 5, 1, 1, 2, -1, '_master_cpu', 0, 0x90000015),
        (1624, 2, 1, 1, 2, 1, '_ml_get_boot_cpu_number', 0, 0x94000000),
        (1620, 2, 1, 1, 2, 1, '_ml_parse_cpu_topology', 0, 0x94000000),
        (1612, 4, 0, 1, 2, -1, '_page_shift_user32', 0, 0xb9000149),
        (1604, 3, 1, 1, 2, -1, '_page_shift_user32', 0, 0x9000000a),
        (1600, 6, 0, 1, 2, -1, '_PAGE_SHIFT_CONST', 0, 0xf9400108),
        (1592, 5, 1, 1, 2, -1, '_PAGE_SHIFT_CONST', 0, 0x90000008),
        (1584, 2, 1, 1, 2, 1, '_platform_stall_panic_or_spin', 0, 0x94000000),
        (1572, 6, 0, 1, 2, -1, '_xnu_platform_stall_value', 0, 0xf9400129),
        (1564, 5, 1, 1, 2, -1, '_xnu_platform_stall_value', 0, 0x90000009),
        (1548, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0, 0x94000000),
        (1536, 4, 0, 1, 2, -1, 'l_.str.4', 0, 0x91000021),
        (1532, 3, 1, 1, 2, -1, 'l_.str.4', 0, 0x90000001),
        (1516, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0, 0x94000000),
        (1500, 4, 0, 1, 2, -1, 'l_.str.2', 0, 0x91000021),
        (1496, 3, 1, 1, 2, -1, 'l_.str.2', 0, 0x90000001),
        (1492, 2, 1, 1, 2, 1, '_configure_misc_apple_regs', 0, 0x94000000),
        (1484, 2, 1, 1, 2, 1, '_configure_misc_apple_boot_args', 0, 0x94000000),
        (1480, 2, 1, 1, 2, 1, '_wfe_timeout_init', 0, 0x94000000),
        (1476, 2, 1, 1, 2, 1, '_wfe_timeout_configure', 0, 0x94000000),
        (1472, 2, 1, 1, 2, 1, '_configure_timer_apple_regs', 0, 0x94000000),
        (1468, 2, 1, 1, 2, 1, '_PE_init_platform', 0, 0x94000000),
        (1456, 2, 1, 1, 2, 1, '_cpu_data_init', 0, 0x94000000),
        (1448, 6, 0, 1, 2, -1, '_percpu_slot_cpu_data', 0, 0xf9400273),
        (1444, 4, 0, 1, 2, -1, '_BootArgs', 0, 0xf9000114),
        (1440, 5, 1, 1, 2, -1, '_percpu_slot_cpu_data', 0, 0x90000013),
        (1436, 3, 1, 1, 2, -1, '_BootArgs', 0, 0x90000008),
        (1432, 2, 1, 1, 2, 1, '_memcpy', 0, 0x94000000),
        (1424, 4, 0, 1, 2, -1, '_const_boot_args', 0, 0x91000294),
        (1420, 3, 1, 1, 2, -1, '_const_boot_args', 0, 0x90000014),
        (1412, 6, 0, 1, 2, -1, '_vm_kernel_slide', 0, 0xf9400108),
        (1400, 5, 1, 1, 2, -1, '_vm_kernel_slide', 0, 0x90000008),
        (100, 4, 0, 1, 2, -1, '_static_kernelcache', 0, 0x3900018b),
        (84, 3, 1, 1, 2, -1, '_static_kernelcache', 0, 0x9000000c),
        (76, 6, 0, 1, 2, -1, 'section$end$__TEXT$__thread_starts', 0, 0xf940014a),
        (72, 6, 0, 1, 2, -1, 'section$start$__TEXT$__thread_starts', 0, 0xf9400129),
        (64, 5, 1, 1, 2, -1, 'section$end$__TEXT$__thread_starts', 0, 0x9000000a),
        (60, 5, 1, 1, 2, -1, 'section$start$__TEXT$__thread_starts', 0, 0x90000009),
        (48, 6, 0, 1, 2, -1, '__mh_execute_header', 0, 0xf9400108),
        (44, 5, 1, 1, 2, -1, '__mh_execute_header', 0, 0x90000008),
        (40, 2, 1, 1, 2, 1, '_arm_set_kernel_tbi', 0, 0x94000000),
    ),
}

FUNC_OWNER = {name: obj for obj, name in FUNCTIONS}
DATA_OWNER = {w[0]: w[1] for w in W_SYMBOLS if w[5] == 'obj'}
TEST_DATA = {w[0] for w in W_SYMBOLS if w[5] == 'test'}
GLOBAL_TARGETS = (set(STOPS) | set(SYNTHETIC) | set(TEST_ADDR) | set(TEST_DATA)
                  | set(ALIASES) | set(ALIASES.values()) | set(FUNC_OWNER)
                  | {w[0] for w in W_SYMBOLS})


# Fixed literal layout and expected frame hashes, transcribed from the reviewed
# build of this commit (see ARM-INIT.md).  The model uses these literals only:
# it never calls align_up or any generator placement/encoding function.
FIXED_UNITS = {
    ('arm_vm_init', '_arm_set_kernel_tbi'): 0x39400,
    ('machine', '_set_mmu_ttb'): 0x39410,
    ('bcopy', '_memcpy'): 0x39420,
    ('strings', '_strlcpy'): 0x395d0,
    ('strings', '_strcmp'): 0x39640,
    ('strncmp', '_strncmp'): 0x39680,
    ('strnlen', '_strlen'): 0x39810,
    ('cpu', '_cpu_data_init'): 0x39940,
    ('pe', '_PE_init_platform'): 0x39a20,
    ('pe', '_PE_i_can_has_debugger'): 0x39da0,
    ('pe_identify_machine', '_pe_identify_machine'): 0x39e00,
    ('pe_identify_machine', '_pe_arm_get_soc_base_phys'): 0x3a170,
    ('pe_identify_machine', '_pe_arm_init_interrupts'): 0x3a230,
    ('pe_gen', '_pe_init_debug'): 0x3a3c0,
    ('pe_bootargs', '_PE_boot_args'): 0x3a540,
    ('debug', '_platform_stall_panic_or_spin'): 0x3a560,
    ('machine_routines_apple', '_configure_timer_apple_regs'): 0x3a5c0,
    ('machine_routines_apple', '_configure_misc_apple_boot_args'): 0x3a5d0,
    ('machine_routines_apple', '_configure_misc_apple_regs'): 0x3a5e0,
    ('bootargs', '_PE_parse_boot_argn'): 0x3a5f0,
    ('bootargs', '_PE_parse_boot_argn_internal'): 0x3a630,
    ('bootargs', '_argnumcpy'): 0x3ac20,
    ('routines', '_ml_page_protection_type'): 0x3ac80,
    ('routines', '_wfe_timeout_configure'): 0x3ac90,
    ('routines', '_wfe_timeout_init'): 0x3ad50,
    ('routines', '_ml_parse_cpu_topology'): 0x3adb0,
    ('routines', '_ml_readprop'): 0x3b940,
    ('routines', '_ml_get_boot_cpu_number'): 0x3ba20,
    ('routines', '_ml_get_max_cpu_number'): 0x3ba30,
    ('routines', '_ml_init_timebase'): 0x3ba40,
    ('routines', '_ml_io_map'): 0x3ba80,
    ('dt_reader', '_SecureDTInit'): 0x3ba90,
    ('dt_reader', '_SecureDTFindEntry'): 0x3bb00,
    ('dt_reader', '_find_entry'): 0x3bb30,
    ('dt_reader', '_SecureDTLookupEntry'): 0x3bd70,
    ('dt_reader', '_SecureDTInitEntryIterator'): 0x3bf80,
    ('dt_reader', '_SecureDTIterateEntries'): 0x3bfc0,
    ('dt_reader', '_SecureDTGetProperty'): 0x3c080,
    ('dt_reader', '_SecureDTGetPropertyInternal'): 0x3c0a0,
    ('dt_reader', '_skipProperties'): 0x3c240,
    ('dt_reader', '_skipTree'): 0x3c350,
    ('loose_ends', '_flsll'): 0x3c3e0,
    ('arm_init', '_arm_init'): 0x38780,
}
FIXED_FUNC = {
    '_arm_set_kernel_tbi': 0x39400,
    '_set_mmu_ttb': 0x39410,
    '_memcpy': 0x39420,
    '_strlcpy': 0x395d0,
    '_strcmp': 0x39640,
    '_strncmp': 0x39680,
    '_strnlen': 0x39830,
    '_strlen': 0x398d0,
    '_cpu_data_init': 0x39940,
    '_PE_init_platform': 0x39a20,
    '_PE_i_can_has_debugger': 0x39da0,
    '_pe_identify_machine': 0x39e00,
    '_pe_arm_get_soc_base_phys': 0x3a170,
    '_pe_arm_init_interrupts': 0x3a230,
    '_pe_init_debug': 0x3a3c0,
    '_PE_boot_args': 0x3a540,
    '_platform_stall_panic_or_spin': 0x3a560,
    '_configure_timer_apple_regs': 0x3a5c0,
    '_configure_misc_apple_boot_args': 0x3a5d0,
    '_configure_misc_apple_regs': 0x3a5e0,
    '_PE_parse_boot_argn': 0x3a5f0,
    '_PE_parse_boot_argn_internal': 0x3a630,
    '_argnumcpy': 0x3ac20,
    '_ml_page_protection_type': 0x3ac80,
    '_wfe_timeout_configure': 0x3ac90,
    '_wfe_timeout_init': 0x3ad50,
    '_ml_parse_cpu_topology': 0x3adb0,
    '_ml_readprop': 0x3b940,
    '_ml_get_boot_cpu_number': 0x3ba20,
    '_ml_get_max_cpu_number': 0x3ba30,
    '_ml_init_timebase': 0x3ba40,
    '_ml_io_map': 0x3ba80,
    '_SecureDTInit': 0x3ba90,
    '_SecureDTFindEntry': 0x3bb00,
    '_find_entry': 0x3bb30,
    '_SecureDTLookupEntry': 0x3bd70,
    '_SecureDTInitEntryIterator': 0x3bf80,
    '_SecureDTIterateEntries': 0x3bfc0,
    '_SecureDTGetProperty': 0x3c080,
    '_SecureDTGetPropertyInternal': 0x3c0a0,
    '_skipProperties': 0x3c240,
    '_skipTree': 0x3c350,
    '_flsll': 0x3c3e0,
    '_memmove': 0x39420,
}
FIXED_LITERALS = {
    ('arm_init', 'l_.str'): 0x3c400,
    ('arm_init', 'l_.str.2'): 0x3c410,
    ('arm_init', 'l_.str.3'): 0x3c420,
    ('arm_init', 'l_.str.4'): 0x3c450,
    ('arm_init', 'l_.str.5'): 0x3c470,
    ('arm_init', 'l___FUNCTION__.arm_init'): 0x3c4b0,
    ('bootargs', 'l_.str.2'): 0x3c4c0,
    ('debug', 'l_.str.44'): 0x3c4d0,
    ('debug', 'l_.str.45'): 0x3c500,
    ('dt_reader', 'l_.str'): 0x3c540,
    ('dt_reader', 'l_.str.1'): 0x3c570,
    ('dt_reader', 'l_.str.2'): 0x3c580,
    ('dt_reader', 'l_.str.3'): 0x3c5d0,
    ('dt_reader', 'l_.str.4'): 0x3c610,
    ('pe', 'l_.str.17'): 0x3c620,
    ('pe', 'l_.str.18'): 0x3c640,
    ('pe', 'l_.str.19'): 0x3c650,
    ('pe', 'l_.str.20'): 0x3c660,
    ('pe', 'l_.str.21'): 0x3c670,
    ('pe', 'l_.str.22'): 0x3c680,
    ('pe', 'l_.str.23'): 0x3c690,
    ('pe', 'l_.str.24'): 0x3c6a0,
    ('pe', 'l_.str.25'): 0x3c6c0,
    ('pe', 'l_.str.26'): 0x3c6e0,
    ('pe', 'l_.str.27'): 0x3c6f0,
    ('pe', 'l_.str.28'): 0x3c700,
    ('pe', 'l_.str.8'): 0x3c730,
    ('pe_gen', 'l_.str'): 0x3c740,
    ('pe_gen', 'l_.str.1'): 0x3c750,
    ('pe_gen', 'l_.str.2'): 0x3c760,
    ('pe_gen', 'l_.str.3'): 0x3c770,
    ('pe_gen', 'l_.str.4'): 0x3c780,
    ('pe_gen', 'l_.str.5'): 0x3c790,
    ('pe_identify_machine', 'lCPI0_0'): 0x3c7a0,
    ('pe_identify_machine', 'lCPI0_1'): 0x3c7b0,
    ('pe_identify_machine', 'l_.str'): 0x3c7c0,
    ('pe_identify_machine', 'l_.str.1'): 0x3c7d0,
    ('pe_identify_machine', 'l_.str.10'): 0x3c7f0,
    ('pe_identify_machine', 'l_.str.11'): 0x3c800,
    ('pe_identify_machine', 'l_.str.12'): 0x3c810,
    ('pe_identify_machine', 'l_.str.13'): 0x3c820,
    ('pe_identify_machine', 'l_.str.14'): 0x3c830,
    ('pe_identify_machine', 'l_.str.15'): 0x3c840,
    ('pe_identify_machine', 'l_.str.16'): 0x3c870,
    ('pe_identify_machine', 'l_.str.17'): 0x3c8b0,
    ('pe_identify_machine', 'l_.str.18'): 0x3c8d0,
    ('pe_identify_machine', 'l_.str.19'): 0x3c8e0,
    ('pe_identify_machine', 'l_.str.2'): 0x3c920,
    ('pe_identify_machine', 'l_.str.20'): 0x3c930,
    ('pe_identify_machine', 'l_.str.21'): 0x3c940,
    ('pe_identify_machine', 'l_.str.22'): 0x3c980,
    ('pe_identify_machine', 'l_.str.23'): 0x3c9d0,
    ('pe_identify_machine', 'l_.str.24'): 0x3c9e0,
    ('pe_identify_machine', 'l_.str.25'): 0x3ca10,
    ('pe_identify_machine', 'l_.str.26'): 0x3ca50,
    ('pe_identify_machine', 'l_.str.3'): 0x3ca90,
    ('pe_identify_machine', 'l_.str.4'): 0x3caa0,
    ('pe_identify_machine', 'l_.str.5'): 0x3cab0,
    ('pe_identify_machine', 'l_.str.6'): 0x3cad0,
    ('pe_identify_machine', 'l_.str.7'): 0x3cae0,
    ('pe_identify_machine', 'l_.str.8'): 0x3cb00,
    ('pe_identify_machine', 'l_.str.9'): 0x3cb20,
    ('routines', 'l_.str.1'): 0x3cb30,
    ('routines', 'l_.str.13'): 0x3cb50,
    ('routines', 'l_.str.14'): 0x3cb60,
    ('routines', 'l_.str.15'): 0x3cb70,
    ('routines', 'l_.str.16'): 0x3cb80,
    ('routines', 'l_.str.17'): 0x3cb90,
    ('routines', 'l_.str.18'): 0x3cbb0,
    ('routines', 'l_.str.19'): 0x3cbc0,
    ('routines', 'l_.str.20'): 0x3cbe0,
    ('routines', 'l_.str.21'): 0x3cbf0,
    ('routines', 'l_.str.22'): 0x3cc00,
    ('routines', 'l_.str.23'): 0x3cc10,
    ('routines', 'l_.str.24'): 0x3cc20,
    ('routines', 'l_.str.25'): 0x3cc30,
    ('routines', 'l_.str.26'): 0x3cc40,
    ('routines', 'l_.str.27'): 0x3cc50,
    ('routines', 'l_.str.29'): 0x3cc60,
    ('routines', 'l_.str.30'): 0x3cc90,
    ('routines', 'l_.str.31'): 0x3ccc0,
    ('routines', 'l_.str.32'): 0x3ccf0,
    ('routines', 'l_.str.33'): 0x3cd00,
    ('routines', 'l_.str.34'): 0x3cd10,
    ('routines', 'l_.str.35'): 0x3cd20,
    ('routines', 'l_.str.36'): 0x3cd30,
    ('routines', 'l_.str.37'): 0x3cd50,
    ('routines', 'l_.str.38'): 0x3cd70,
    ('routines', 'l_.str.39'): 0x3cdd0,
    ('routines', 'l_.str.60'): 0x3ce40,
    ('routines', 'l_.str.67'): 0x3ce50,
    ('routines', 'l_.str.68'): 0x3ce60,
    ('routines', 'l_.str.69'): 0x3ce90,
    ('routines', 'l_.str.70'): 0x3cea0,
    ('routines', 'l_.str.71'): 0x3ced0,
    ('routines', 'l_.str.72'): 0x3cf00,
    ('routines', 'l_.str.75'): 0x3cf30,
    ('routines', 'l___FUNCTION__._enable_timebase_event_stream'): 0x3cf60,
}
FIXED_DATA = {
    '_const_boot_args': 0x0,
    '_BootArgs': 0x480,
    '_static_kernelcache': 0x488,
    '_page_shift_user32': 0x48c,
    '_vm_kernel_slide': 0x490,
    '_PAGE_SHIFT_CONST': 0x498,
    '_percpu_slot_cpu_data': 0x4a0,
    '_CpuDataEntries': 0x9a0,
    '_master_cpu': 0xa20,
    '_RTClockData': 0xa28,
    '_startup_phase': 0xa68,
    '_PE_state': 0xa70,
    '_page_protection_type': 0xb20,
    '_gPEClockFrequencyInfo': 0xb28,
    '_debug_enabled': 0xbf0,
    '_iBoot_version': 0xbf8,
    '_iBoot_Stage_2_version': 0xc78,
    '_gTargetTypeBuffer': 0xcf8,
    '_gModelTypeBuffer': 0xd08,
    '_gPlatformECID': 0xd28,
    '_gPlatformMemoryID': 0xd30,
    '_gPESoCDeviceTypeBuffer': 0xd38,
    '_gPESoCDeviceType': 0xd58,
    '_gPESoCBasePhys': 0xd60,
    '_gSocPhys': 0xd68,
    '_gPicBase': 0xd70,
    '_gTimerBase': 0xd78,
    '_gPEKernelConfigurationBitmask': 0xd80,
    '_debug_cpu_performance_degradation_factor': 0xd88,
    '_debug_boot_arg': 0xd8c,
    '_xnu_platform_stall_value': 0xd90,
    '_arm64_eventi': 0xd98,
    '_cpu_config_correct': 0xd9c,
    '_topology_cpu_array': 0xda0,
    '_topology_cluster_array': 0x1160,
    '_topology_info': 0x11f0,
    '_cluster_offsets': 0x1248,
    '_DTRootNode': 0x1258,
    '_DTSize': 0x1260,
    '_DTEnd': 0x1268,
    '_DTInitialized': 0x1270,
    '_startingP': 0x1278,
}
FIXED_GOT = {
    '_CpuDataEntries': 0x7c000,
    '_PAGE_SHIFT_CONST': 0x7c008,
    '_PE_state': 0x7c010,
    '_RTClockData': 0x7c018,
    '__mh_execute_header': 0x7c020,
    '_debug_boot_arg': 0x7c028,
    '_excepstack_top': 0x7c030,
    '_gPEClockFrequencyInfo': 0x7c038,
    '_intstack_top': 0x7c040,
    '_master_cpu': 0x7c048,
    '_percpu_slot_cpu_data': 0x7c050,
    '_vm_kernel_slide': 0x7c058,
    '_xnu_platform_stall_value': 0x7c060,
    'section$end$__TEXT$__thread_starts': 0x7c068,
    'section$start$__TEXT$__thread_starts': 0x7c070,
}
FIXED_CODE_END = 0x3cf7e
FIXED_WINDOW_END = 0x51280
HASH_LITERALS = {
    'code': 0xc3c32e3aad978a9c,
    'arminit': {'base': 0x241bc51b983492a7, 'arminitreloc': 0xd55fadbe4caa48af},
}
STOP_TABLE_HEX = (
    '300080521f000014500080521d000014700080521b0000149000805219000014'
    'b000805217000014d000805215000014f0008052130000140000000000000000')


class WindowMismatch(ValueError):
    """Lazy mismatch report; equality failure stays cheap in byte-flip loops."""

    def __init__(self, observed, expected, labels=None):
        self.observed = bytes(observed)
        self.expected = bytes(expected)
        self.labels = labels

    def __str__(self):
        for index, (a, b) in enumerate(zip(self.observed, self.expected)):
            if a != b:
                where = ''
                if self.labels:
                    for start, end, name in self.labels:
                        if start <= index < end:
                            where = f' in {name}+{index - start:#x}'
                            break
                return (f'Window mismatch at offset {index:#x}{where}: '
                        f'got {a:#04x} expected {b:#04x}')
        return 'Window length mismatch'


def compare_window(observed, expected, labels=None):
    """Production byte comparison used by verify_frame and byte-flip tests."""
    if len(observed) != WINDOW_SIZE or len(expected) != WINDOW_SIZE:
        raise ValueError('Wrong window length')
    if observed != expected:
        raise WindowMismatch(observed, expected, labels)


def align_up(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def read_blob(rel):
    path = ROOT / rel
    try:
        return path.read_bytes()
    except FileNotFoundError:
        raise ValueError('Missing input %s; rebuild: %s' % (
            rel, build_manifest.ARMINIT_COMMAND)) from None


def parse_macho(data):
    """Strict ARM64 Mach-O object reader built on xnu_objects.metadata."""
    sections, symbols = xnu_objects.metadata(data)
    secs, relocs = [], {}
    for index, raw in enumerate(sections, 1):
        sect, seg, addr, size, offset, alignment, reloff, nreloc = raw
        sect = sect.rstrip(b'\0').decode()
        seg = seg.rstrip(b'\0').decode()
        if offset and offset + size > len(data):
            raise ValueError('Section bounds: ' + sect)
        if reloff + 8 * nreloc > len(data):
            raise ValueError('Relocation table bounds: ' + sect)
        secs.append({'sect': sect, 'seg': seg, 'addr': addr, 'size': size,
                     'offset': offset, 'align': alignment, 'reloff': reloff,
                     'nreloc': nreloc})
        items = []
        for i in range(nreloc):
            addr_field, info = struct.unpack_from('<II', data, reloff + 8 * i)
            if addr_field & 0x80000000:
                items.append((addr_field & 0xffffff, -1, 0, 0, 0, 0))
                continue
            items.append((addr_field, info >> 28, (info >> 27) & 1, (info >> 25) & 3,
                          (info >> 24) & 1, info & 0xffffff))
        relocs[index] = items
    syms = [{'name': name, 'type': typ, 'sect': idx, 'value': value}
            for name, typ, idx, value in symbols]
    return {'data': data, 'sections': secs, 'syms': syms, 'relocs': relocs}


def find_symbol(m, name, kinds=(0xe, 0xf, 0x1f)):
    hits = [s for s in m['syms'] if s['name'] == name and s['type'] in kinds and s['sect'] >= 1]
    if len(hits) != 1:
        raise ValueError(f'Expected one definition of {name}, found {len(hits)}')
    s = hits[0]
    if s['sect'] > len(m['sections']):
        raise ValueError('Bad section index: ' + name)
    sec = m['sections'][s['sect'] - 1]
    if not sec['addr'] <= s['value'] < sec['addr'] + sec['size']:
        raise ValueError('Symbol outside section: ' + name)
    return s, sec, s['value'] - sec['addr']


def function_span(m, name):
    s, sec, start = find_symbol(m, name)
    if sec['sect'] != '__text' or sec['seg'] != '__TEXT':
        raise ValueError('Function not in __TEXT,__text: ' + name)
    if start % 4:
        raise ValueError('Misaligned function: ' + name)
    other = sorted({x['value'] - sec['addr'] for x in m['syms']
                    if x['sect'] == s['sect'] and x['type'] in (0xe, 0xf, 0x1f)
                    and x['value'] - sec['addr'] > start})
    end = other[0] if other else sec['size']
    if not start < end <= sec['size'] or (end - start) % 4:
        raise ValueError('Invalid function span: ' + name)
    return start, end, sec


def decode_adr(insn, pc):
    if insn & 0x9f000000 != 0x10000000:
        raise ValueError('Not an ADR')
    imm = ((insn >> 5) & 0x7ffff) << 2 | ((insn >> 29) & 3)
    if imm & (1 << 20):
        imm -= 1 << 21
    return pc + imm


def decode_insn(w):
    """Decode the instruction classes used by the whitelisted objects."""
    op0 = (w >> 25) & 0xf
    if op0 in (8, 9):
        if (w & 0x9f000000) in (0x10000000, 0x90000000):
            return {'kind': 'adrp' if w & 0x80000000 else 'adr', 'writes': {w & 31}}
        if (w & 0x1f000000) == 0x11000000:
            s = (w >> 29) & 3
            rd = w & 31
            return {'kind': 'addsub_imm', 'writes': set() if rd == 31 and s >= 2 else
                    ({rd} if rd != 31 else set())}
        if (w & 0x1f800000) in (0x12000000, 0x32000000, 0x52000000, 0x72000000):
            rd = w & 31
            if (w & 0x1f800000) == 0x72000000 and rd == 31:
                return {'kind': 'logic_imm', 'writes': set()}
            return {'kind': 'logic_imm', 'writes': {rd} if rd != 31 else set()}
        if (w & 0x1f800000) in (0x12800000, 0x52800000, 0x72800000):
            rd = w & 31
            return {'kind': 'movwide', 'writes': {rd} if rd != 31 else set()}
        if (w & 0x1f800000) in (0x13000000, 0x33000000, 0x53000000):
            rd = w & 31
            return {'kind': 'bitfield', 'writes': {rd} if rd != 31 else set()}
        if (w & 0x1f800000) == 0x13800000:
            rd = w & 31
            return {'kind': 'extract', 'writes': {rd} if rd != 31 else set()}
        raise ValueError('Unsupported data-processing-immediate instruction %08x' % w)
    if op0 in (10, 11):
        if (w & 0x7c000000) == 0x14000000:
            imm = w & 0x3ffffff
            if imm & (1 << 25):
                imm -= 1 << 26
            bl = bool(w & 0x80000000)
            return {'kind': 'bl' if bl else 'b', 'writes': {30} if bl else set(),
                    'imm': imm * 4}
        if (w & 0xff000010) == 0x54000000:
            imm = (w >> 5) & 0x7ffff
            if imm & (1 << 18):
                imm -= 1 << 19
            return {'kind': 'bcond', 'writes': set(), 'imm': imm * 4}
        if (w & 0x7e000000) == 0x34000000:
            imm = (w >> 5) & 0x7ffff
            if imm & (1 << 18):
                imm -= 1 << 19
            return {'kind': 'cbz', 'writes': set(), 'imm': imm * 4}
        if (w & 0x7e000000) == 0x36000000:
            imm = (w >> 5) & 0x3fff
            if imm & (1 << 13):
                imm -= 1 << 14
            return {'kind': 'tbz', 'writes': set(), 'imm': imm * 4}
        if (w & 0xfe000000) == 0xd6000000:
            op = (w >> 21) & 0x7
            if op == 0:
                return {'kind': 'br', 'writes': set()}
            if op == 1:
                return {'kind': 'blr', 'writes': {30}}
            if op == 2:
                return {'kind': 'ret', 'writes': set()}
            raise ValueError('Unsupported branch-register instruction %08x' % w)
        if (w & 0xfe000000) == 0xd4000000:
            return {'kind': 'exc', 'writes': set()}
        if (w & 0xfff00000) == 0xd5300000:
            return {'kind': 'mrs', 'writes': {w & 31}}
        if (w & 0xfff00000) == 0xd5100000:
            return {'kind': 'msr', 'writes': set()}
        if (w & 0xffc00000) == 0xd5000000:
            return {'kind': 'sys', 'writes': set()}
        raise ValueError('Unsupported branch/system instruction %08x' % w)
    if op0 in (4, 6, 12, 14):
        if (w & 0x3a000000) == 0x28000000:
            v = (w >> 26) & 1
            load = (w >> 22) & 1
            if load and not v:
                return {'kind': 'ldp', 'writes': {w & 31, (w >> 10) & 31}}
            return {'kind': 'ldp' if load else 'stp', 'writes': set()}
        if (w & 0x3b000000) in (0x39000000, 0x38000000):
            v = (w >> 26) & 1
            opc = (w >> 22) & 3
            if v:
                return {'kind': 'fpls', 'writes': set()}
            if opc in (0, 2):
                return {'kind': 'store', 'writes': set()}
            return {'kind': 'load', 'writes': {w & 31}}
        if (w & 0x3b000000) == 0x18000000:
            v = (w >> 26) & 1
            if v:
                return {'kind': 'ldr_lit_fp', 'writes': set()}
            return {'kind': 'ldr_lit', 'writes': {w & 31}}
        if (w & 0x3f000000) == 0x08000000:
            load = (w >> 22) & 1
            if load:
                return {'kind': 'ldxr', 'writes': {w & 31}}
            rs = (w >> 16) & 31
            return {'kind': 'stxr', 'writes': {rs} if rs != 31 else set()}
        if (w & 0x3f000000) == 0x38000000:
            return {'kind': 'atomic', 'writes': {w & 31}}
        raise ValueError('Unsupported load/store instruction %08x' % w)
    if op0 in (5, 13):
        rd = w & 31
        op = w & 0x1f000000
        if op == 0x0b000000:
            s = (w >> 29) & 3
            if rd == 31 and s >= 2:
                return {'kind': 'addsub_reg', 'writes': set()}
            return {'kind': 'addsub_reg', 'writes': {rd} if rd != 31 else set()}
        if op == 0x0a000000:
            opc = (w >> 29) & 3
            if opc == 3 and rd == 31:
                return {'kind': 'logic_reg', 'writes': set()}
            return {'kind': 'logic_reg', 'writes': {rd} if rd != 31 else set()}
        if op == 0x1a000000:
            if (w & 0x1fe00000) in (0x1a800000, 0x1b800000):
                return {'kind': 'csel', 'writes': {rd} if rd != 31 else set()}
            if (w & 0x1fe00000) in (0x1a400000, 0x1b400000):
                return {'kind': 'ccmp', 'writes': set()}
            return {'kind': 'adc', 'writes': {rd} if rd != 31 else set()}
        if op == 0x1b000000:
            if (w & 0x1fe00000) in (0x1a800000, 0x1b800000):
                return {'kind': 'csel', 'writes': {rd} if rd != 31 else set()}
            if (w & 0x1fe00000) in (0x1a400000, 0x1b400000):
                return {'kind': 'ccmp', 'writes': set()}
            return {'kind': 'madd', 'writes': {rd} if rd != 31 else set()}
        raise ValueError('Unsupported data-processing-register instruction %08x' % w)
    if op0 in (7, 15):
        return {'kind': 'fp', 'writes': set()}
    raise ValueError('Unsupported instruction %08x' % w)


def pageoff_scale(word):
    """PAGEOFF12 access width derived from the instruction encoding bits.

    No lookup table is shared between the linker and the reverse decoder.
    ADD/SUB (immediate) uses an unscaled 12-bit offset.  Load/store
    (unsigned immediate) shifts the field by log2(access size); for the
    SIMD&FP class, size=00 with opc=1x selects the 16-byte Q form while
    other opc=1x combinations with a non-zero size are unallocated.
    """
    if (word & 0x1f000000) == 0x11000000:
        return 1
    if (word & 0x3b000000) == 0x39000000:
        size = (word >> 30) & 3
        if word & 0x04000000:
            opc = (word >> 22) & 3
            if opc >= 2:
                if size == 0:
                    return 16
                raise ValueError('Unsupported PAGEOFF12 opcode %08x' % word)
        return 1 << size
    raise ValueError('Unsupported PAGEOFF12 opcode %08x' % word)


class Layout:
    """Generator-side placement, strict contract checks and patching."""

    def __init__(self):
        self.modules = {}
        for name in OBJECTS:
            rel = 'out/xnu-objects/' + name + '.o'
            path = ROOT / rel
            if not path.is_file():
                raise ValueError('Missing input %s; rebuild: %s' % (
                    rel, build_manifest.ARMINIT_COMMAND))
            self.modules[name] = parse_macho(path.read_bytes())
        self.place_code()
        self.place_literals()
        self.plan_window()
        self.plan_got()
        self.validate_objects()
        self.build_window()
        self.build_arminit()
        self.patch_all()

    # ---- placement -------------------------------------------------------
    def _pad_code(self, cursor):
        target = align_up(cursor, 16)
        pad = target - cursor
        if pad % 4:
            raise ValueError('Misaligned code padding')
        self.code.extend(struct.pack('<I', 0xd503201f) * (pad // 4))
        return target

    def place_code(self):
        self.code = bytearray()
        self.func = {}
        self.unit_pos = {}
        self.units = []
        self.exec_spans = []
        cursor = CODE
        for obj, name in FUNCTIONS:
            m = self.modules[obj]
            if obj == 'strnlen':
                sec = m['sections'][0]
                if sec['sect'] != '__text' or sec['seg'] != '__TEXT' or sec['size'] != 0x124:
                    raise ValueError('Unexpected strnlen text layout')
                for sym, off in (('_strnlen', 0x20), ('_strlen', 0xc0)):
                    _, _, got = find_symbol(m, sym)
                    if got != off:
                        raise ValueError('Unexpected ' + sym + ' offset')
                blob = m['data'][sec['offset']:sec['offset'] + sec['size']]
                adr, = struct.unpack_from('<I', blob, 0xd0)
                if decode_adr(adr, 0xd0) != 0:
                    raise ValueError('_strlen ADR does not target the section head')
                if blob[:16] != bytes(range(16)):
                    raise ValueError('strnlen section head mask changed')
                cursor = self._pad_code(cursor)
                pos = cursor
                self.func['_strnlen'] = pos + 0x20
                self.func['_strlen'] = pos + 0xc0
                self.code.extend(blob)
                spans = [(pos + 0x20, pos + 0xc0), (pos + 0xc0, pos + 0x124)]
            else:
                start, end, sec = function_span(m, name)
                blob = m['data'][sec['offset'] + start:sec['offset'] + end]
                if len(blob) != end - start:
                    raise ValueError('Truncated function ' + name)
                cursor = self._pad_code(cursor)
                pos = cursor
                self.func[name] = pos
                self.code.extend(blob)
                spans = [(pos, pos + len(blob))]
            self.unit_pos[(obj, name)] = pos
            self.units.append((obj, name, pos, pos + len(blob)))
            for start, end in spans:
                self.exec_spans.append((start, end))
            cursor = pos + len(blob)
        self.func['_memmove'] = self.func['_memcpy']
        self.code_func_end = CODE + len(self.code)

    def literal_symbols(self):
        wanted = set()
        for key, recs in RELOC_CONTRACT.items():
            for rel, kind, pcrel, ext, width, branch, target, addend, word in recs:
                if kind != ADDEND and target not in GLOBAL_TARGETS:
                    wanted.add((key[0], target))
        return sorted(wanted)

    def literal_blob(self, modules, obj, sym):
        m = modules[obj]
        s, sec, off = find_symbol(m, sym, kinds=(0xe,))
        if sec['seg'] != '__TEXT' or sec['sect'] not in ('__cstring', '__literal16'):
            raise ValueError('Unsupported literal section for ' + sym)
        if sec['sect'] == '__cstring':
            if sec['offset'] + off >= len(m['data']):
                raise ValueError('Literal outside object')
            end = m['data'].index(b'\0', sec['offset'] + off)
            return m['data'][sec['offset'] + off:end + 1]
        if sec['offset'] + off + 16 > len(m['data']):
            raise ValueError('Literal16 outside object')
        return m['data'][sec['offset'] + off:sec['offset'] + off + 16]

    def place_literals(self):
        self.literal_specs = []
        self.literal = {}
        cursor = CODE + len(self.code)
        for obj, sym in self.literal_symbols():
            blob = self.literal_blob(self.modules, obj, sym)
            target = align_up(cursor, 16)
            if target > cursor:
                self.code.extend(b'\x00' * (target - cursor))
            self.literal[(obj, sym)] = target
            self.code.extend(blob)
            self.literal_specs.append(((obj, sym), blob))
            cursor = target + len(blob)
        self.code_end = CODE + len(self.code)
        if self.code_end > WINDOW:
            raise ValueError('XNU code exceeds its budget')

    def plan_window(self):
        self.data = {}
        cursor = WINDOW
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            cursor = align_up(cursor, alignment)
            self.data[name] = cursor - WINDOW
            cursor += width
        self.window_end = cursor
        if self.window_end > BUF:
            raise ValueError('Window symbols exceed their budget')

    def plan_got(self):
        names = set()
        for recs in RELOC_CONTRACT.values():
            for rel, kind, pcrel, ext, width, branch, target, addend, word in recs:
                if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                    if addend:
                        raise ValueError('GOT relocation with ADDEND')
                    names.add(target)
        self.got_names = tuple(sorted(names))
        self.got = {name: GOT + 8 * index for index, name in enumerate(self.got_names)}
        if GOT + 8 * len(self.got_names) > EMPTY:
            raise ValueError('GOT exceeds its budget')

    def raw_symbol_bytes(self, modules, obj, name, width):
        m = modules[obj]
        s, sec, off = find_symbol(m, name)
        if off + width > sec['size']:
            raise ValueError('Symbol exceeds section: ' + name)
        if sec['offset'] == 0:
            return bytes(width)
        raw = m['data'][sec['offset'] + off:sec['offset'] + off + width]
        if len(raw) != width:
            raise ValueError('Section too short for ' + name)
        return raw

    # ---- contract validation --------------------------------------------
    def unit_spans(self, modules, key):
        obj, name = key
        m = modules[obj]
        if obj == 'strnlen':
            sec = m['sections'][0]
            if sec['sect'] != '__text' or sec['seg'] != '__TEXT' or sec['size'] != 0x124 \
                    or sec['offset'] == 0:
                raise ValueError('Unexpected strnlen text layout')
            blob = m['data'][sec['offset']:sec['offset'] + 0x124]
            if len(blob) != 0x124:
                raise ValueError('Unexpected strnlen text layout')
            for sym, off in (('_strnlen', 0x20), ('_strlen', 0xc0)):
                _, _, got = find_symbol(m, sym)
                if got != off:
                    raise ValueError('Unexpected ' + sym + ' offset')
            adr, = struct.unpack_from('<I', blob, 0xd0)
            if decode_adr(adr, 0xd0) != 0:
                raise ValueError('_strlen ADR does not target the section head')
            if blob[:16] != bytes(range(16)):
                raise ValueError('strnlen section head mask changed')
            return 0, sec['size'], [(0x20, 0xc0), (0xc0, 0x124)], [0x20, 0xc0]
        if obj == 'arm_init' and name == '_arm_init':
            _, _, base = find_symbol(m, '_arm_init')
            spans = [(base + a, base + b) for a, b in A_RANGES]
            return base, base + A_SIZE, spans, [base]
        start, end, _ = function_span(m, name)
        return start, end, [(start, end)], [start]

    def unit_instructions(self, modules, key):
        base, end, spans, entries = self.unit_spans(modules, key)
        m = modules[key[0]]
        text = m['data']
        sec = m['sections'][0]
        addrs = set()
        for a, b in spans:
            addrs.update(range(a, b, 4))
        return base, m, text, sec, spans, entries, addrs

    def check_unit(self, modules, key):
        contract = RELOC_CONTRACT[key]
        base, end, spans, entries = self.unit_spans(modules, key)
        m = modules[key[0]]
        if not m['sections'] or m['sections'][0]['sect'] != '__text':
            raise ValueError('Object text section mismatch: ' + key[0])
        sec0 = m['sections'][0]
        actual = []
        for item in m['relocs'][1]:
            off, kind, extern, width, pcrel, low = item
            if kind == -1:
                if any(a <= off < b for a, b in spans):
                    raise ValueError('Scattered text relocation in ' + key[1])
                continue
            if not any(a <= off < b for a, b in spans):
                continue
            if kind == ADDEND:
                value = low & 0xffffff
                if value & 0x800000:
                    value -= 1 << 24
                actual.append((off - base, ADDEND, pcrel, extern, width, -1, '', value, 0))
                continue
            if low >= len(m['syms']):
                raise ValueError('Bad symbol index in ' + key[1])
            sym = m['syms'][low]
            word, = struct.unpack_from('<I', m['data'], sec0['offset'] + off)
            branch = (1 if word & 0x80000000 else 0) if kind == BRANCH26 else -1
            actual.append((off - base, kind, pcrel, extern, width, branch,
                           sym['name'], 0, word))
        addend_at = {}
        flags = {BRANCH26: (1, 1, 2), PAGE21: (1, 1, 2), PAGEOFF12: (0, 1, 2),
                 GOT_PAGE21: (1, 1, 2), GOT_PAGEOFF12: (0, 1, 2)}
        for i, rec in enumerate(contract):
            rel, kind, pcrel, extern, width, branch, target, addend, word = rec
            if kind == ADDEND:
                if (pcrel, extern, width, branch, target, word) != (0, 0, 2, -1, '', 0):
                    raise ValueError('Invalid ADDEND fields in contract')
                if i + 1 >= len(contract):
                    raise ValueError('Trailing ADDEND in contract')
                nxt = contract[i + 1]
                if nxt[0] != rel or nxt[1] in (ADDEND, BRANCH26) or nxt[7] != addend:
                    raise ValueError('ADDEND is not adjacent to its site')
                if rel in addend_at:
                    raise ValueError('Duplicate ADDEND in contract')
                addend_at[rel] = addend
                continue
            if kind not in flags:
                raise ValueError('Unknown relocation kind in contract')
            if (pcrel, extern, width) != flags[kind]:
                raise ValueError('Invalid relocation flags in contract')
            if kind == BRANCH26:
                if branch not in (0, 1):
                    raise ValueError('Invalid branch relocation in contract')
                if addend:
                    raise ValueError('Unexpected addend in contract')
                mask = 0x03ffffff
            else:
                if branch != -1:
                    raise ValueError('Invalid page relocation branch flag')
                if addend != addend_at.get(rel, 0):
                    raise ValueError('Addend mismatch in contract')
                mask = 0x60ffffe0 if kind in (PAGE21, GOT_PAGE21) else 0x003ffc00
            if word & mask:
                raise ValueError('Pinned instruction carries relocation bits')
        if len(actual) != len(contract):
            raise ValueError('Relocation record count mismatch in ' + key[1])
        seen = set()
        for index, (got, want) in enumerate(zip(actual, contract)):
            if want[1] == ADDEND:
                expected = want
            else:
                expected = want[:7] + (0, want[8])
            if got != expected:
                raise ValueError('Relocation mismatch in %s at record %d' % (key[1], index))
            if want[1] == ADDEND:
                continue
            if want[0] in seen:
                raise ValueError('Duplicate relocation site in ' + key[1])
            seen.add(want[0])
        # Check the symbol table entry referred to by each relocation.
        reloc_by_site = {}
        for item in m['relocs'][1]:
            off, kind, extern, width, pcrel, low = item
            if kind == -1 or kind == ADDEND or not any(a <= off < b for a, b in spans):
                continue
            reloc_by_site[off - base] = low
        for rec in contract:
            rel, kind, pcrel, extern, width, branch, target, addend, word = rec
            if kind == ADDEND:
                continue
            if rel not in reloc_by_site:
                raise ValueError('Missing relocation record for site')
            low = reloc_by_site[rel]
            if low >= len(m['syms']):
                raise ValueError('Bad symbol index')
            sym = m['syms'][low]
            if sym['name'] != target:
                raise ValueError('Relocation symbol mismatch')
            self.check_target_scope(modules, key, target, sym)
            self.check_instruction(m, key, base + rel, rec)
        self.check_edges(modules, key)

    def check_target_scope(self, modules, key, target, sym):
        obj = key[0]
        if target in GLOBAL_TARGETS:
            if target in FUNC_OWNER:
                owner = FUNC_OWNER[target]
                if owner == obj:
                    if sym['type'] not in (0xe, 0xf, 0x1f) or sym['sect'] < 1:
                        raise ValueError('Expected local definition for ' + target)
                elif sym['type'] != 1 or sym['sect'] != 0:
                    raise ValueError('Expected undefined import for ' + target)
                return
            if target in DATA_OWNER:
                owner = DATA_OWNER[target]
                if owner == obj:
                    if sym['type'] not in (0xe, 0xf, 0x1f) or sym['sect'] < 1:
                        raise ValueError('Expected local definition for ' + target)
                elif sym['type'] != 1 or sym['sect'] != 0:
                    raise ValueError('Expected undefined import for ' + target)
                return
            if target in ALIASES:
                bcopy = modules['bcopy']
                a = find_symbol(bcopy, '_memcpy')
                b = find_symbol(bcopy, '_memmove')
                if a[2] != b[2] or a[1] is not b[1]:
                    raise ValueError('Alias pair differs')
                if sym['type'] != 1 or sym['sect'] != 0:
                    raise ValueError('Expected undefined import for ' + target)
                return
            if target in STOPS and sym['type'] in (0xe, 0xf, 0x1f) and sym['sect'] >= 1:
                return
            if sym['type'] != 1 or sym['sect'] != 0:
                raise ValueError('Expected undefined import for ' + target)
            return
        # Literal local symbol in the same object.
        if sym['type'] != 0xe or sym['sect'] < 1 or sym['sect'] > len(modules[obj]['sections']):
            raise ValueError('Literal must be local to its object')
        s, sec, off = find_symbol(modules[obj], target, kinds=(0xe,))
        if sec['sect'] not in ('__cstring', '__literal16'):
            raise ValueError('Literal in unexpected section')
        if s is not sym and (s['value'], s['sect']) != (sym['value'], sym['sect']):
            raise ValueError('Literal symbol mismatch')

    def check_instruction(self, m, key, off, rec):
        rel, kind, pcrel, extern, width, branch, target, addend, pinned = rec
        sec = m['sections'][0]
        if off < 0 or off + 4 > sec['size']:
            raise ValueError('Instruction outside text')
        word, = struct.unpack_from('<I', m['data'], sec['offset'] + off)
        if word != pinned:
            raise ValueError('Instruction word differs from its pinned contract')
        decode_insn(word)
        if kind == BRANCH26:
            if (word & 0x7c000000) != 0x14000000:
                raise ValueError('BRANCH26 site is not B/BL')
            is_bl = 1 if word & 0x80000000 else 0
            if is_bl != branch:
                raise ValueError('Branch B/BL flag mismatch')
            if target not in FUNC_OWNER and target not in ALIASES and target not in STOPS:
                raise ValueError('Branch to non-code target ' + target)
        elif kind in (PAGE21, GOT_PAGE21):
            if (word & 0x9f000000) != 0x90000000:
                raise ValueError('PAGE21 site is not ADRP')
            if kind == GOT_PAGE21 and target not in self.got:
                raise ValueError('GOT target not declared: ' + target)
        else:
            try:
                pageoff_scale(word)
            except ValueError:
                raise ValueError('PAGEOFF12 site has unsupported opcode')
            if kind == GOT_PAGEOFF12:
                if (word & 0xffc00000) != 0xf9400000:
                    raise ValueError('GOT load must be a 64-bit LDR')
                if target not in self.got:
                    raise ValueError('GOT target not declared: ' + target)

    def check_edges(self, modules, key):
        obj, name = key
        base, m, text, sec, spans, entries, addrs = self.unit_instructions(modules, key)
        text_off = sec['offset']
        sites = {}
        for rec in RELOC_CONTRACT[key]:
            rel, kind, pcrel, extern, width, branch, target, addend, word = rec
            if kind == ADDEND:
                continue
            sites[base + rel] = rec
        succ = {}
        def word_at(off):
            return struct.unpack_from('<I', m['data'], text_off + off)[0]
        for off in sorted(addrs):
            dec = decode_insn(word_at(off))
            kind = dec['kind']
            nxt = []
            fall = off + 4
            site = sites.get(off)
            if kind == 'b':
                if site is not None:
                    if site[5] != 0:
                        raise ValueError('Tail branch recorded as BL')
                else:
                    tgt = off + dec['imm']
                    if tgt not in addrs:
                        if obj != 'arm_init' or A_OUT_EDGES.get(off - base) != tgt - base:
                            raise ValueError('Local branch leaves its range at %#x' % (off - base))
                    else:
                        nxt.append(tgt)
            elif kind == 'bl':
                if site is not None:
                    if site[5] != 1:
                        raise ValueError('BL recorded as tail branch')
                    if site[6] not in STOPS and fall not in addrs:
                        raise ValueError('Return address outside its range')
                    if site[6] not in STOPS:
                        nxt.append(fall)
                else:
                    tgt = off + dec['imm']
                    if tgt not in entries:
                        raise ValueError('Unrelocated BL must recurse into its entry')
                    if fall in addrs:
                        nxt.append(fall)
            elif kind in ('bcond', 'cbz', 'tbz'):
                tgt = off + dec['imm']
                if tgt not in addrs:
                    if obj != 'arm_init' or A_OUT_EDGES.get(off - base) != tgt - base:
                        raise ValueError('Conditional branch leaves its range')
                else:
                    nxt.append(tgt)
                if fall not in addrs:
                    raise ValueError('Conditional fallthrough leaves its range')
                nxt.append(fall)
            elif kind in ('ret', 'br', 'exc'):
                pass
            elif kind == 'blr':
                if fall in addrs:
                    nxt.append(fall)
            else:
                if fall in addrs:
                    nxt.append(fall)
                else:
                    raise ValueError('Falls through out of its range at %#x' % (off - base))
            succ[off] = nxt
        # Register-flow dataflow: page bases must be defined on every path.
        states = {off: None for off in addrs}
        for entry in entries:
            states[entry] = {}
        work = list(entries)
        while work:
            off = work.pop()
            st = states[off]
            if st is None:
                continue
            dec = decode_insn(word_at(off))
            writes = set(dec['writes'])
            if dec['kind'] == 'bl':
                writes |= set(range(19)) | {30}
            new = dict(st)
            for reg in writes:
                new.pop(reg, None)
            site = sites.get(off)
            if site is not None:
                rel, kind, pcrel, extern, width, branch, target, addend, word = site
                word = word_at(off)
                if kind in (PAGE21, GOT_PAGE21):
                    new[word & 31] = (target, kind, addend)
                elif kind in (PAGEOFF12, GOT_PAGEOFF12):
                    self.require_base(st, word, target, kind, addend, off - base)
            for t in succ[off]:
                old = states.get(t)
                if old is None:
                    states[t] = dict(new)
                    work.append(t)
                else:
                    merged = {r: v for r, v in old.items() if new.get(r) == v}
                    if merged != old:
                        states[t] = merged
                        work.append(t)

    @staticmethod
    def require_base(state, word, target, kind, addend, offset=0):
        bn = (word >> 5) & 31
        if bn not in state:
            raise ValueError('PAGEOFF12 without page base at %#x' % offset)
        pt, pk, pa = state[bn]
        if pt != target or pa != addend or (pk == GOT_PAGE21) != (kind == GOT_PAGEOFF12):
            raise ValueError('Page/base mismatch at %#x' % offset)

    def check_data_contract(self, modules):
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            if source != 'obj':
                continue
            m = modules[obj]
            s, sec, off = find_symbol(m, name)
            if sec['sect'] != sect:
                raise ValueError(f'{name} is not in {sect}')
            if off + width > sec['size']:
                raise ValueError('Symbol exceeds section: ' + name)
            expected = DATA_RELOC_CONTRACT.get((obj, name), ())
            actual = []
            for item in m['relocs'][s['sect']]:
                addr, kind, extern, width_bits, pcrel, low = item
                if kind == -1:
                    if off <= addr < off + width:
                        raise ValueError('Scattered data relocation in ' + name)
                    continue
                if off <= addr < off + width:
                    actual.append((addr - off, kind, extern, width_bits, pcrel, low))
            if len(actual) != len(expected):
                raise ValueError('Data relocation count mismatch in ' + name)
            seen = set()
            for (rel, kind, target, addend) in expected:
                hits = [item for item in actual if item[0] == rel]
                if len(hits) != 1 or rel in seen:
                    raise ValueError('Data relocation missing/duplicate in ' + name)
                seen.add(rel)
                addr, akind, aext, awidth, apcrel, low = hits[0]
                if (akind, aext, awidth, apcrel) != (0, 1, 3, 0):
                    raise ValueError('Unsupported data relocation in ' + name)
                if rel % 8 or rel + 8 > width:
                    raise ValueError('Unaligned data relocation in ' + name)
                if low >= len(m['syms']) or m['syms'][low]['name'] != target:
                    raise ValueError('Data relocation target mismatch in ' + name)
                if target not in self.data:
                    raise ValueError('Unknown data target ' + target)
                if sec['offset'] == 0:
                    raise ValueError('Relocation in zero-fill symbol ' + name)
                raw = m['data'][sec['offset'] + off + rel:sec['offset'] + off + rel + 8]
                if len(raw) != 8 or int.from_bytes(raw, 'little') != addend:
                    raise ValueError('Unexpected data relocation addend in ' + name)
                target_addr = V + WINDOW + self.data[target]
                if addend + target_addr > M64:
                    raise ValueError('Data pointer overflow in ' + name)
        for key in UNIT_KEYS:
            if key not in RELOC_CONTRACT:
                raise ValueError('Missing contract for ' + str(key))
        for key in RELOC_CONTRACT:
            if key not in UNIT_KEYS:
                raise ValueError('Unexpected contract unit ' + str(key))

    def validate_objects(self, modules=None):
        mods = modules or self.modules
        for key in UNIT_KEYS:
            self.check_unit(mods, key)
        self.check_data_contract(mods)

    # ---- building window, got, A block, patched code ---------------------
    def build_window(self):
        self.win = bytearray([0xa5] * WINDOW_SIZE)
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            if source != 'obj':
                continue
            off = self.data[name]
            self.win[off:off + width] = self.raw_symbol_bytes(self.modules, obj, name, width)
        for (obj, name), specs in DATA_RELOC_CONTRACT.items():
            base = self.data[name]
            for rel, kind, target, addend in specs:
                word = int.from_bytes(self.win[base + rel:base + rel + 8], 'little')
                if word != addend:
                    raise ValueError('Data relocation addend mismatch')
                value = word + (V + WINDOW + self.data[target])
                if value > M64:
                    raise ValueError('Data pointer overflow')
                struct.pack_into('<Q', self.win, base + rel, value)

    def build_arminit(self):
        m = self.modules['arm_init']
        _, sec, base = find_symbol(m, '_arm_init')
        text = sec['offset']
        self.arminit = bytearray(b'\x00' * A_SIZE)
        cover = bytearray(A_SIZE)
        previous = 0
        for a, b in A_RANGES:
            if not (previous <= a < b <= A_SIZE) or a % 4 or b % 4:
                raise ValueError('Invalid arm_init ranges')
            previous = b
            self.arminit[a:b] = m['data'][text + base + a:text + base + b]
            cover[a:b] = b'\x01' * (b - a)
            for rel in range(a, b, 4):
                if struct.unpack_from('<I', self.arminit, rel)[0] == 0xd4200000:
                    raise ValueError('BRK inside a retained arm_init range')
        for i in range(0, A_SIZE, 4):
            if not any(cover[i:i + 4]):
                struct.pack_into('<I', self.arminit, i, 0xd4200000)

    def got_values(self, case):
        values = {}
        for name in self.got_names:
            if name in SYNTHETIC:
                values[name] = (V + SYNTHETIC[name]) & M64
            elif name in TEST_ADDR:
                values[name] = (V + TEST_ADDR[name]) & M64
            elif name in self.data:
                values[name] = (V + WINDOW + self.data[name]) & M64
            else:
                raise ValueError('Unknown GOT target ' + name)
        if case == 'arminitmap':
            values['_CpuDataEntries'] = F
        return values

    def target_address(self, obj, sym, addend=0):
        if sym in STOPS:
            base = STOP_TABLE + 8 * (STOPS[sym] - 1)
        elif sym in SYNTHETIC:
            base = SYNTHETIC[sym]
        elif sym in TEST_ADDR:
            base = TEST_ADDR[sym]
        elif sym in self.func:
            base = self.func[sym]
        elif ALIASES.get(sym) in self.func:
            base = self.func[ALIASES[sym]]
        elif sym in self.data:
            base = WINDOW + self.data[sym]
        elif (obj, sym) in self.literal:
            base = self.literal[(obj, sym)]
        else:
            raise ValueError('Unknown target ' + sym)
        value = base + addend
        if value < 0 or value > M64:
            raise ValueError('Relocation target overflow')
        return value

    def patch_branch(self, insn, pc, target):
        if (insn & 0x7c000000) != 0x14000000:
            raise ValueError('Not a branch instruction')
        delta = target - pc
        if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
            raise ValueError('BRANCH26 out of range')
        return (insn & 0xfc000000) | ((delta // 4) & 0x3ffffff)

    def patch_page(self, insn, pc, target):
        if (insn & 0x9f000000) != 0x90000000:
            raise ValueError('Not an ADRP')
        pages = (target >> 12) - (pc >> 12)
        if not -(1 << 20) <= pages < (1 << 20):
            raise ValueError('PAGE21 out of range')
        return (insn & 0x9f00001f) | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5)

    def patch_pageoff(self, insn, target):
        scale = pageoff_scale(insn)
        imm = target & 0xfff
        if imm % scale:
            raise ValueError('Misaligned PAGEOFF12 target')
        imm //= scale
        if imm >= 4096:
            raise ValueError('PAGEOFF12 overflow')
        return (insn & 0xffc003ff) | (imm << 10)

    def encode_site(self, insn, pc_off, target_off, kind, branch):
        if kind == BRANCH26:
            is_bl = 1 if insn & 0x80000000 else 0
            if is_bl != branch:
                raise ValueError('Branch B/BL mismatch')
            return self.patch_branch(insn, pc_off, target_off)
        if kind in (PAGE21, GOT_PAGE21):
            return self.patch_page(insn, pc_off, target_off)
        return self.patch_pageoff(insn, target_off)

    def verify_patched(self, raw, patched, pc_off, target_off, kind, branch):
        if kind == BRANCH26:
            if (raw & 0x7c000000) != 0x14000000:
                raise ValueError('Patched branch form changed')
            if (1 if raw & 0x80000000 else 0) != branch:
                raise ValueError('Patched branch flag changed')
            if ((raw ^ patched) & ~0x03ffffff) != 0:
                raise ValueError('Branch patch touched reserved bits')
            imm = patched & 0x3ffffff
            if imm & (1 << 25):
                imm -= 1 << 26
            if pc_off + imm * 4 != target_off:
                raise ValueError('Patched branch target mismatch')
        elif kind in (PAGE21, GOT_PAGE21):
            if (raw & 0x9f000000) != 0x90000000 or (patched & 0x9f000000) != 0x90000000:
                raise ValueError('Patched ADRP form changed')
            if ((raw ^ patched) & ~0x60ffffe0) != 0:
                raise ValueError('ADRP patch touched reserved bits')
            pages = ((patched >> 29) & 3) | (((patched >> 5) & 0x7ffff) << 2)
            if pages & (1 << 20):
                pages -= 1 << 21
            page_base = ((pc_off >> 12) + pages) << 12
            if page_base != (target_off & ~0xfff):
                raise ValueError('Patched ADRP target mismatch')
        else:
            try:
                pageoff_scale(raw)
            except ValueError:
                raise ValueError('Patched PAGEOFF form changed')
            if ((raw ^ patched) & ~0x003ffc00) != 0:
                raise ValueError('PAGEOFF patch touched reserved bits')
            scale = pageoff_scale(patched)
            low = ((patched >> 10) & 0xfff) * scale
            if low != (target_off & 0xfff):
                raise ValueError('Patched PAGEOFF target mismatch')

    def patch_unit(self, key, image_base, source, case):
        for rec in RELOC_CONTRACT[key]:
            if rec[1] != ADDEND and rec[0] + 4 > len(source):
                raise ValueError('Short patch input')
        out = bytearray(source)
        obj, name = key
        for rec in RELOC_CONTRACT[key]:
            rel, kind, pcrel, extern, width, branch, target, addend, word = rec
            if kind == ADDEND:
                continue
            if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                if addend:
                    raise ValueError('GOT relocation with ADDEND')
                target_off = self.got[target]
            else:
                extra = 0
                if case == 'arminitreloc' and key == ('arm_init', '_arm_init'):
                    extra = 2 if (rel, target) in ((0x5d8, 'l_.str.2'), (0x5dc, 'l_.str.2')) else 0
                target_off = self.target_address(obj, target, addend + extra)
            if target_off < 0 or target_off > M64:
                raise ValueError('Relocation target overflow')
            pc_off = image_base + rel
            raw, = struct.unpack_from('<I', source, rel)
            patched = self.encode_site(raw, pc_off, target_off, kind, branch)
            self.verify_patched(raw, patched, pc_off, target_off, kind, branch)
            struct.pack_into('<I', out, rel, patched)
        return bytes(out)

    def patch_all(self):
        out = bytearray(self.code)
        for key in UNIT_KEYS:
            if key == ('strnlen', '_strlen'):
                continue
            if key == ('arm_init', '_arm_init'):
                continue
            obj, name = key
            pos = self.unit_pos[key]
            for rec in RELOC_CONTRACT[key]:
                rel, kind, pcrel, extern, width, branch, target, addend, word = rec
                if kind == ADDEND:
                    continue
                target_off = self.got[target] if kind in (GOT_PAGE21, GOT_PAGEOFF12) \
                    else self.target_address(obj, target, addend)
                pc_off = pos + rel
                raw, = struct.unpack_from('<I', out, pc_off - CODE)
                patched = self.encode_site(raw, pc_off, target_off, kind, branch)
                self.verify_patched(raw, patched, pc_off, target_off, kind, branch)
                struct.pack_into('<I', out, pc_off - CODE, patched)
        self.patched_code_bytes = bytes(out)
        self.arminit_blocks = {}
        for case in CASES:
            injected = self.patch_unit(('arm_init', '_arm_init'), A_OFF, self.arminit, case)
            self.arminit_blocks[case] = injected

    def patched_code(self):
        return self.patched_code_bytes

    def patched_arminit(self, case):
        if case not in CASES:
            raise ValueError('Unknown scenario ' + case)
        return self.arminit_blocks[case]


UNIT_KEYS = tuple(FUNCTIONS) + (('arm_init', '_arm_init'),)
# Validate the contract table against the declared unit set before Layout runs.
for _k in RELOC_CONTRACT:
    if _k not in UNIT_KEYS:
        raise ValueError('Unexpected contract unit %r' % (_k,))
for _k in UNIT_KEYS:
    if _k not in RELOC_CONTRACT:
        raise ValueError('Missing contract unit %r' % (_k,))
GOT_NAMES = tuple(sorted({rec[6] for recs in RELOC_CONTRACT.values()
                          for rec in recs if rec[1] in (GOT_PAGE21, GOT_PAGEOFF12)}))


def report_source(case):
    return r'''
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
#define UART 0x09000000UL
#define FR (*(volatile u32 *)(UART + 0x18))
#define DR (*(volatile u32 *)(UART))
#define GUARD_COUNT @GUARD_COUNT@
#define GUARD_MAGIC @GUARD_MAGIC@UL
extern const u8 arm_code[], arm_code_end[];
extern const u8 arm_window[], arm_init_block[], arm_tree[], arm_got[], arm_empty_table[];
extern volatile u64 report_context[16];
extern void report_end(void) __attribute__((noreturn));
static const u64 GUARD_ADDR[GUARD_COUNT] = { @GUARD_ADDRS@ };
static const char HEX[] = "0123456789abcdef";
static void out1(char c) { while (!(FR & 0x80)) { } DR = (u8)c; }
static void out16(const char *p) {
    while (!(FR & 0x80)) { }
    DR = (u8)p[0]; DR = (u8)p[1]; DR = (u8)p[2]; DR = (u8)p[3];
    DR = (u8)p[4]; DR = (u8)p[5]; DR = (u8)p[6]; DR = (u8)p[7];
    DR = (u8)p[8]; DR = (u8)p[9]; DR = (u8)p[10]; DR = (u8)p[11];
    DR = (u8)p[12]; DR = (u8)p[13]; DR = (u8)p[14]; DR = (u8)p[15];
}
static void text(const char *s) { while (*s) out1(*s++); }
static void hex16(u64 v) {
    char b[16];
    int i;
    for (i = 15; i >= 0; --i) { b[i] = HEX[v & 15]; v >>= 4; }
    for (i = 0; i < 16; ++i) out1(b[i]);
}
static void field(const char *n, u64 v) { text(n); out1('='); hex16(v); out1('\n'); }
static u64 hash_region(const u8 *p, u64 n) {
    u64 h = 0;
    while (n >= 32) {
        h = (h * 33 + p[0]) & 0xffffffffffffffffUL; h = (h * 33 + p[1]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[2]) & 0xffffffffffffffffUL; h = (h * 33 + p[3]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[4]) & 0xffffffffffffffffUL; h = (h * 33 + p[5]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[6]) & 0xffffffffffffffffUL; h = (h * 33 + p[7]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[8]) & 0xffffffffffffffffUL; h = (h * 33 + p[9]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[10]) & 0xffffffffffffffffUL; h = (h * 33 + p[11]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[12]) & 0xffffffffffffffffUL; h = (h * 33 + p[13]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[14]) & 0xffffffffffffffffUL; h = (h * 33 + p[15]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[16]) & 0xffffffffffffffffUL; h = (h * 33 + p[17]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[18]) & 0xffffffffffffffffUL; h = (h * 33 + p[19]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[20]) & 0xffffffffffffffffUL; h = (h * 33 + p[21]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[22]) & 0xffffffffffffffffUL; h = (h * 33 + p[23]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[24]) & 0xffffffffffffffffUL; h = (h * 33 + p[25]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[26]) & 0xffffffffffffffffUL; h = (h * 33 + p[27]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[28]) & 0xffffffffffffffffUL; h = (h * 33 + p[29]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[30]) & 0xffffffffffffffffUL; h = (h * 33 + p[31]) & 0xffffffffffffffffUL;
        p += 32; n -= 32;
    }
    while (n--) { h = (h * 33 + *p++) & 0xffffffffffffffffUL; }
    return h;
}
static void nibble(u64 v, char *o) { o[0] = HEX[(v >> 4) & 15]; o[1] = HEX[v & 15]; }
void report_main(volatile u64 *ctx) {
    u64 sctlr = ctx[0], tcr = ctx[1], ttbr0 = ctx[2], ttbr1 = ctx[3], mair = ctx[4];
    u64 vbar = ctx[5], cpacr = ctx[6], lr = ctx[7], sp = ctx[8], kind = ctx[9];
    u64 elr = ctx[10], esr = ctx[11], far = ctx[12], cnktctl = ctx[13];
    u64 code_len = (u64)(arm_code_end - arm_code);
    u64 h_args = hash_region((const u8 *)(0x40009000UL), 1152);
    u64 h_copy = hash_region(arm_window + CONST_BOOT_ARGS_OFF, 1152);
    u64 h_header = hash_region((const u8 *)(0x40000000UL), 64);
    u64 h_sysregs = hash_region((const u8 *)(0x4000a000UL), 16);
    u64 h_vectors = hash_region((const u8 *)(0x4000b000UL), 0x800);
    u64 h_tree = hash_region(arm_tree, TREE_LEN);
    u64 h_pool = hash_region((const u8 *)(0x40010000UL), 28 * 4096);
    u64 h_got = hash_region(arm_got, GOT_LEN);
    u64 h_empty = hash_region(arm_empty_table, 16);
    u64 h_arminit = hash_region(arm_init_block, 0xab4);
    u64 h_code = hash_region(arm_code, code_len);
    u64 h_start = hash_region((const u8 *)(0x40004000UL), START_LEN);
    u64 h_ttb = hash_region((const u8 *)(0x40008000UL), 16);
    u64 guards = 0;
    int gi;
    for (gi = 0; gi < GUARD_COUNT; ++gi) {
        if (*(volatile const u64 *)(GUARD_ADDR[gi]) == (u64)GUARD_MAGIC) {
            guards |= (u64)1 << gi;
        }
    }
    text("ARM-INIT-BEGIN\n");
    field("scenario", SCENARIO_ID);
    field("version", 1);
    field("length", 65536);
    field("kind", kind);
    field("ok", kind == 1 ? 1 : 0);
    field("sctlr", sctlr);
    field("tcr", tcr);
    field("ttbr0", ttbr0);
    field("ttbr1", ttbr1);
    field("mair", mair);
    field("vbar", vbar);
    field("cpacr", cpacr);
    field("sp", sp);
    field("lr", lr);
    field("cnktctl", cnktctl);
    field("elr", elr);
    field("esr", esr);
    field("far", far);
    field("guards", guards);
    field("args", h_args);
    field("copy", h_copy);
    field("header", h_header);
    field("sysregs", h_sysregs);
    field("vectors", h_vectors);
    field("tree", h_tree);
    field("pool", h_pool);
    field("got", h_got);
    field("empty", h_empty);
    field("arminit", h_arminit);
    field("code", h_code);
    field("start", h_start);
    field("ttb", h_ttb);
    text("DATA-BEGIN\n");
    {
        u32 row;
        for (row = 0; row < 1024; ++row) {
            const u8 *src = arm_window + (u64)row * 64;
            char b[16];
            u32 k = 0;
            for (k = 0; k < 8; ++k) {
                nibble(src[k * 8 + 0], b + 0); nibble(src[k * 8 + 1], b + 2);
                nibble(src[k * 8 + 2], b + 4); nibble(src[k * 8 + 3], b + 6);
                nibble(src[k * 8 + 4], b + 8); nibble(src[k * 8 + 5], b + 10);
                nibble(src[k * 8 + 6], b + 12); nibble(src[k * 8 + 7], b + 14);
                out16(b);
            }
            out1('\n');
        }
    }
    text("DATA-END\n");
    text("ARM-INIT-END\n");
    report_end();
}
'''


def prepare_constants():
    tree = clock_tree(read_blob('out/integration/mock.adt'), 'clock32')
    if len(tree) != 13760:
        raise ValueError('Unexpected clock32 tree size')
    text, entry, _, targets = relocate(read_blob('out/xnu-objects/start.o'), RAM,
                                       RAM + START, RAM + POOL_OFF, cold=True)
    if targets['_arm_init'] != RAM + A_OFF:
        raise ValueError('Unexpected arm_init address')
    tcr, _ = read_constants(read_blob('out/xnu-objects/registers.o'))
    return tree, text, entry, tcr


def case_args(tree, case):
    args = bytearray(platform_args(tree, identify=True))
    if case == 'arminitargs':
        args[BA_COMMAND_LINE:BA_COMMAND_LINE + 1024] = bytes(1024)
        cmd = b'cpus=4 wfe_events_sec=100000\0'
        args[BA_COMMAND_LINE:BA_COMMAND_LINE + len(cmd)] = cmd
    if case == 'arminittree':
        struct.pack_into('<Q', args, BA_DEVICE_TREE, F)
    return bytes(args)


def header_bytes():
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 0, 0, 0, 0) + bytes(32)


def entry_stub_bytes(start_entry):
    words = [0xd5034fdf, 0xd5384240, 0xf100101f, 0x54000061]
    imm = ARGS - (ENTRY + 0x10)
    words.append(0x10000000 | (((imm >> 2) & 0x7ffff) << 5) | ((imm & 3) << 29))
    delta = START + start_entry - (ENTRY + 0x14)
    if delta % 4:
        raise ValueError('Misaligned entry branch')
    words.append(0x14000000 | ((delta // 4) & 0x3ffffff))
    words += [0xd503207f, 0x17ffffff]
    return struct.pack('<8I', *words)


def vector_bytes():
    out = bytearray()
    for i in range(16):
        delta = TRAP - (VECTORS + i * 128)
        word = 0x14000000 | ((delta // 4) & 0x3ffffff)
        out += struct.pack('<I', word) + bytes(124)
    return bytes(out)


def harness_bytes():
    pinned = bytes.fromhex(STOP_TABLE_HEX + HARNESS_HEX)
    if len(pinned) != REPORT - STOP_TABLE:
        raise ValueError('Harness constant length mismatch')
    return pinned

def pe_config_mask(bootargs, debug_enabled, mach_assert=MACH_ASSERT,
                   development=DEVELOPMENT):
    mask = 0
    if bootargs.get('assertions', 1 if mach_assert else 0):
        mask |= KPE_CAN_HAS_ASSERTIONS
    stats = bootargs.get('statistics', 1 if development else 0)
    if stats:
        mask |= KPE_CAN_HAS_STATISTICS
    if debug_enabled:
        mask |= KPE_CAN_HAS_DIAGNOSTIC_API
    return mask


def cpu_slot_pair(slot_addr, virt_base, phys_base):
    value = phys_base + slot_addr - virt_base
    if value < 0 or value > M64:
        raise ValueError('CPU slot physical alias overflow')
    return value, slot_addr


def parse_boot_command(args):
    raw = args[BA_COMMAND_LINE:BA_COMMAND_LINE + 1024]
    text = raw.split(b'\0', 1)[0].decode('ascii')
    values = {}
    for token in text.split():
        if '=' not in token:
            continue
        key, _, value = token.partition('=')
        if key in ('cpus', 'cpumask', 'wfe_events_sec', 'assertions', 'statistics',
                   'cpu-factor'):
            try:
                values[key] = int(value, 0)
            except ValueError:
                continue
    return values


class Expectation:
    """Independent host model for one scenario (never reads generator results).

    Layout offsets, literal positions, GOT slots, window offsets and expected
    code/arm_init frame hashes come from the FIXED_* literal tables.  The model
    never calls align_up or any Layout placement or encoding method; linked
    images are checked by decoding their machine words back to targets.
    """

    def __init__(self, case, report_end=None):
        if case not in CASES:
            raise ValueError('Unknown scenario ' + case)
        self.case = case
        self.report_end = report_end
        self.report_section_end = None
        self.report_ranges = None
        self.report_data_start = None
        self._objs = {}
        self._walk_cache = {}
        self._got_cache = {}
        self._got_bytes_cache = {}
        self.func = dict(FIXED_FUNC)
        self.units = dict(FIXED_UNITS)
        self.literal = dict(FIXED_LITERALS)
        self.data_off = dict(FIXED_DATA)
        self.got_off = dict(FIXED_GOT)
        self.got_names = tuple(FIXED_GOT)
        self.code_end = FIXED_CODE_END
        self.window_end = FIXED_WINDOW_END
        self.spans = []
        self.raw_code = self.build_raw_code()
        self.raw_arminit = self.build_raw_arminit()
        self.vector_table = vector_bytes()
        self.tree = clock_tree(read_blob('out/integration/mock.adt'), 'clock32')
        if len(self.tree) != 13760:
            raise ValueError('Unexpected clock32 tree size')
        self.adt = read_adt(self.tree)
        self.args = case_args(self.tree, case)
        self.N = len(self.tree)
        self.D = struct.unpack_from('<Q', self.args, BA_DEVICE_TREE)[0]
        self.virt_base = struct.unpack_from('<Q', self.args, BA_VIRT_BASE)[0]
        self.phys_base = struct.unpack_from('<Q', self.args, BA_PHYS_BASE)[0]
        self.start_text, self.start_entry, _, targets = relocate(
            read_blob('out/xnu-objects/start.o'), RAM, RAM + START, RAM + POOL_OFF,
            cold=True)
        if targets['_arm_init'] != RAM + A_OFF:
            raise ValueError('Unexpected arm_init address')
        self.tcr_boot, _ = read_constants(read_blob('out/xnu-objects/registers.o'))
        self.ttb = helper(read_blob('out/xnu-objects/machine.o'))
        if len(self.ttb) != 16:
            raise ValueError('Unexpected TTBY helper')
        self.registers = {
            'sctlr': 0x3454593d, 'tcr': 0x22a51a251a,
            'ttbr0': RAM + POOL_OFF, 'ttbr1': RAM + POOL_OFF + PAGE,
            'mair': 0x0c0804ff00bb44ff, 'vbar': V + VECTORS, 'cpacr': 0x300000,
            'sp': V + S0, 'lr': 0, 'cnktctl': 0, 'elr': 0, 'esr': 0, 'far': 0,
        }
        self.kind = 1
        self.events = []
        self.boot_cpu_id = None
        self.table_index = None
        self.guards = GUARD_MASK
        self.initial_window = self.build_initial_window()
        self.win = bytearray(self.initial_window)
        self.run()
        self.win_bytes = bytes(self.win)
        self.window_labels = tuple((self.data_off[n], self.data_off[n] + w, n)
                                   for n, _, _, w, _, _ in W_SYMBOLS)

    # ---- fixed literal layout -------------------------------------------
    def module(self, obj):
        if obj not in self._objs:
            self._objs[obj] = parse_macho(read_blob('out/xnu-objects/%s.o' % obj))
        return self._objs[obj]

    def build_raw_code(self):
        """Place raw object units and literals at the pinned literal offsets."""
        size = FIXED_CODE_END - CODE
        if size <= 0 or FIXED_CODE_END > WINDOW:
            raise ValueError('Invalid fixed code bounds')
        img = bytearray(size)
        cursor = 0
        for obj, name in FUNCTIONS:
            key = (obj, name)
            if key not in FIXED_UNITS:
                raise ValueError('Missing fixed unit ' + str(key))
            pos = FIXED_UNITS[key] - CODE
            if pos < cursor or pos + 4 > size or (pos - cursor) % 4:
                raise ValueError('Fixed code layout overlap for ' + name)
            pad = pos - cursor
            img[cursor:pos] = struct.pack('<I', 0xd503201f) * (pad // 4)
            m = self.module(obj)
            if obj == 'strnlen':
                sec = m['sections'][0]
                if sec['sect'] != '__text' or sec['size'] != 0x124 or sec['offset'] == 0:
                    raise ValueError('Unexpected strnlen text layout')
                blob = m['data'][sec['offset']:sec['offset'] + 0x124]
                if len(blob) != 0x124:
                    raise ValueError('Unexpected strnlen text layout')
                for sym, off in (('_strnlen', 0x20), ('_strlen', 0xc0)):
                    _, _, got = find_symbol(m, sym)
                    if got != off:
                        raise ValueError('Unexpected ' + sym + ' offset')
                adr, = struct.unpack_from('<I', blob, 0xd0)
                if decode_adr(adr, 0xd0) != 0:
                    raise ValueError('_strlen ADR does not target the section head')
                if blob[:16] != bytes(range(16)):
                    raise ValueError('strnlen section head mask changed')
                extra_spans = [(0x20, 0xc0), (0xc0, 0x124)]
            else:
                start, end, sec = function_span(m, name)
                blob = m['data'][sec['offset'] + start:sec['offset'] + end]
                extra_spans = [(0, len(blob))]
            if pos + len(blob) > size:
                raise ValueError('Fixed code unit outside region: ' + name)
            img[pos:pos + len(blob)] = blob
            for a, b in extra_spans:
                self.spans.append((CODE + pos + a, CODE + pos + b))
            cursor = pos + len(blob)
        for (obj, sym), addr in sorted(FIXED_LITERALS.items(), key=lambda kv: kv[1]):
            pos = addr - CODE
            if pos < cursor or pos + 4 > size:
                raise ValueError('Fixed literal layout overlap for ' + sym)
            img[cursor:pos] = bytes(pos - cursor)
            m = self.module(obj)
            s_, sec, off = find_symbol(m, sym, kinds=(0xe,))
            if sec['sect'] == '__cstring':
                end = m['data'].index(b'\0', sec['offset'] + off)
                blob = m['data'][sec['offset'] + off:end + 1]
            elif sec['sect'] == '__literal16':
                blob = m['data'][sec['offset'] + off:sec['offset'] + off + 16]
            else:
                raise ValueError('Unsupported literal section for ' + sym)
            if pos + len(blob) > size:
                raise ValueError('Fixed literal outside region for ' + sym)
            img[pos:pos + len(blob)] = blob
            cursor = pos + len(blob)
        if cursor != size:
            raise ValueError('Fixed code layout tail mismatch')
        return bytes(img)

    def build_raw_arminit(self):
        m = self.module('arm_init')
        _, sec, base = find_symbol(m, '_arm_init')
        text = sec['offset']
        out = bytearray(b'\x00' * A_SIZE)
        cover = bytearray(A_SIZE)
        previous = 0
        for a, b in A_RANGES:
            if not (previous <= a < b <= A_SIZE) or a % 4 or b % 4:
                raise ValueError('Invalid arm_init ranges')
            previous = b
            out[a:b] = m['data'][text + base + a:text + base + b]
            cover[a:b] = b'\x01' * (b - a)
        for i in range(0, A_SIZE, 4):
            if not any(cover[i:i + 4]):
                struct.pack_into('<I', out, i, 0xd4200000)
        return bytes(out)

    def raw_symbol(self, obj, name, sect, width):
        m = self.module(obj)
        _, sec, off = find_symbol(m, name)
        if sec['sect'] != sect or off + width > sec['size']:
            raise ValueError('Data symbol mismatch: ' + name)
        if sec['offset'] == 0:
            return bytes(width)
        raw = m['data'][sec['offset'] + off:sec['offset'] + off + width]
        if len(raw) != width:
            raise ValueError('Section short for ' + name)
        return raw

    def target_off(self, obj, sym, addend):
        """Expected RAM-relative target from fixed tables and pinned constants."""
        if sym in STOPS:
            base = STOP_TABLE + 8 * (STOPS[sym] - 1)
        elif sym in SYNTHETIC:
            base = SYNTHETIC[sym]
        elif sym in TEST_ADDR:
            base = TEST_ADDR[sym]
        elif sym in self.func:
            base = self.func[sym]
        elif ALIASES.get(sym) in self.func:
            base = self.func[ALIASES[sym]]
        elif sym in self.data_off:
            base = WINDOW + self.data_off[sym]
        elif (obj, sym) in self.literal:
            base = self.literal[(obj, sym)]
        else:
            raise ValueError('Unknown target ' + sym)
        value = base + addend
        if value < 0 or value > M64:
            raise ValueError('Relocation target overflow')
        return value

    def got_values(self, case):
        if case in self._got_cache:
            return self._got_cache[case]
        if case not in CASES:
            raise ValueError('Unknown scenario ' + case)
        values = {}
        for name in self.got_names:
            if name in SYNTHETIC:
                values[name] = (V + SYNTHETIC[name]) & M64
            elif name in TEST_ADDR:
                values[name] = (V + TEST_ADDR[name]) & M64
            elif name in self.data_off:
                values[name] = (V + WINDOW + self.data_off[name]) & M64
            else:
                raise ValueError('Unknown GOT target ' + name)
        if case == 'arminitmap':
            values['_CpuDataEntries'] = F
        self._got_cache[case] = values
        return values

    def got_bytes(self, case):
        if case not in self._got_bytes_cache:
            values = self.got_values(case)
            self._got_bytes_cache[case] = b''.join(
                struct.pack('<Q', values[name]) for name in self.got_names)
        return self._got_bytes_cache[case]

    def build_initial_window(self):
        win = bytearray([0xa5] * WINDOW_SIZE)
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            if source == 'obj':
                base = self.data_off[name]
                win[base:base + width] = self.raw_symbol(obj, name, sect, width)
        for (obj, name), specs in DATA_RELOC_CONTRACT.items():
            base = self.data_off[name]
            for rel, kind, target, declared in specs:
                word = int.from_bytes(win[base + rel:base + rel + 8], 'little')
                target_addr = V + WINDOW + self.data_off[target]
                value = word + target_addr
                if value > M64:
                    raise ValueError('Data pointer overflow')
                struct.pack_into('<Q', win, base + rel, value)
        return bytes(win)

    def expected_low_image(self):
        if CODE + len(self.raw_code) != FIXED_CODE_END:
            raise ValueError('Fixed code length mismatch')
        if self.window_end > BUF or self.window_end != FIXED_WINDOW_END:
            raise ValueError('Fixed window length mismatch')
        img = bytearray(STOP_TABLE)
        def put(off, blob):
            if off < 0 or off + len(blob) > len(img):
                raise ValueError('Expected region exceeds low image')
            img[off:off + len(blob)] = blob
        put(HEADER, header_bytes())
        put(ENTRY, entry_stub_bytes(self.start_entry))
        put(START, self.start_text)
        put(TTB, self.ttb)
        put(ARGS, self.args)
        put(SYSREGS, struct.pack('<QQ', self.tcr_boot, 0))
        put(VECTORS, self.vector_table)
        put(TREE, self.tree)
        for off in GUARD_OFFSETS:
            put(off, struct.pack('<Q', GUARD_MAGIC))
        put(A_OFF, self.raw_arminit)
        put(CODE, self.raw_code)
        put(WINDOW, self.initial_window)
        put(GOT, self.got_bytes(self.case))
        return bytes(img)

    # ---- window model ----------------------------------------------------
    def _base(self, name):
        return self.data_off[name]

    def w8(self, name, off, value):
        self.win[self._base(name) + off] = value & 0xff

    def w16(self, name, off, value):
        struct.pack_into('<H', self.win, self._base(name) + off, value & 0xffff)

    def w32(self, name, off, value):
        struct.pack_into('<I', self.win, self._base(name) + off, value & 0xffffffff)

    def w64(self, name, off, value):
        struct.pack_into('<Q', self.win, self._base(name) + off, value & M64)

    def wbytes(self, name, off, data):
        base = self._base(name) + off
        self.win[base:base + len(data)] = data

    def wclear(self, name, length):
        base = self._base(name)
        self.win[base:base + length] = bytes(length)

    def addr(self, name):
        return V + WINDOW + self.data_off[name]

    def r32(self, name, off):
        return struct.unpack_from('<I', self.win, self._base(name) + off)[0]

    def func_addr(self, name):
        if name == '_arm_init':
            return V + A_OFF
        return V + self.func[name]

    def bl_sites(self, obj, name, ranges=None):
        m = self.module(obj)
        text_off = m['sections'][0]['offset']
        if name == '_start_all':
            start, end, base = 0, m['sections'][0]['size'], 0
        elif ranges is None:
            start, end, _ = function_span(m, name)
            base = start
        else:
            _, _, base = find_symbol(m, '_arm_init')
            start, end = base + ranges[0][0], base + ranges[-1][1]
        out = {}
        relocated = set()
        for off, kind, extern, width, pcrel, low in m['relocs'][1]:
            if kind != BRANCH26:
                continue
            if ranges is not None and not any(base + a <= off < base + b for a, b in ranges):
                continue
            if ranges is None and not start <= off < end:
                continue
            insn, = struct.unpack_from('<I', m['data'], text_off + off)
            if (insn & 0x7c000000) != 0x14000000:
                raise ValueError('Unexpected branch opcode')
            relocated.add(off)
            target = m['syms'][low]['name']
            out.setdefault(target, []).append((off - base, bool(insn & 0x80000000)))
        if name != '_start_all':
            for off in range(start, end, 4):
                if off in relocated:
                    continue
                insn, = struct.unpack_from('<I', m['data'], text_off + off)
                if (insn & 0x7c000000) != 0x14000000:
                    continue
                imm = insn & 0x3ffffff
                if imm & (1 << 25):
                    imm -= 1 << 26
                target_off = off + imm * 4
                if target_off == start and insn & 0x80000000:
                    out.setdefault(name, []).append((off - base, True))
                elif not start <= target_off < end:
                    raise ValueError('Unrelocated branch leaves unit in ' + name)
        for target in out:
            out[target].sort()
        return out

    def bl_ret(self, obj, name, target, index=0, ranges=None):
        sites = self.bl_sites(obj, name, ranges)[target]
        offset, is_bl = sites[index]
        if not is_bl:
            raise ValueError('Expected BL for ' + target)
        return offset + 4

    def stop_addr(self, symbol):
        return V + STOP_TABLE + 8 * (STOPS[symbol] - 1)

    def stack_frame(self, obj, name):
        m = self.module(obj)
        _, _, start = find_symbol(m, name)
        text_off = m['sections'][0]['offset']
        insn, = struct.unpack_from('<I', m['data'], text_off + start)
        if (insn & 0xff8003ff) != 0xd10003ff:
            raise ValueError('Unexpected stack prologue for ' + name)
        return (insn >> 10) & 0xfff

    def first_tree_load(self, obj, name):
        m = self.module(obj)
        start, end, sec = function_span(m, name)
        text_off = sec['offset']
        relocated = {off for off, kind, extern, width, pcrel, low in m['relocs'][1]
                     if start <= off < end and kind != -1}
        for off in range(start, end, 4):
            if off in relocated:
                continue
            insn, = struct.unpack_from('<I', m['data'], text_off + off)
            if (insn & 0xffc00000) in (0x39400000, 0xb9400000, 0xf9400000):
                return off - start
        raise ValueError('No tree load in ' + name)

    def boot_args(self):
        return parse_boot_command(self.args)

    def run(self):
        self.w64('_vm_kernel_slide', 0, (V - LINK) & M64)
        self.wbytes('_const_boot_args', 0, self.args)
        self.w64('_BootArgs', 0, self.addr('_const_boot_args'))
        self.w8('_static_kernelcache', 0, 0)
        self.cpu_data_init()
        self.pe_init_platform()
        if self.case == 'arminittree':
            self.registers['sp'] = self.tree_sp()
            self.registers['lr'] = self.func_addr('_pe_arm_get_soc_base_phys') + 0x24
            self.registers['elr'] = (self.func_addr('_find_entry') +
                                     self.first_tree_load('dt_reader', '_find_entry'))
            self.registers['esr'] = (0x25 << 26) | (1 << 25) | 6
            self.registers['far'] = F
            self.w64('_startingP', 0, self.D)
            self.kind = 8
            self.build_events()
            return
        self.identify()
        self.after_pe(self.D)
        if self.case == 'arminitreloc':
            self.apply_wfe()
            self.registers['lr'] = V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_panic',
                                                           ranges=A_RANGES)
            self.registers['cnktctl'] = self.cnktctl
            self.kind = 2
            self.w64('_startingP', 0, self.starting_final)
            self.build_events()
            return
        self.apply_wfe()
        self.registers['cnktctl'] = self.cnktctl
        self.w64('_startingP', 0, self.starting_final)
        self.page_shift()
        self.topology()
        self.cpu_slots(self.case != 'arminitmap')
        self.registers['sp'] = V + S0
        if self.case == 'arminitmap':
            self.registers['lr'] = (V + A_OFF + self.bl_ret(
                'arm_init', '_arm_init', '_ml_get_max_cpu_number', ranges=A_RANGES))
            self.registers['elr'] = (V + A_OFF + self.bl_sites(
                'arm_init', '_arm_init', A_RANGES)['_thread_bootstrap'][0][0] - 4)
            self.registers['esr'] = (0x25 << 26) | (1 << 25) | (1 << 6) | 6
            self.registers['far'] = F
            self.kind = 8
        else:
            self.registers['lr'] = (V + A_OFF + self.bl_ret(
                'arm_init', '_arm_init', '_thread_bootstrap', ranges=A_RANGES))
            self.kind = 1
        self.build_events()

    def tree_sp(self):
        total = (self.stack_frame('arm_init', '_arm_init') +
                 self.stack_frame('pe', '_PE_init_platform') +
                 self.stack_frame('pe_identify_machine', '_pe_identify_machine') +
                 self.stack_frame('pe_identify_machine', '_pe_arm_get_soc_base_phys') +
                 self.stack_frame('dt_reader', '_find_entry'))
        return V + INT_STACK - total

    def cpu_data_init(self):
        self.w64('_percpu_slot_cpu_data', 0x100, M64)
        self.w64('_percpu_slot_cpu_data', 0x150, self.addr('_RTClockData'))
        self.w32('_percpu_slot_cpu_data', 0x40, 0x80000000)
        self.w32('_percpu_slot_cpu_data', 0x1cc, 0x50535553)
        self.w32('_percpu_slot_cpu_data', 0x280, 0xffffffff)

    def pe_init_platform(self):
        args = self.args
        D, N = self.D, self.N
        self.w32('_page_protection_type', 0, 0)
        self.w32('_PE_state', 0, 1)
        depth = struct.unpack_from('<Q', args, VIDEO_DEPTH)[0]
        self.w64('_PE_state', 0x8, struct.unpack_from('<Q', args, VIDEO_BASE_ADDR)[0])
        self.w64('_PE_state', 0x10, struct.unpack_from('<Q', args, VIDEO_ROW_BYTES)[0])
        self.w64('_PE_state', 0x18, struct.unpack_from('<Q', args, VIDEO_WIDTH)[0])
        self.w64('_PE_state', 0x20, struct.unpack_from('<Q', args, VIDEO_HEIGHT)[0])
        self.w64('_PE_state', 0x28, (depth >> BOOT_VIDEO_DEPTH_SHIFT) & BOOT_VIDEO_DEPTH_MASK)
        self.w64('_PE_state', 0x30, struct.unpack_from('<Q', args, VIDEO_DISPLAY)[0])
        pixel = b'BBBBBBBBGGGGGGGGRRRRRRRR\0'
        self.wbytes('_PE_state', 0x38, pixel)
        rotate = (((depth >> BOOT_VIDEO_ROTATE_SHIFT) & BOOT_VIDEO_DEPTH_MASK) +
                  ((depth >> BOOT_VIDEO_BOOT_ROTATE_SHIFT) & BOOT_VIDEO_DEPTH_MASK)) % 4
        scale = ((depth >> BOOT_VIDEO_SCALE_SHIFT) & BOOT_VIDEO_DEPTH_MASK) + 1
        self.w8('_PE_state', 0x88, rotate)
        self.w8('_PE_state', 0x89, scale)
        self.w64('_PE_state', 0xa0, self.addr('_const_boot_args'))
        self.w64('_PE_state', 0x98, D)
        self.w64('_PE_state', 0xa8, N)
        self.w64('_DTRootNode', 0, D)
        self.w64('_DTSize', 0, N)
        self.w64('_DTEnd', 0, (D + N) & M64)
        self.w32('_DTInitialized', 0, 1)

    def identify(self):
        adt = self.adt
        root = adt['/device-tree']
        _, starting, found = self.find_walk('name', b'arm-io\0')
        if not found:
            raise ValueError('arm-io missing from ADT')
        self.starting_armio = starting
        self.find_walk('name', b'device-tree\0')
        device_type = adt['/device-tree/arm-io']['device_type']
        buf = device_type[:31] + b'\0' if len(device_type) >= 31 else \
            device_type + b'\0' * (32 - len(device_type))
        self.wbytes('_gPESoCDeviceTypeBuffer', 0, buf[:32])
        self.w64('_gPESoCDeviceType', 0, self.addr('_gPESoCDeviceTypeBuffer'))
        ranges = adt['/device-tree/arm-io']['ranges']
        values = struct.unpack('<%dQ' % (len(ranges) // 8), ranges)
        self.w64('_gPESoCBasePhys', 0, values[1])
        self.wclear('_gPEClockFrequencyInfo', 0xc8)
        clocks = {}
        for path, props in adt.items():
            if path.startswith('/device-tree/cpus/') and props.get('state') == b'running\0':
                for key in ('timebase-frequency', 'bus-frequency', 'clock-frequency',
                            'memory-frequency', 'peripheral-frequency', 'fixed-frequency'):
                    raw = props.get(key)
                    if raw is not None and len(raw) in (4, 8):
                        clocks[key] = int.from_bytes(raw, 'little')
        T = clocks['timebase-frequency']
        B = clocks.get('bus-frequency', 0)
        H = clocks.get('clock-frequency', 0)
        c = '_gPEClockFrequencyInfo'
        self.w64(c, 0x48, T)
        self.w64(c, 0x10, T)
        self.w64(c, 0x60, B)
        self.w64(c, 0x68, B)
        self.w64(c, 0x70, B)
        self.w64(c, 0x0, B if B < (1 << 32) else 0xffffffff)
        self.w64(c, 0x78, H)
        self.w64(c, 0x80, H)
        self.w64(c, 0x88, H)
        self.w64(c, 0x8, H if H < (1 << 32) else 0xffffffff)
        self.w64(c, 0x18, B)
        self.w64(c, 0x20, 1)
        self.w64(c, 0x28, (2 * H) // B)
        self.w64(c, 0x30, 2)
        self.w64(c, 0x38, 1)
        self.w64(c, 0x40, B // T)
        for prop, name, limit in (('target-type', '_gTargetTypeBuffer', 16),
                                  ('model', '_gModelTypeBuffer', 32)):
            raw = root[prop]
            size = min(len(raw), limit)
            self.wbytes(name, 0, raw[:size])
            self.w8(name, size - 1, 0)
        bootargs = self.boot_args()
        debug_enabled = self.r32('_debug_enabled', 0) if '_debug_enabled' in self.data_off else 0
        self.config_mask = pe_config_mask(bootargs, debug_enabled)
        self.w64('_gPEKernelConfigurationBitmask', 0, self.config_mask)
        if 'cpu-factor' in bootargs:
            self.w32('_debug_cpu_performance_degradation_factor', 0, bootargs['cpu-factor'])
        elif 'target-is-fpga' in root:
            self.w32('_debug_cpu_performance_degradation_factor', 0, 10)

    def find_walk(self, prop, value):
        key = (prop, value)
        if key in self._walk_cache:
            return self._walk_cache[key]
        tree = self.tree
        state = {'off': 0, 'events': []}
        name = prop.encode()
        def rec():
            state['events'].append('f')
            pos = state['off']
            if pos < 0 or pos + 8 > len(tree):
                raise ValueError('Tree walk left the blob')
            nprops, nchildren = struct.unpack_from('<II', tree, pos)
            p = pos + 8
            for _ in range(nprops):
                raw, length = struct.unpack_from('<32sI', tree, p)
                keyb = raw.partition(b'\0')[0]
                vstart = p + 36
                done = vstart + ((length + 3) & ~3)
                if done > len(tree):
                    raise ValueError('Tree property outside blob')
                if keyb == name and (value is None or tree[vstart:vstart + length] == value):
                    state['off'] = done
                    return True
                p = done
            state['off'] = p
            for _ in range(nchildren):
                ok = rec()
                state['events'].append('r')
                if ok:
                    return True
            return False
        found = rec()
        result = (state['events'], state['off'], found)
        self._walk_cache[key] = result
        return result

    def after_pe(self, D):
        true_find_events, armio_state, found = self.find_walk('name', b'arm-io\0')
        _, root_state, root_found = self.find_walk('name', b'device-tree\0')
        if not found or not root_found:
            raise ValueError('Unexpected ADT')
        self.find_events = true_find_events
        self.armio_state = armio_state
        self.root_state = root_state
        self.starting_final = D + root_state

    def apply_wfe(self):
        bootargs = self.boot_args()
        events = bootargs.get('wfe_events_sec', 1000000)
        if events <= 0:
            events = 1
        elif events > 1000000:
            events = 1000000
        timebase = struct.unpack_from('<Q', self.win,
                                      self._base('_gPEClockFrequencyInfo') + 0x48)[0]
        ticks = timebase // events
        bit = ticks.bit_length() - 1
        if ticks & ((1 << bit) - 1):
            bit += 1
        if bit != 0:
            bit -= 1
        self.eventi = bit
        self.w32('_arm64_eventi', 0, bit)
        self.cnktctl = (bit << 4) | 0xf

    def page_shift(self):
        self.w32('_page_shift_user32', 0, 12)
        self.w32('_PAGE_SHIFT_CONST', 0, 12)

    def topology(self):
        adt = self.adt
        bootargs = self.boot_args()
        cpus_arg = bootargs.get('cpus', 8)
        cpumask = bootargs.get('cpumask', M64)
        cpus_present = 'cpus' in bootargs
        cpumask_present = 'cpumask' in bootargs
        if cpus_present and cpumask_present:
            self.w32('_cpu_config_correct', 0, 0)
        children = [path for path in adt if path.startswith('/device-tree/cpus/')
                    and path.count('/') == 3]
        cpu_array = bytearray(0x3c0)
        cluster_array = bytearray(0x90)
        num = 0
        max_id = 0
        clusters = 0
        max_cluster = 0
        max_die = 0
        boot_cpu = None
        boot_cluster = None
        cluster_types = 0
        type_cpus = [0, 0, 0]
        type_clusters = [0, 0, 0]
        phys_to_logical = [-1, -1]
        for path in children:
            props = adt[path]
            is_boot = (props.get('state', b'') == b'running\0')
            enabled = bool(cpumask & 1)
            cpumask >>= 1
            if is_boot and not enabled:
                self.w32('_cpu_config_correct', 0, 0)
            if not is_boot and not enabled:
                continue
            if num >= cpus_arg - 1 and boot_cpu is None and not is_boot:
                continue
            if num >= cpus_arg:
                break
            cpu_id = num
            num += 1
            max_id = max(max_id, cpu_id)
            reg = props.get('reg')
            phys_id = int.from_bytes(reg, 'little') if reg else 0
            ctype_prop = props.get('cluster-type')
            ctype_char = ctype_prop[0] if ctype_prop else 0
            ctype = 1 if ctype_char == ord('E') else 2 if ctype_char == ord('P') else 0
            type_cpus[ctype] += 1
            phys_cluster = 0 if ctype != 2 else 1
            cluster_id = clusters if phys_to_logical[phys_cluster] == -1 else \
                phys_to_logical[phys_cluster]
            cbase = cluster_id * 0x48
            cluster_num = struct.unpack_from('<I', cluster_array, cbase + 8)[0]
            if cluster_num == 0:
                clusters += 1
                max_cluster = max(max_cluster, cluster_id)
                cluster_types |= 1 << ctype
                struct.pack_into('<I', cluster_array, cbase + 0, cluster_id)
                struct.pack_into('<I', cluster_array, cbase + 4, ctype)
                struct.pack_into('<I', cluster_array, cbase + 0xc, cpu_id)
                phys_to_logical[phys_cluster] = cluster_id
                type_clusters[ctype] += 1
            die_default = (phys_id >> 8) & 0xff
            core_default = phys_id & 0xff
            die_cluster = self.readprop(props, 'die-cluster-id', die_default)
            cluster_core = self.readprop(props, 'cluster-core-id', core_default)
            cbase_cpu = cpu_id * 0x78
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x0, cpu_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x4, phys_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x8, cluster_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x10, ctype)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x70, die_cluster)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x74, cluster_core)
            num_cluster = struct.unpack_from('<I', cluster_array, cbase + 8)[0]
            struct.pack_into('<I', cluster_array, cbase + 8, num_cluster + 1)
            mask = struct.unpack_from('<Q', cluster_array, cbase + 0x10)[0]
            struct.pack_into('<Q', cluster_array, cbase + 0x10, mask | (1 << cpu_id))
            if is_boot:
                boot_cpu = cpu_id
                boot_cluster = cluster_id
        if boot_cpu is None:
            raise ValueError('No boot CPU')
        self.boot_cpu_id = boot_cpu
        self.wbytes('_topology_cpu_array', 0, cpu_array)
        self.wbytes('_topology_cluster_array', 0, cluster_array)
        info = '_topology_info'
        self.w32(info, 0x4, num)
        self.w32(info, 0x8, max_id)
        self.w32(info, 0xc, clusters)
        self.w32(info, 0x10, max_cluster)
        self.w32(info, 0x14, max_die)
        self.w64(info, 0x18, self.addr('_topology_cpu_array'))
        self.w64(info, 0x20, self.addr('_topology_cluster_array'))
        self.w64(info, 0x28, self.addr('_topology_cpu_array') + boot_cpu * 0x78)
        self.w64(info, 0x30, self.addr('_topology_cluster_array') + boot_cluster * 0x48)
        self.w32(info, 0x38, 0)
        self.w32(info, 0x3c, cluster_types)
        for i in range(3):
            self.w32(info, 0x40 + 4 * i, type_cpus[i])
            self.w32(info, 0x4c + 4 * i, type_clusters[i])
        self.w64('_cluster_offsets', 0, 0)
        self.w64('_cluster_offsets', 8, M64)

    @staticmethod
    def readprop(props, key, default):
        raw = props.get(key)
        if raw is None:
            return default
        size = len(raw)
        if size not in (1, 2, 4, 8):
            raise ValueError('Bad property size')
        return int.from_bytes(raw, 'little')

    def cpu_slots(self, write_table=True):
        cpu = self.boot_cpu_id
        self.w32('_master_cpu', 0, cpu)
        slot = '_percpu_slot_cpu_data'
        self.w64(slot, 0x18, V + INT_STACK)
        self.w64(slot, 0x10, V + INT_STACK)
        self.w16(slot, 0x0, cpu)
        self.w64(slot, 0x20, V + EXCEP_STACK)
        self.table_index = cpu
        if not write_table:
            return
        if not 0 <= cpu < 8:
            raise ValueError('CPU slot index outside table')
        C = self.addr(slot)
        phys, virt = cpu_slot_pair(C, self.virt_base, self.phys_base)
        self.w64('_CpuDataEntries', cpu * 16, phys)
        self.w64('_CpuDataEntries', cpu * 16 + 8, virt)

    @staticmethod
    def hash_bytes(data):
        h = 0
        for b in data:
            h = (h * 33 + b) & M64
        return h

    def hashes(self):
        if getattr(self, '_hash_cache', None) is not None:
            return self._hash_cache
        pool, _ = expected_tables(RAM, SIZE, RAM + POOL_OFF, virt=V)
        self._hash_cache = {
            'args': self.hash_bytes(self.args),
            'copy': self.hash_bytes(bytes(self.win[
                self._base('_const_boot_args'):self._base('_const_boot_args') + 1152])),
            'header': self.hash_bytes(header_bytes()),
            'sysregs': self.hash_bytes(struct.pack('<QQ', self.tcr_boot, 0)),
            'vectors': self.hash_bytes(self.vector_table),
            'tree': self.hash_bytes(self.tree),
            'pool': self.hash_bytes(bytes(pool)),
            'got': self.hash_bytes(self.got_bytes(self.case)),
            'empty': self.hash_bytes(bytes(16)),
            'arminit': HASH_LITERALS['arminit'][
                'arminitreloc' if self.case == 'arminitreloc' else 'base'],
            'code': HASH_LITERALS['code'],
            'start': self.hash_bytes(self.start_text),
            'ttb': self.hash_bytes(self.ttb),
        }
        return self._hash_cache

    # ---- observations ----------------------------------------------------
    def observation_points(self):
        points = {}
        start = self.module('start')
        _, _, first = find_symbol(start, '_start_first_cpu')
        _, _, common = find_symbol(start, 'common_start')
        def low(offset, label):
            points[RAM + offset] = label
        low(START + self.start_entry, 'low:__start')
        low(START + first, 'low:start_first_cpu')
        low(START + common, 'low:common_start')
        low(TTB, 'low:set_mmu_ttb')
        text_off = start['sections'][0]['offset']
        for off, kind, extern, width, pcrel, lowidx in start['relocs'][1]:
            if kind == BRANCH26 and off >= self.start_entry:
                insn, = struct.unpack_from('<I', start['data'], text_off + off)
                if insn & 0x80000000:
                    sym = start['syms'][lowidx]['name']
                    points[RAM + START + off + 4] = 'low:ret:' + sym
        def high(offset, label):
            points[V + offset] = label
        high(A_OFF, 'A:entry')
        for target, sites in self.bl_sites('arm_init', '_arm_init', A_RANGES).items():
            for rel, is_bl in sites:
                if is_bl:
                    high(A_OFF + rel + 4, 'A:ret:' + target)
        P = self.func['_PE_init_platform']
        high(P, 'P:entry')
        for target, sites in self.bl_sites('pe', '_PE_init_platform').items():
            for rel, is_bl in sites:
                if is_bl:
                    high(P + rel + 4, 'P:ret:' + target)
        for name, label in (('_pe_identify_machine', 'I:entry'),
                            ('_pe_arm_get_soc_base_phys', 'So:entry'),
                            ('_SecureDTFindEntry', 'T:entry'),
                            ('_find_entry', 'f:entry'),
                            ('_memcpy', 'C:copy')):
            high(self.func[name], label)
        ret_find = self.bl_ret('dt_reader', '_find_entry', '_find_entry')
        high(self.func['_find_entry'] + ret_find, 'f:ret')
        ret_so = self.bl_ret('pe_identify_machine', '_pe_arm_get_soc_base_phys',
                             '_SecureDTFindEntry')
        high(self.func['_pe_arm_get_soc_base_phys'] + ret_so, 'So:ret_find')
        ret_i = self.bl_ret('pe_identify_machine', '_pe_identify_machine',
                            '_pe_arm_get_soc_base_phys')
        high(self.func['_pe_identify_machine'] + ret_i, 'I:ret_so')
        for symbol in STOPS:
            high(STOP_TABLE + 8 * (STOPS[symbol] - 1), 'stop:' + symbol)
        high(VECTORS, 'vector')
        points[RAM + REPORT_END] = 'report_end'
        return points

    def tb_ranges(self):
        """Executable TB ranges for the one-way trace phase order.

        Phases in order: low entry chain, high execution after A entry, stop
        point or vector, capture, low report program, end stub.  Report code
        ranges come from the final ELF function symbols, so the read-only data
        part of .report is never executable.  Capture covers the high-alias
        stop/trap stubs and the identity-mapped hand-off to the low report.
        """
        if self.report_ranges is None or self.report_end is None:
            raise ValueError('Report code layout is not bound')
        if self.report_ranges[-1][1] != self.report_end - RAM:
            raise ValueError('Report code end differs from the bound ranges')
        entry = ((ENTRY, ENTRY + ENTRY_SIZE), (START, START + len(self.start_text)),
                 (TTB, TTB + 16))
        high = list(self.spans)
        high.extend((A_OFF + a, A_OFF + b) for a, b in A_RANGES)
        stop = tuple((STOP_TABLE + 8 * k, STOP_TABLE + 8 * k + 8)
                     for k in range(STOP_COUNT))
        stop += ((VECTORS, VECTORS + 4),)
        capture_high = ((TRAP, TRAP + 0x1c), (STOP_ENTRY, IDENTITY))
        capture_low = ((IDENTITY, IDENTITY_END),)
        end = ((REPORT_END, REPORT_END + 8),)
        return (
            ('entry', (('low', tuple(entry)),)),
            ('high', (('high', tuple(high)),)),
            ('stop', (('high', stop),)),
            ('capture', (('high', capture_high), ('low', capture_low))),
            ('report', (('low', tuple(self.report_ranges)),)),
            ('end', (('low', end),)),
        )

    def build_events(self):
        P = self.func['_PE_init_platform']
        I = self.func['_pe_identify_machine']
        So = self.func['_pe_arm_get_soc_base_phys']
        f_addr = self.func['_find_entry']
        r_addr = f_addr + self.bl_ret('dt_reader', '_find_entry', '_find_entry')
        copy = self.func['_memcpy']
        start = self.module('start')
        _, _, first = find_symbol(start, '_start_first_cpu')
        _, _, common = find_symbol(start, 'common_start')
        E = []
        add = E.append
        add(RAM + START + self.start_entry)
        add(RAM + START + first)
        add(RAM + START + common)
        add(RAM + TTB)
        add(RAM + START + self.bl_ret('start', '_start_all', '_set_mmu_ttb'))
        add(V + A_OFF)
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_arm_set_kernel_tbi',
                                    ranges=A_RANGES))
        add(V + copy)
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_memcpy', ranges=A_RANGES))
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_cpu_data_init',
                                    ranges=A_RANGES))
        add(V + P)
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_ml_page_protection_type'))
        add(V + copy)
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_strlcpy'))
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_SecureDTInit'))
        add(V + I)
        add(V + So)
        add(V + self.func['_SecureDTFindEntry'])
        add(V + f_addr)
        if self.case == 'arminittree':
            add(V + VECTORS)
            add(RAM + REPORT_END)
            self.events = E
            return
        for step in self.find_events[1:]:
            add(V + f_addr if step == 'f' else V + r_addr)
        add(V + So + self.bl_ret('pe_identify_machine', '_pe_arm_get_soc_base_phys',
                                 '_SecureDTFindEntry'))
        add(V + copy)
        add(V + I + self.bl_ret('pe_identify_machine', '_pe_identify_machine',
                                '_pe_arm_get_soc_base_phys'))
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_pe_identify_machine'))
        root = self.adt['/device-tree']
        bl = self.bl_sites('pe', '_PE_init_platform')
        find_sites = bl['_SecureDTFindEntry']
        getp_sites = bl['_SecureDTGetProperty']
        move_sites = bl['_memmove']
        find_index = 0
        getp_index = 0
        move_index = 0
        for prop in ('target-type', 'model'):
            add(V + self.func['_SecureDTFindEntry'])
            add(V + f_addr)
            add(V + P + find_sites[find_index][0] + 4)
            find_index += 1
            add(V + P + getp_sites[getp_index][0] + 4)
            getp_index += 1
            if prop in root:
                add(V + copy)
                add(V + P + move_sites[move_index][0] + 4)
                move_index += 1
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_SecureDTLookupEntry'))
        chosen = self.adt['/device-tree/chosen']
        checks = (('debug-enabled', 0x230), ('firmware-version', 0x284),
                  ('system-firmware-version', 0x2d8), ('unique-chip-id', 0x320),
                  ('dram-vendor-id', 0x368))
        candidates = {P + rel + 4 for _, sites in bl.items() for rel, is_bl in sites if is_bl}
        for prop, merge in checks:
            add(V + P + getp_sites[getp_index][0] + 4)
            getp_index += 1
            if prop in chosen:
                add(V + copy)
                add(V + P + move_sites[move_index][0] + 4)
                move_index += 1
            elif P + merge in candidates:
                add(V + P + merge)
        add(V + P + self.bl_ret('pe', '_PE_init_platform', '_pe_init_debug'))
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_PE_init_platform',
                                    ranges=A_RANGES))
        for target in ('_configure_timer_apple_regs', '_wfe_timeout_configure',
                       '_wfe_timeout_init', '_configure_misc_apple_boot_args',
                       '_configure_misc_apple_regs', '_SecureDTLookupEntry'):
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', target, ranges=A_RANGES))
        if self.case == 'arminitreloc':
            add(self.stop_addr('_panic'))
            add(RAM + REPORT_END)
            self.events = E
            return
        for target in ('_SecureDTGetProperty', '_platform_stall_panic_or_spin',
                       '_ml_parse_cpu_topology', '_ml_get_boot_cpu_number',
                       '_ml_get_max_cpu_number'):
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', target, ranges=A_RANGES))
        if self.case == 'arminitmap':
            add(V + VECTORS)
            add(RAM + REPORT_END)
        else:
            add(self.stop_addr('_thread_bootstrap'))
            add(RAM + REPORT_END)
        self.events = E

    # ---- frame helpers ---------------------------------------------------
    def field_value(self, name):
        if name == 'scenario':
            return SCENARIO[self.case]
        if name == 'version':
            return LAYOUT_VERSION
        if name == 'length':
            return WINDOW_SIZE
        if name == 'kind':
            return self.kind
        if name == 'ok':
            return 1 if self.kind == 1 else 0
        if name == 'guards':
            return self.guards
        if name in self.registers:
            return self.registers[name]
        raise KeyError(name)

    def expected_frame(self):
        hashes = self.hashes()
        lines = ['ARM-INIT-BEGIN']
        for name in FRAME_ORDER:
            lines.append(f'{name}={self.field_value(name):016x}')
        for name in HASH_LABELS:
            lines.append(f'{name}={hashes[name]:016x}')
        lines.append('DATA-BEGIN')
        for row in range(1024):
            lines.append(self.win_bytes[row * 64:(row + 1) * 64].hex())
        lines.append('DATA-END')
        lines.append('ARM-INIT-END')
        return '\n'.join(lines) + '\n'

    # ---- reverse decoding of the linked ELF ------------------------------
    def unit_base(self, key):
        obj, name = key
        if obj == 'arm_init':
            return A_OFF
        if obj == 'strnlen':
            return FIXED_UNITS[('strnlen', '_strlen')]
        return self.func[name]

    def site_expectations(self):
        sites = {}
        for key, recs in RELOC_CONTRACT.items():
            base = self.unit_base(key)
            for rel, kind, pcrel, extern, width, branch, target, addend, word in recs:
                if kind == ADDEND:
                    continue
                if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                    target_off = self.got_off[target]
                else:
                    extra = 2 if (self.case == 'arminitreloc' and
                                   key == ('arm_init', '_arm_init') and
                                   (rel, target) in ((0x5d8, 'l_.str.2'),
                                                     (0x5dc, 'l_.str.2'))) else 0
                    target_off = self.target_off(key[0], target, addend + extra)
                addr = base + rel
                in_code = CODE <= addr < WINDOW
                in_arminit = A_OFF <= addr < A_OFF + A_SIZE
                if addr in sites or addr % 4 or not (in_code or in_arminit):
                    raise ValueError('Invalid fixed relocation site %#x' % addr)
                sites[addr] = (kind, branch, target_off, word)
        return sites

    @staticmethod
    def site_mask(kind):
        if kind == BRANCH26:
            return 0x03ffffff
        if kind in (PAGE21, GOT_PAGE21):
            return 0x60ffffe0
        if kind in (PAGEOFF12, GOT_PAGEOFF12):
            return 0x003ffc00
        raise ValueError('Unknown relocation kind %r' % (kind,))

    def verify_linked(self, read):
        actual = read(RAM, STOP_TABLE)
        expected = self.expected_low_image()
        sites = self.site_expectations()
        ordered = sorted(sites)
        previous = 0
        for addr in ordered:
            if addr < previous:
                raise ValueError('Overlapping fixed relocation sites')
            if actual[previous:addr] != expected[previous:addr]:
                for i in range(previous, addr):
                    if actual[i] != expected[i]:
                        raise ValueError('Low image mismatch at offset %#x' % i)
            previous = addr + 4
        if actual[previous:] != expected[previous:]:
            for i in range(previous, STOP_TABLE):
                if actual[i] != expected[i]:
                    raise ValueError('Low image mismatch at offset %#x' % i)
        for addr in ordered:
            kind, branch, target_off, pinned = sites[addr]
            raw_word, = struct.unpack_from('<I', expected, addr)
            word, = struct.unpack_from('<I', actual, addr)
            if raw_word != pinned:
                raise ValueError('Pinned object word mismatch at %#x' % addr)
            mask = self.site_mask(kind)
            if (word & ~mask) != (raw_word & ~mask):
                raise ValueError('Instruction reserved bits changed at %#x' % addr)
            if kind == BRANCH26:
                if (word & 0x7c000000) != 0x14000000:
                    raise ValueError('Linked branch opcode mismatch at %#x' % addr)
                if (1 if word & 0x80000000 else 0) != branch:
                    raise ValueError('Linked branch flag mismatch at %#x' % addr)
                imm = word & 0x3ffffff
                if imm & (1 << 25):
                    imm -= 1 << 26
                if addr + imm * 4 != target_off:
                    raise ValueError('Linked branch target mismatch at %#x' % addr)
            elif kind in (PAGE21, GOT_PAGE21):
                if (word & 0x9f000000) != 0x90000000:
                    raise ValueError('Linked ADRP opcode mismatch at %#x' % addr)
                pages = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
                if pages & (1 << 20):
                    pages -= 1 << 21
                page_base = ((addr >> 12) + pages) << 12
                if page_base != (target_off & ~0xfff):
                    raise ValueError('Linked ADRP target mismatch at %#x' % addr)
            else:
                try:
                    scale = pageoff_scale(word)
                except ValueError:
                    raise ValueError('Linked PAGEOFF opcode mismatch at %#x' % addr)
                if kind == GOT_PAGEOFF12 and (word & 0xffc00000) != 0xf9400000:
                    raise ValueError('Linked GOT load is not a 64-bit LDR at %#x' % addr)
                low = ((word >> 10) & 0xfff) * scale
                if low != (target_off & 0xfff):
                    raise ValueError('Linked PAGEOFF target mismatch at %#x' % addr)
        # Decode data pointers from the original object addends.
        for (obj, name), specs in DATA_RELOC_CONTRACT.items():
            m = self.module(obj)
            _, sec, off = find_symbol(m, name)
            base = self.data_off[name]
            for rel, kind, target, declared in specs:
                if sec['offset'] == 0:
                    addend = 0
                else:
                    addend = int.from_bytes(
                        m['data'][sec['offset'] + off + rel:
                                  sec['offset'] + off + rel + 8], 'little')
                if addend != declared:
                    raise ValueError('Unexpected data addend in ' + name)
                value, = struct.unpack('<Q', read(RAM + WINDOW + base + rel, 8))
                if value - addend != V + WINDOW + self.data_off[target]:
                    raise ValueError('Linked data pointer mismatch in ' + name)
        # Decode GOT slots and compare with independently derived values.
        values = self.got_values(self.case)
        for name in self.got_names:
            value, = struct.unpack('<Q', read(RAM + self.got_off[name], 8))
            if value != values[name]:
                raise ValueError('Linked GOT slot mismatch: ' + name)
        return actual

    def expected_fixed_diff(self, base):
        diff = set()
        for i, (a, b) in enumerate(zip(self.args, base.args)):
            if a != b:
                diff.add(ARGS + i)
        mine, theirs = self.got_bytes(self.case), base.got_bytes(base.case)
        for i, (a, b) in enumerate(zip(mine, theirs)):
            if a != b:
                diff.add(GOT + i)
        return diff

def load_elf(data):
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('Expected ELF64 little-endian')
    if data[6] != 1:
        raise ValueError('Unexpected ELF version')
    e_type, e_machine, e_version = struct.unpack_from('<HHI', data, 16)
    if e_type != 2 or e_machine != 183 or e_version != 1:
        raise ValueError('Expected AArch64 executable')
    entry, phoff, shoff, flags, ehsize, phentsize, phnum = struct.unpack_from(
        '<QQQIHHH', data, 24)
    if ehsize != 64 or phentsize != 56 or phnum < 1:
        raise ValueError('Unexpected ELF header sizes')
    if phoff + phnum * phentsize > len(data):
        raise ValueError('Program headers outside the file')
    segs = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
        if p_type != 1:
            continue
        if p_align < 0x1000 or (p_align & (p_align - 1)):
            raise ValueError('Bad PT_LOAD alignment')
        if p_vaddr != p_paddr:
            raise ValueError('PT_LOAD physical and virtual addresses differ')
        if p_vaddr < RAM or p_vaddr + p_memsz > RAM + IMAGE_END:
            raise ValueError('PT_LOAD outside the image budget')
        if p_filesz > p_memsz:
            raise ValueError('Segment file size exceeds memory size')
        if p_offset + p_filesz > len(data):
            raise ValueError('Segment beyond the file')
        if p_vaddr % p_align != p_offset % p_align:
            raise ValueError('Segment alignment congruence mismatch')
        segs.append({'offset': p_offset, 'vaddr': p_vaddr, 'paddr': p_paddr,
                     'filesz': p_filesz, 'memsz': p_memsz, 'flags': p_flags})
    if not segs:
        raise ValueError('No load segments')
    ordered = sorted(segs, key=lambda s: s['vaddr'])
    for left, right in zip(ordered, ordered[1:]):
        if right['vaddr'] < left['vaddr'] + left['memsz']:
            raise ValueError('Overlapping load segments')
    def read(addr, length):
        result = bytearray()
        pos = addr
        end = addr + length
        while pos < end:
            hit = None
            for seg in ordered:
                if seg['vaddr'] <= pos < seg['vaddr'] + seg['memsz']:
                    hit = seg
                    break
            if hit is None:
                raise ValueError('Address not covered by a load segment')
            stop = min(end, hit['vaddr'] + hit['memsz'])
            file_end = hit['vaddr'] + hit['filesz']
            if pos < file_end:
                file_stop = min(stop, file_end)
                off = hit['offset'] + pos - hit['vaddr']
                result += data[off:off + file_stop - pos]
                pos = file_stop
            else:
                result += bytes(stop - pos)
                pos = stop
        return bytes(result)
    return {'data': data, 'entry': entry, 'segments': ordered, 'read': read,
            'end': max(s['vaddr'] + s['memsz'] for s in segs),
            'filesz_end': max(s['vaddr'] + s['filesz'] for s in segs)}


def _read_image(image, addr, length):
    if isinstance(image, dict):
        return image['read'](addr, length)
    return image.read(addr, length)


def report_code_layout(data):
    """Return the .report section end and its executable symbol ranges.

    The linker script merges .text and .rodata into one .report output
    section, so the executable boundary must come from the ELF symbol table:
    STT_FUNC symbols inside .report define the code ranges and no $d mapping
    symbol or STT_OBJECT symbol may overlap them.
    """
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('Expected ELF64 little-endian')
    shoff, = struct.unpack_from('<Q', data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 58)
    if shentsize != 64 or shnum < 1 or shstrndx >= shnum:
        raise ValueError('Unexpected ELF section headers')
    if shoff + shnum * shentsize > len(data):
        raise ValueError('Section headers outside the file')

    def header(i):
        return struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize)

    strtab = header(shstrndx)
    if strtab[4] + strtab[5] > len(data):
        raise ValueError('Section name table outside the file')
    names = data[strtab[4]:strtab[4] + strtab[5]]

    def section_name(i):
        h = header(i)
        if h[0] >= len(names):
            return b''
        end = names.find(b'\0', h[0])
        return names[h[0]:end if end >= 0 else len(names)]

    report_index = None
    report_header = None
    symtab = None
    for i in range(shnum):
        name = section_name(i)
        if name == b'.report':
            if report_index is not None:
                raise ValueError('Duplicate .report section')
            report_index = i
            report_header = header(i)
        elif name == b'.symtab':
            if symtab is not None:
                raise ValueError('Duplicate .symtab section')
            symtab = header(i)
    if report_index is None:
        raise ValueError('Expected one .report section')
    h = report_header
    addr, off, size = h[3], h[4], h[5]
    if h[1] != 1 or addr != RAM + REPORT or size <= 0:
        raise ValueError('Unexpected .report section')
    if addr + size > RAM + IMAGE_END or off + size > len(data):
        raise ValueError('Report section outside its bounds')
    if symtab is None or symtab[1] != 2 or symtab[9] != 24 or symtab[6] >= shnum:
        raise ValueError('Missing ELF symbol table')
    if symtab[4] + symtab[5] > len(data) or symtab[5] % 24:
        raise ValueError('Unexpected symbol table size')
    strsec = header(symtab[6])
    if strsec[4] + strsec[5] > len(data):
        raise ValueError('Symbol strings outside the file')
    strs = data[strsec[4]:strsec[4] + strsec[5]]
    funcs = []
    data_syms = []
    for j in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = \
            struct.unpack_from('<IBBHQQ', data, symtab[4] + j * 24)
        if st_shndx != report_index:
            continue
        if st_name >= len(strs):
            raise ValueError('Symbol name outside the string table')
        end = strs.find(b'\0', st_name)
        name = strs[st_name:end if end >= 0 else len(strs)]
        if not addr <= st_value <= addr + size:
            raise ValueError('Report symbol outside its section')
        typ = st_info & 0xf
        if typ == 2:
            if st_size <= 0 or st_size % 4 or st_value % 4:
                raise ValueError('Invalid report function symbol')
            if st_value + st_size > addr + size:
                raise ValueError('Report function outside its section')
            funcs.append((st_value, st_value + st_size, name))
        elif typ == 1:
            if st_size <= 0 or st_value + st_size > addr + size:
                raise ValueError('Invalid report data symbol')
            data_syms.append((st_value, st_value + st_size, name))
        elif name.startswith(b'$d'):
            data_syms.append((st_value, st_value, name))
        elif name.startswith(b'$x'):
            if st_value % 4:
                raise ValueError('Unaligned report code symbol')
    if not funcs:
        raise ValueError('Report program has no function symbols')
    if not data_syms:
        raise ValueError('Report data symbols missing')
    funcs.sort()
    ranges = []
    previous = addr
    for start, end, _ in funcs:
        if start < previous:
            raise ValueError('Overlapping report function symbols')
        ranges.append((start, end))
        previous = end
    if ranges[0][0] != addr:
        raise ValueError('Report code does not start at its section')
    for value, end, _ in data_syms:
        a0, a1 = (value, end) if end > value else (value, value + 1)
        for start, fend in ranges:
            if a0 < fend and start < a1:
                raise ValueError('Report data overlaps executable code')
    data_start = min(value for value, _, _ in data_syms)
    code_end = max(end for _, end in ranges)
    if data_start < code_end:
        raise ValueError('Report data overlaps executable code')
    return {
        'section_start': addr,
        'section_end': addr + size,
        'code_end': code_end - RAM,
        'data_start': data_start - RAM,
        'code_ranges': tuple((start - RAM, end - RAM) for start, end in ranges),
    }


def check_elf(elf, case, expectation):
    data = Path(elf).read_bytes() if isinstance(elf, (str, Path)) else bytes(elf)
    if expectation.case != case:
        raise ValueError('Scenario mismatch')
    image = load_elf(data)
    if image['entry'] != RAM + ENTRY:
        raise ValueError('Unexpected ELF entry')
    read = image['read']
    layout = report_code_layout(data)
    report_section_end = layout['section_end']
    code_end = RAM + layout['code_end']
    if expectation.report_end is not None and expectation.report_end != code_end:
        raise ValueError('Report code end differs from the bound expectation')
    if expectation.report_ranges is not None and \
            expectation.report_ranges != layout['code_ranges']:
        raise ValueError('Report code ranges differ from the bound expectation')
    expectation.report_end = code_end
    expectation.report_ranges = layout['code_ranges']
    expectation.report_section_end = report_section_end
    expectation.report_data_start = RAM + layout['data_start']
    if image['filesz_end'] != report_section_end:
        raise ValueError('Loaded image does not end at the report section')
    expectation.verify_linked(read)
    if read(RAM + STOP_TABLE, REPORT - STOP_TABLE) != harness_bytes():
        raise ValueError('Stop table or harness code mismatch')
    report = read(RAM + REPORT, report_section_end - (RAM + REPORT))
    for marker in (b'ARM-INIT-BEGIN\n', b'DATA-BEGIN\n', b'DATA-END\n', b'ARM-INIT-END\n'):
        if marker not in report:
            raise ValueError('Report program missing its frame strings')
    if not any(report[:64]):
        raise ValueError('Report program is empty')
    return image


def fixed_arm_hash(case):
    return HASH_LITERALS['arminit']['arminitreloc' if case == 'arminitreloc' else 'base']


def elf_fixed_hashes(image):
    """Hash the code and arm_init blocks at their actual load addresses."""
    read = image['read']
    code = read(RAM + CODE, FIXED_CODE_END - CODE)
    block = read(RAM + A_OFF, A_SIZE)
    return Expectation.hash_bytes(code), Expectation.hash_bytes(block)


def generate_elf(case, layout, tree, start_text, entry, tcr):
    args = case_args(tree, case)
    arm_block = layout.patched_arminit(case)
    code = layout.patched_code()
    values = layout.got_values(case)
    got = b''.join(struct.pack('<Q', values[name]) for name in layout.got_names)
    ttb = helper(read_blob('out/xnu-objects/machine.o'))
    if len(ttb) != 16:
        raise ValueError('Unexpected TTBY helper')
    OUT.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'early/arminit.S').read_text()
    includes = {
        'start.inc': start_text, 'ttb.inc': ttb, 'args.inc': args, 'tree.inc': tree,
        'arm_block.inc': arm_block, 'code.inc': code, 'win.inc': bytes(layout.win),
        'got.inc': got,
    }
    for key, blob in includes.items():
        rows = ['.byte ' + ','.join(map(str, blob[i:i + 32])) for i in range(0, len(blob), 32)]
        marker = f'#include "{key}"'
        if source.count(marker) != 1:
            raise ValueError('Missing include ' + key)
        source = source.replace(marker, '\n'.join(rows))
    asm_path = OUT / f'arminit_{case}_source.S'
    asm_path.write_text(source)
    c_path = OUT / f'arminit_{case}_report.c'
    src = report_source(case)
    src = src.replace('@GUARD_COUNT@', str(len(GUARD_ADDRS)))
    src = src.replace('@GUARD_MAGIC@', hex(GUARD_MAGIC))
    src = src.replace('@GUARD_ADDRS@', ', '.join('%#xUL' % addr for addr in GUARD_ADDRS))
    c_path.write_text(src)
    obj_path = OUT / f'arminit_{case}.o'
    report_obj = OUT / f'arminit_{case}_report.o'
    zig = [sys.executable, '-m', 'ziglang']
    subprocess.run([*zig, 'cc', '-target', 'aarch64-freestanding-none', '-g0',
                    '-DQEMU_VIRT_ONLY', f'-DENTRY_OFFSET={entry}', f'-DTCR_BOOT={tcr}',
                    f'-DKVA={V}', f'-DRAM={RAM}', f'-DSCENARIO_ID={SCENARIO[case]}',
                    '-c', str(asm_path), '-o', str(obj_path)], check=True)
    cflags = ['-DQEMU_VIRT_ONLY', '-ffreestanding', '-fno-stack-protector', '-fno-builtin',
              '-mstrict-align', '-mgeneral-regs-only', '-Os', f'-DSCENARIO_ID={SCENARIO[case]}',
              f'-DTREE_LEN={len(tree)}', f'-DGOT_LEN={len(got)}',
              f'-DCONST_BOOT_ARGS_OFF={layout.data["_const_boot_args"]}',
              f'-DSTART_LEN={len(start_text)}']
    subprocess.run([*zig, 'cc', '-target', 'aarch64-freestanding-none', '-g0', *cflags,
                    '-c', str(c_path), '-o', str(report_obj)], check=True)
    script = OUT / 'arminit.ld'
    script.write_text(
        'ENTRY(_start)\nSECTIONS {\n'
        f'  . = {RAM:#x};\n'
        f'  .main : {{ "{obj_path}"(.text) }}\n'
        f'  . = {RAM + REPORT:#x};\n'
        f'  .report : {{ "{report_obj}"(.text .text.* .rodata .rodata.*) }}\n'
        f'  ASSERT(. <= {RAM + IMAGE_END:#x}, "arminit image overflow")\n'
        '}\n')
    elf_path = OUT / f'{case}.elf'
    subprocess.run([*zig, 'ld.lld', '-T', str(script), '-e', '_start', str(obj_path),
                    str(report_obj), '-o', str(elf_path)], check=True)
    return elf_path


def build():
    build_manifest.begin('arminit', {})
    layout = Layout()
    tree, start_text, entry, tcr = prepare_constants()
    outputs = []
    paths = []
    for case in CASES:
        elf_path = generate_elf(case, layout, tree, start_text, entry, tcr)
        paths.append(elf_path)
        outputs.append('out/virt/' + case + '.elf')
    expectations = {}
    loaded = {}
    for case, elf_path in zip(CASES, paths):
        expected = Expectation(case)
        expectations[case] = expected
        loaded[case] = check_elf(elf_path, case, expected)
        code_hash, block_hash = elf_fixed_hashes(loaded[case])
        if code_hash != HASH_LITERALS['code']:
            raise ValueError('Fixed code hash mismatch for %s: %016x' % (case, code_hash))
        want_arm = fixed_arm_hash(case)
        if block_hash != want_arm:
            raise ValueError('Fixed arm_init hash mismatch for %s: %016x' % (case, block_hash))
    base_case = CASES[0]
    base_low = loaded[base_case]['read'](RAM, STOP_TABLE)
    base_harness = loaded[base_case]['read'](RAM + STOP_TABLE, REPORT - STOP_TABLE)
    for case in CASES[1:]:
        this_low = loaded[case]['read'](RAM, STOP_TABLE)
        diff = {i for i, (a, b) in enumerate(zip(this_low, base_low)) if a != b}
        fixed = expectations[case].expected_fixed_diff(expectations[base_case])
        if not fixed <= diff:
            raise ValueError('Scenario fixed injection missing: ' + case)
        extra = diff - fixed
        if case == 'arminitreloc':
            if not extra or not all(A_OFF + 0x5d8 <= i < A_OFF + 0x5e0 for i in extra):
                raise ValueError('Scenario injection differs from the model: ' + case)
        elif extra:
            raise ValueError('Scenario injection differs from the model: ' + case)
        if loaded[case]['read'](RAM + STOP_TABLE, REPORT - STOP_TABLE) != base_harness:
            raise ValueError('Scenario harness differs: ' + case)
    build_manifest.finish('arminit', outputs)


def parse_frame(text):
    if not isinstance(text, str) or not text.endswith('\n') or '\r' in text:
        raise ValueError('Frame line ending is invalid')
    lines = text[:-1].split('\n')
    expected_lines = 1 + len(FRAME_FIELDS) + 1 + 1024 + 1 + 1
    if len(lines) != expected_lines:
        raise ValueError('Unexpected frame line count')
    if lines[0] != 'ARM-INIT-BEGIN' or lines[-1] != 'ARM-INIT-END':
        raise ValueError('Missing frame markers')
    values = {}
    for index, name in enumerate(FRAME_FIELDS):
        line = lines[1 + index]
        key, sep, value = line.partition('=')
        if not sep or key != name:
            raise ValueError('Unexpected frame field ' + line[:32])
        if not re.fullmatch(r'[0-9a-f]{16}', value):
            raise ValueError('Invalid frame value for ' + name)
        values[name] = int(value, 16)
    if lines[1 + len(FRAME_FIELDS)] != 'DATA-BEGIN':
        raise ValueError('Missing DATA-BEGIN')
    data = bytearray()
    for row in range(1024):
        line = lines[2 + len(FRAME_FIELDS) + row]
        if not re.fullmatch(r'[0-9a-f]{128}', line):
            raise ValueError('Invalid data row')
        data.extend(bytes.fromhex(line))
    if lines[2 + len(FRAME_FIELDS) + 1024] != 'DATA-END':
        raise ValueError('Missing DATA-END')
    return values, bytes(data)


def verify_frame(text, expectation):
    values, data = parse_frame(text)
    for name in FRAME_ORDER:
        want = expectation.field_value(name)
        if values[name] != want:
            raise ValueError(f'Frame {name} mismatch: got {values[name]:#x} expected {want:#x}')
    hashes = expectation.hashes()
    for name in HASH_LABELS:
        if values[name] != hashes[name]:
            raise ValueError(f'Frame {name} hash mismatch')
    compare_window(data, expectation.win_bytes, expectation.window_labels)
    if expectation.kind == 1:
        if text.count(SUCCESS_MARK) != 1:
            raise ValueError('Positive case success marker count is not one')
    else:
        if SUCCESS_MARK in text:
            raise ValueError('Negative case carries a success marker')
    return values, data


# ---- trace -----------------------------------------------------------------
TRACE_LINE = re.compile(
    r'^Trace (\d+): (0x[0-9a-fA-F]+) \[([0-9a-fA-F]+)/([0-9a-fA-F]+)/'
    r'([0-9a-fA-F]+)/([0-9a-fA-F]+)\](?: ([A-Za-z0-9_.$+-]+))? ?$')
STOP_LINE = re.compile(
    r'^Stopped execution of TB chain before (0x[0-9a-fA-F]+) \[([0-9a-fA-F]+)\] ?$')
REWIND_LINE = re.compile(
    r'^cpu_io_recompile: rewound execution of TB to ([0-9a-fA-F]{16})$')


class TraceData:
    def __init__(self, pcs, cancels, rewinds, lines, report_end=None,
                 report_ranges=None, rewind_places=None):
        self.pcs = pcs
        self.cancels = cancels
        self.rewinds = rewinds
        self.lines = lines
        self.report_end = report_end
        self.report_ranges = report_ranges
        # (projected event index before the record, target PC) per rewind line.
        self.rewind_places = list(rewind_places or ())


class _Probe:
    def __init__(self, points):
        self.points = points
        self.seen = []

    def get(self, pc):
        self.seen.append(pc)
        return self.points.get(pc)


def parse_trace(text, points, report_end=None, report_ranges=None):
    if not isinstance(text, str) or not text.endswith('\n') or '\r' in text:
        raise ValueError('Trace text is incomplete')
    lines = text[:-1].split('\n')
    if not lines:
        raise ValueError('Empty execution trace')
    cancels = 0
    rewinds = 0
    rewind_places = []
    projected = 0
    for index, line in enumerate(lines):
        if not line:
            raise ValueError('Blank trace line')
        r = REWIND_LINE.match(line)
        if r:
            pc = int(r.group(1), 16)
            if pc % 4:
                raise ValueError('Unaligned TB rewind target')
            if report_ranges is not None:
                if not any(RAM + a <= pc < RAM + b for a, b in report_ranges):
                    raise ValueError('TB rewind outside the report code range')
            elif report_end is not None:
                if not RAM + REPORT <= pc < report_end:
                    raise ValueError('TB rewind outside the report code range')
            else:
                raise ValueError('TB rewind outside the report code range')
            if index + 1 >= len(lines):
                raise ValueError('Trailing TB rewind line')
            nxt = TRACE_LINE.match(lines[index + 1])
            if not nxt or int(nxt.group(4), 16) != pc:
                raise ValueError('TB rewind does not match the next entry')
            if int(nxt.group(4), 16) % 4:
                raise ValueError('Unaligned trace PC')
            rewinds += 1
            rewind_places.append((projected, pc))
            continue
        m = TRACE_LINE.match(line)
        if m:
            cpu = int(m.group(1))
            if cpu != 0:
                raise ValueError('Trace event on unexpected CPU')
            pc = int(m.group(4), 16)
            if pc % 4:
                raise ValueError('Unaligned trace PC')
            cancelled = False
            if index + 1 < len(lines):
                s_ = STOP_LINE.match(lines[index + 1])
                if s_:
                    if s_.group(1) != m.group(2) or int(s_.group(2), 16) != pc:
                        raise ValueError('Mismatched TB chain cancellation')
                    if int(s_.group(2), 16) % 4:
                        raise ValueError('Unaligned cancellation PC')
                    cancels += 1
                    cancelled = True
            if not cancelled:
                projected += 1
            continue
        s_ = STOP_LINE.match(line)
        if s_:
            prev = TRACE_LINE.match(lines[index - 1]) if index else None
            if not prev or prev.group(2) != s_.group(1) or \
                    int(prev.group(4), 16) != int(s_.group(2), 16):
                raise ValueError('Orphan TB chain cancellation')
            continue
        raise ValueError('Unexpected trace line: ' + line[:80])
    probe = _Probe(points)
    events = xnu_smp.trace_events(text, probe)
    if len(events) != len(probe.seen) or projected != len(probe.seen):
        raise ValueError('Trace event projection mismatch')
    for cpu, _ in events:
        if cpu != 0:
            raise ValueError('Trace event on unexpected CPU')
    return TraceData(probe.seen, cancels, rewinds, len(lines), report_end,
                     report_ranges, rewind_places)


def _point_phase(label):
    if label.startswith('low:'):
        return 0
    if label.startswith(('A:', 'P:', 'I:', 'So:', 'T:', 'f:', 'C:')):
        return 1
    if label == 'vector' or label.startswith('stop:'):
        return 2
    if label == 'report_end':
        return 5
    raise ValueError('Unknown observation point label ' + label)


def verify_trace(trace, expectation, points=None):
    points = points if points is not None else expectation.observation_points()
    if isinstance(trace, str):
        trace = parse_trace(trace, points, expectation.report_end,
                            expectation.report_ranges)
    elif expectation.report_end is not None:
        if trace.report_end != expectation.report_end:
            raise ValueError('Trace report range differs from the expectation')
        if expectation.report_ranges is not None and \
                getattr(trace, 'report_ranges', None) != expectation.report_ranges:
            raise ValueError('Trace report code ranges differ from the expectation')
    end_pc = RAM + REPORT_END
    observed = []
    ended = False
    if expectation.case in NEGATIVE_CASES:
        forbidden = {V + A_OFF + ARM_INIT_BURST, RAM + A_OFF + ARM_INIT_BURST,
                     expectation.stop_addr('_thread_bootstrap')}
    else:
        forbidden = set()
    phases = expectation.tb_ranges()
    report_phase = next(i for i, (name, _) in enumerate(phases) if name == 'report')

    def classify(pc):
        if RAM <= pc < RAM + IMAGE_END:
            alias, off = 'low', pc - RAM
        elif V <= pc < V + IMAGE_END:
            alias, off = 'high', pc - V
        else:
            return None
        hits = []
        for phase_index, (_, groups) in enumerate(phases):
            for group_alias, ranges in groups:
                if group_alias == alias and any(a <= off < b for a, b in ranges):
                    hits.append(phase_index)
        if len(hits) > 1:
            raise ValueError('Ambiguous TB phase at %#x' % pc)
        return hits[0] if hits else None

    phase = 0
    seen_a_entry = False
    # Rewind records keep their slot in the projected sequence and belong to
    # the low report stage only, even when the attempt that follows is
    # cancelled and therefore never projected.
    rewinds = list(trace.rewind_places)
    if len(rewinds) != trace.rewinds:
        raise ValueError('Trace rewind positions unavailable')
    pending = 0

    def check_rewinds(upto):
        nonlocal pending
        while pending < len(rewinds) and rewinds[pending][0] <= upto:
            if phase != report_phase:
                raise ValueError('TB rewind outside the report stage at %#x'
                                 % rewinds[pending][1])
            pending += 1

    for index, pc in enumerate(trace.pcs):
        if ended:
            raise ValueError('TB entry after the end marker')
        check_rewinds(index)
        if pc in forbidden:
            raise ValueError('Forbidden endpoint observed at %#x' % pc)
        found = classify(pc)
        if pc in points:
            label = points[pc]
            target = _point_phase(label)
            if found != target:
                raise ValueError('Observation %s outside its phase code range at %#x'
                                 % (label, pc))
            if target < phase:
                raise ValueError('Observation %s returns to an earlier phase at %#x'
                                 % (label, pc))
            phase = target
            if label == 'A:entry':
                seen_a_entry = True
            observed.append(pc)
            if pc == end_pc:
                ended = True
            continue
        if found is None:
            raise ValueError('Unexpected TB entry at %#x (entry %d)' % (pc, index))
        if found == 1 and not seen_a_entry:
            raise ValueError('High TB entry before A entry at %#x (entry %d)'
                             % (pc, index))
        if found < phase:
            raise ValueError('TB entry returns to an earlier phase at %#x (entry %d)'
                             % (pc, index))
        phase = found
    check_rewinds(len(trace.pcs))
    if not ended:
        raise ValueError('Trace has no end marker')
    if observed != expectation.events:
        for i in range(max(len(observed), len(expectation.events))):
            got = observed[i] if i < len(observed) else None
            want = expectation.events[i] if i < len(expectation.events) else None
            if got != want:
                raise ValueError('Event mismatch at %d: got %s expected %s' % (
                    i, 'none' if got is None else hex(got),
                    'none' if want is None else hex(want)))
    return observed


# ---- QEMU process ----------------------------------------------------------
class RunResult:
    def __init__(self, case, values, window, events, termination, returncode, trace):
        self.case = case
        self.values = values
        self.window = window
        self.events = events
        self.termination = termination
        self.returncode = returncode
        self.trace = trace


def _trace_has_end(path, want_pc):
    try:
        with open(path, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if size == 0:
                return False
            start = max(0, size - 4096)
            handle.seek(start)
            tail = handle.read().decode('ascii')
    except (OSError, UnicodeDecodeError):
        return False
    if not tail.endswith('\n'):
        return False
    lines = tail[:-1].split('\n')
    if not lines:
        return False
    match = TRACE_LINE.match(lines[-1])
    if not match:
        return False
    return int(match.group(4), 16) == want_pc


SENDER_DIAGNOSTIC_LIMIT = 4096


def _sender_names(pid, proc_root='/proc'):
    """Raw sender-name bytes QEMU may print in its kill diagnostic.

    QEMU prints the process that sent the signal (not its own name):
    qemu_get_pid_name() reads the whole /proc/<pid>/cmdline file on Linux and
    printf("%s") stops at the first NUL, so the printed name is the raw bytes
    of our own argv[0] with no charset, bracket or length restriction.  When
    /proc is unavailable (macOS) or the file cannot be read, qemu_get_pid_name
    returns NULL and QEMU prints "<unknown process>".  A readable file whose
    first field is empty prints "()", so the allowed name is the empty bytes.
    Only the whole-diagnostic byte cap in _signal_stderr applies.
    """
    path = Path(proc_root) / str(pid) / 'cmdline'
    try:
        data = path.read_bytes()
    except OSError:
        return (b'<unknown process>',)
    return (data.split(b'\0', 1)[0],)


def _signal_stderr(pid, data, sender_names):
    """Byte-exact single-line QEMU termination diagnostic (unique trailing LF)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > SENDER_DIAGNOSTIC_LIMIT:
        return False
    data = bytes(data)
    prefix = b'qemu-system-aarch64: terminating on signal 15 from pid %d (' % pid
    suffix = b')\n'
    for name in sender_names:
        if not isinstance(name, (bytes, bytearray)):
            raise TypeError('Sender names must be raw bytes')
        if data == prefix + bytes(name) + suffix:
            return True
    return False


def boot(case, *, timeout=30):
    if case not in CASES:
        raise ValueError('Unknown scenario ' + case)
    target = 'out/virt/' + case + '.elf'
    image = build_manifest.require([target])[target]
    image_bytes = image.read_bytes()
    expectation = Expectation(case)
    check_elf(image_bytes, case, expectation)
    points = expectation.observation_points()
    run_dir = Path(tempfile.mkdtemp(prefix='arminit-run-', dir=ROOT / 'out'))
    trace_path = run_dir / 'trace.txt'
    command = ['qemu-system-aarch64', '-machine', 'virt,acpi=off', '-cpu', 'cortex-a72',
               '-m', '512', '-nic', 'none', '-nographic', '-monitor', 'none', '-no-reboot',
               '-kernel', str(image), '-d', 'exec,nochain', '-dfilter',
               f'0x{RAM:x}..0x{RAM + IMAGE_END - 1:x},0x{V:x}..0x{V + IMAGE_END - 1:x}',
               '-D', str(trace_path)]
    out = bytearray()
    err = bytearray()
    cap_out = 1 << 20
    cap_err = 4096
    marker = b'ARM-INIT-END\n'
    deadline = time.monotonic() + timeout
    sig_sent = False
    sig_time = None
    ready_at = None
    streams_open = [True, True]
    child = None
    sel = None
    try:
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 stdin=subprocess.DEVNULL)
        sel = selectors.DefaultSelector()
        for stream in (child.stdout, child.stderr):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ)
        returncode = None
        while True:
            now = time.monotonic()
            if now >= deadline:
                raise ValueError('QEMU run timed out')
            polled = child.poll()
            if polled is not None:
                returncode = polled
                break
            for key, _ in sel.select(0.01):
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b''
                if not chunk:
                    sel.unregister(stream)
                    streams_open[0 if stream is child.stdout else 1] = False
                    continue
                if stream is child.stdout:
                    out.extend(chunk)
                    if len(out) > cap_out:
                        raise ValueError('QEMU stdout overflow')
                else:
                    err.extend(chunk)
                    if len(err) > cap_err:
                        raise ValueError('QEMU stderr overflow')
            if not streams_open[0] and not streams_open[1]:
                # Both pipes closed before we signalled: self-exit path.
                continue
            if sig_sent:
                if now - sig_time > 5:
                    raise ValueError('QEMU did not exit after SIGTERM')
                continue
            if marker in out and _trace_has_end(trace_path, RAM + REPORT_END):
                if ready_at is None:
                    ready_at = now
                elif now - ready_at >= 0.05 and child.poll() is None:
                    # Confirm the child is still running before signalling.
                    child.send_signal(signal.SIGTERM)
                    sig_sent = True
                    sig_time = now
        # The process exited; drain remaining bytes with the deadline.
        for stream in (child.stdout, child.stderr):
            while time.monotonic() < deadline:
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    break
                except OSError:
                    break
                if not chunk:
                    break
                if stream is child.stdout:
                    out.extend(chunk)
                    if len(out) > cap_out:
                        raise ValueError('QEMU stdout overflow')
                else:
                    err.extend(chunk)
                    if len(err) > cap_err:
                        raise ValueError('QEMU stderr overflow')
        if returncode != 0:
            raise ValueError('Unexpected QEMU exit status')
        if sig_sent:
            if not _signal_stderr(os.getpid(), err, _sender_names(os.getpid())):
                raise ValueError('Unexpected QEMU termination diagnostic')
            termination = 'signal'
        else:
            if err:
                raise ValueError('Unexpected QEMU stderr on self-exit')
            termination = 'exit'
        if b'\r' in out:
            raise ValueError('Unexpected carriage return in serial output')
        try:
            text = out.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('Serial output is not ASCII') from None
        if not text.endswith(marker.decode('ascii')):
            raise ValueError('Serial frame truncated')
        if text.count('ARM-INIT-END\n') != 1:
            raise ValueError('Frame end marker is not unique')
        if not trace_path.is_file():
            raise ValueError('Missing execution trace')
        try:
            trace_text = trace_path.read_bytes().decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('Trace file is not ASCII') from None
        if not trace_text.strip():
            raise ValueError('Empty execution trace')
        trace = parse_trace(trace_text, points, expectation.report_end,
                            expectation.report_ranges)
        events = verify_trace(trace, expectation, points)
        values, window = verify_frame(text, expectation)
        (ROOT / 'out' / f'arminit-{case}.log').write_text(text)
        return RunResult(case, values, window, events, termination, returncode, trace)
    finally:
        if child is not None:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
        if sel is not None:
            sel.close()
        if child is not None:
            for stream in (child.stdout, child.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        import shutil
        shutil.rmtree(run_dir, ignore_errors=True)


def images():
    return ['out/virt/' + case + '.elf' for case in CASES]


def run():
    build_manifest.require(images())
    results = []
    for case in CASES:
        result = boot(case)
        results.append(result)
        if result.values['kind'] == 1:
            print(case, 'XNU arm_init chain reached bl _thread_bootstrap stop point OK')
        elif case == 'arminitreloc':
            print(case, 'XNU arm_init /chosen lookup panic stop and LR OK')
        else:
            print(case, 'XNU arm_init chain expected data abort at stop or tree load OK')
    return results


if __name__ == '__main__':
    try:
        build()
    except build_manifest.StaleBuild as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
