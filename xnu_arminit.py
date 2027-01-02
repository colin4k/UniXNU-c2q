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
PAGE_OFF_SCALE = {0x91000000: 1, 0x39000000: 1, 0x39400000: 1, 0x79000000: 2,
                  0x79400000: 2, 0xb9000000: 4, 0xb9400000: 4, 0xf9000000: 8,
                  0xf9400000: 8, 0x3d800000: 16, 0x3dc00000: 16}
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

# Declarative relocation contract: unit -> tuple of records
# (offset, kind, pcrel, extern, width, branch, target, addend)
# kind: 2 BRANCH26, 3 PAGE21, 4 PAGEOFF12, 5 GOT_PAGE21, 6 GOT_PAGEOFF12, 10 ADDEND
# branch: 0 B, 1 BL, -1 not a branch; addend is the paired signed 24-bit value
RELOC_CONTRACT = {
    ('arm_vm_init', '_arm_set_kernel_tbi'): (
    ),
    ('machine', '_set_mmu_ttb'): (
    ),
    ('bcopy', '_memcpy'): (
    ),
    ('strings', '_strlcpy'): (
        (84, 2, 1, 1, 2, 1, '_memcpy', 0),
        (56, 2, 1, 1, 2, 1, '_memcpy', 0),
        (28, 2, 1, 1, 2, 1, '_strlen', 0),
    ),
    ('strings', '_strcmp'): (
    ),
    ('strncmp', '_strncmp'): (
    ),
    ('strnlen', '_strlen'): (
    ),
    ('cpu', '_cpu_data_init'): (
        (32, 6, 0, 1, 2, -1, '_RTClockData', 0),
        (28, 5, 1, 1, 2, -1, '_RTClockData', 0),
    ),
    ('pe', '_PE_init_platform'): (
        (872, 2, 1, 1, 2, 1, '_pe_init_debug', 0),
        (868, 2, 1, 1, 2, 1, '_memmove', 0),
        (864, 4, 0, 1, 2, -1, '_gPlatformMemoryID', 0),
        (860, 3, 1, 1, 2, -1, '_gPlatformMemoryID', 0),
        (820, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (808, 4, 0, 1, 2, -1, 'l_.str.27', 0),
        (804, 3, 1, 1, 2, -1, 'l_.str.27', 0),
        (796, 2, 1, 1, 2, 1, '_memmove', 0),
        (792, 4, 0, 1, 2, -1, '_gPlatformECID', 0),
        (788, 3, 1, 1, 2, -1, '_gPlatformECID', 0),
        (748, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (736, 4, 0, 1, 2, -1, 'l_.str.26', 0),
        (732, 3, 1, 1, 2, -1, 'l_.str.26', 0),
        (716, 2, 1, 1, 2, 1, '_memmove', 0),
        (704, 4, 0, 1, 2, -1, '_iBoot_Stage_2_version', 0),
        (700, 3, 1, 1, 2, -1, '_iBoot_Stage_2_version', 0),
        (664, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (652, 4, 0, 1, 2, -1, 'l_.str.25', 0),
        (648, 3, 1, 1, 2, -1, 'l_.str.25', 0),
        (632, 2, 1, 1, 2, 1, '_memmove', 0),
        (620, 4, 0, 1, 2, -1, '_iBoot_version', 0),
        (616, 3, 1, 1, 2, -1, '_iBoot_version', 0),
        (580, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (568, 4, 0, 1, 2, -1, 'l_.str.24', 0),
        (564, 3, 1, 1, 2, -1, 'l_.str.24', 0),
        (556, 2, 1, 1, 2, 1, '_memmove', 0),
        (552, 4, 0, 1, 2, -1, '_debug_enabled', 0),
        (548, 3, 1, 1, 2, -1, '_debug_enabled', 0),
        (508, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (496, 4, 0, 1, 2, -1, 'l_.str.23', 0),
        (492, 3, 1, 1, 2, -1, 'l_.str.23', 0),
        (476, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0),
        (464, 4, 0, 1, 2, -1, 'l_.str.22', 0),
        (460, 3, 1, 1, 2, -1, 'l_.str.22', 0),
        (448, 2, 1, 1, 2, 1, '_memmove', 0),
        (436, 4, 0, 1, 2, -1, '_gModelTypeBuffer', 0),
        (432, 3, 1, 1, 2, -1, '_gModelTypeBuffer', 0),
        (396, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (384, 4, 0, 1, 2, -1, 'l_.str.21', 0),
        (380, 3, 1, 1, 2, -1, 'l_.str.21', 0),
        (364, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0),
        (356, 4, 0, 1, 2, -1, 'l_.str.19', 0),
        (352, 3, 1, 1, 2, -1, 'l_.str.19', 0),
        (348, 4, 0, 1, 2, -1, 'l_.str.18', 0),
        (344, 3, 1, 1, 2, -1, 'l_.str.18', 0),
        (332, 2, 1, 1, 2, 1, '_memmove', 0),
        (320, 4, 0, 1, 2, -1, '_gTargetTypeBuffer', 0),
        (316, 3, 1, 1, 2, -1, '_gTargetTypeBuffer', 0),
        (280, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (268, 4, 0, 1, 2, -1, 'l_.str.20', 0),
        (264, 3, 1, 1, 2, -1, 'l_.str.20', 0),
        (248, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0),
        (240, 4, 0, 1, 2, -1, 'l_.str.19', 0),
        (236, 3, 1, 1, 2, -1, 'l_.str.19', 0),
        (232, 4, 0, 1, 2, -1, 'l_.str.18', 0),
        (228, 3, 1, 1, 2, -1, 'l_.str.18', 0),
        (224, 2, 1, 1, 2, 1, '_pe_identify_machine', 0),
        (216, 2, 1, 1, 2, 1, '_SecureDTInit', 0),
        (204, 10, 0, 0, 2, -1, '', 152),
        (204, 4, 0, 1, 2, -1, '_PE_state', 152),
        (200, 10, 0, 0, 2, -1, '', 152),
        (200, 3, 1, 1, 2, -1, '_PE_state', 152),
        (192, 2, 1, 1, 2, 1, '_strlcpy', 0),
        (96, 4, 0, 1, 2, -1, '_page_protection_type', 0),
        (88, 4, 0, 1, 2, -1, 'l_.str.17', 0),
        (84, 3, 1, 1, 2, -1, 'l_.str.17', 0),
        (76, 3, 1, 1, 2, -1, '_page_protection_type', 0),
        (72, 4, 0, 1, 2, -1, '_PE_state', 0),
        (68, 3, 1, 1, 2, -1, '_PE_state', 0),
        (64, 2, 1, 1, 2, 1, '_ml_page_protection_type', 0),
        (60, 2, 1, 1, 2, 0, '_pe_arm_init_debug', 0),
        (40, 2, 1, 1, 2, 1, '_pe_arm_init_interrupts', 0),
        (24, 4, 0, 1, 2, -1, '_PE_state', 0),
        (12, 3, 1, 1, 2, -1, '_PE_state', 0),
    ),
    ('pe', '_PE_i_can_has_debugger'): (
        (80, 2, 1, 1, 2, 1, '_Assert', 0),
        (72, 4, 0, 1, 2, -1, 'l_.str.28', 0),
        (68, 3, 1, 1, 2, -1, 'l_.str.28', 0),
        (64, 4, 0, 1, 2, -1, 'l_.str.8', 0),
        (60, 3, 1, 1, 2, -1, 'l_.str.8', 0),
        (48, 4, 0, 1, 2, -1, '_debug_enabled', 0),
        (28, 4, 0, 1, 2, -1, '_debug_enabled', 0),
        (24, 6, 0, 1, 2, -1, '_debug_boot_arg', 0),
        (20, 5, 1, 1, 2, -1, '_debug_boot_arg', 0),
        (12, 4, 0, 1, 2, -1, '_startup_phase', 0),
        (8, 3, 1, 1, 2, -1, '_startup_phase', 0),
        (0, 3, 1, 1, 2, -1, '_debug_enabled', 0),
    ),
    ('pe_identify_machine', '_pe_identify_machine'): (
        (872, 2, 1, 1, 2, 1, '_Assert', 0),
        (864, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (860, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (856, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (852, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (848, 2, 1, 1, 2, 1, '_Assert', 0),
        (840, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (836, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (832, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (828, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (760, 4, 0, 1, 2, -1, 'lCPI0_1', 0),
        (752, 3, 1, 1, 2, -1, 'lCPI0_1', 0),
        (700, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (640, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (568, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (496, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (412, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (340, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (316, 2, 1, 1, 2, 1, '_strncmp', 0),
        (292, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (264, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0),
        (228, 4, 0, 1, 2, -1, 'l_.str.10', 0),
        (224, 3, 1, 1, 2, -1, 'l_.str.10', 0),
        (216, 4, 0, 1, 2, -1, 'l_.str.9', 0),
        (212, 3, 1, 1, 2, -1, 'l_.str.9', 0),
        (208, 4, 0, 1, 2, -1, 'l_.str.8', 0),
        (204, 3, 1, 1, 2, -1, 'l_.str.8', 0),
        (200, 4, 0, 1, 2, -1, 'l_.str.7', 0),
        (196, 3, 1, 1, 2, -1, 'l_.str.7', 0),
        (192, 4, 0, 1, 2, -1, 'l_.str.6', 0),
        (188, 3, 1, 1, 2, -1, 'l_.str.6', 0),
        (184, 4, 0, 1, 2, -1, 'l_.str.5', 0),
        (180, 3, 1, 1, 2, -1, 'l_.str.5', 0),
        (176, 4, 0, 1, 2, -1, 'l_.str.4', 0),
        (172, 3, 1, 1, 2, -1, 'l_.str.4', 0),
        (168, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (164, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (152, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0),
        (132, 2, 1, 1, 2, 1, '_SecureDTInitEntryIterator', 0),
        (112, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0),
        (92, 4, 0, 1, 2, -1, 'lCPI0_0', 0),
        (88, 3, 1, 1, 2, -1, 'lCPI0_0', 0),
        (60, 4, 0, 1, 2, -1, 'l_.str', 0),
        (56, 3, 1, 1, 2, -1, 'l_.str', 0),
        (48, 6, 0, 1, 2, -1, '_gPEClockFrequencyInfo', 0),
        (40, 5, 1, 1, 2, -1, '_gPEClockFrequencyInfo', 0),
        (28, 2, 1, 1, 2, 1, '_pe_arm_get_soc_base_phys', 0),
    ),
    ('pe_identify_machine', '_pe_arm_get_soc_base_phys'): (
        (164, 4, 0, 1, 2, -1, '_gPESoCBasePhys', 0),
        (160, 3, 1, 1, 2, -1, '_gPESoCBasePhys', 0),
        (148, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (144, 4, 0, 1, 2, -1, '_gPESoCDeviceType', 0),
        (132, 4, 0, 1, 2, -1, 'l_.str.14', 0),
        (128, 3, 1, 1, 2, -1, 'l_.str.14', 0),
        (120, 2, 1, 1, 2, 1, '_strlcpy', 0),
        (108, 4, 0, 1, 2, -1, '_gPESoCDeviceTypeBuffer', 0),
        (104, 3, 1, 1, 2, -1, '_gPESoCDeviceTypeBuffer', 0),
        (96, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (84, 4, 0, 1, 2, -1, 'l_.str.13', 0),
        (80, 3, 1, 1, 2, -1, 'l_.str.13', 0),
        (60, 4, 0, 1, 2, -1, '_gPESoCBasePhys', 0),
        (56, 3, 1, 1, 2, -1, '_gPESoCBasePhys', 0),
        (48, 4, 0, 1, 2, -1, '_gPESoCDeviceType', 0),
        (44, 3, 1, 1, 2, -1, '_gPESoCDeviceType', 0),
        (32, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0),
        (24, 4, 0, 1, 2, -1, 'l_.str.12', 0),
        (20, 3, 1, 1, 2, -1, 'l_.str.12', 0),
        (16, 4, 0, 1, 2, -1, 'l_.str.11', 0),
        (12, 3, 1, 1, 2, -1, 'l_.str.11', 0),
    ),
    ('pe_identify_machine', '_pe_arm_init_interrupts'): (
        (372, 2, 1, 1, 2, 1, '_kprintf', 0),
        (368, 4, 0, 1, 2, -1, 'l_.str.26', 0),
        (364, 3, 1, 1, 2, -1, 'l_.str.26', 0),
        (356, 4, 0, 1, 2, -1, 'l_.str.22', 0),
        (352, 3, 1, 1, 2, -1, 'l_.str.22', 0),
        (340, 2, 1, 1, 2, 1, '_ml_init_timebase', 0),
        (308, 4, 0, 1, 2, -1, '_gTimerBase', 0),
        (304, 2, 1, 1, 2, 1, '_kprintf', 0),
        (296, 4, 0, 1, 2, -1, 'l_.str.25', 0),
        (292, 3, 1, 1, 2, -1, 'l_.str.25', 0),
        (288, 4, 0, 1, 2, -1, '_gTimerBase', 0),
        (280, 2, 1, 1, 2, 1, '_ml_io_map', 0),
        (264, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (252, 4, 0, 1, 2, -1, 'l_.str.20', 0),
        (248, 3, 1, 1, 2, -1, 'l_.str.20', 0),
        (240, 2, 1, 1, 2, 1, '_kprintf', 0),
        (236, 4, 0, 1, 2, -1, 'l_.str.24', 0),
        (232, 3, 1, 1, 2, -1, 'l_.str.24', 0),
        (224, 3, 1, 1, 2, -1, '_gTimerBase', 0),
        (216, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0),
        (208, 4, 0, 1, 2, -1, 'l_.str.23', 0),
        (204, 3, 1, 1, 2, -1, 'l_.str.23', 0),
        (200, 4, 0, 1, 2, -1, 'l_.str.13', 0),
        (196, 3, 1, 1, 2, -1, 'l_.str.13', 0),
        (188, 4, 0, 1, 2, -1, '_gPicBase', 0),
        (184, 2, 1, 1, 2, 1, '_kprintf', 0),
        (176, 4, 0, 1, 2, -1, 'l_.str.21', 0),
        (172, 3, 1, 1, 2, -1, 'l_.str.21', 0),
        (168, 4, 0, 1, 2, -1, '_gPicBase', 0),
        (160, 2, 1, 1, 2, 1, '_ml_io_map', 0),
        (144, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (132, 4, 0, 1, 2, -1, 'l_.str.20', 0),
        (128, 3, 1, 1, 2, -1, 'l_.str.20', 0),
        (120, 2, 1, 1, 2, 1, '_kprintf', 0),
        (116, 4, 0, 1, 2, -1, 'l_.str.19', 0),
        (112, 3, 1, 1, 2, -1, 'l_.str.19', 0),
        (104, 3, 1, 1, 2, -1, '_gPicBase', 0),
        (96, 2, 1, 1, 2, 1, '_SecureDTFindEntry', 0),
        (88, 4, 0, 1, 2, -1, 'l_.str.18', 0),
        (84, 3, 1, 1, 2, -1, 'l_.str.18', 0),
        (80, 4, 0, 1, 2, -1, 'l_.str.17', 0),
        (76, 3, 1, 1, 2, -1, 'l_.str.17', 0),
        (68, 2, 1, 1, 2, 1, '_kprintf', 0),
        (60, 4, 0, 1, 2, -1, 'l_.str.16', 0),
        (56, 3, 1, 1, 2, -1, 'l_.str.16', 0),
        (52, 4, 0, 1, 2, -1, '_gSocPhys', 0),
        (44, 3, 1, 1, 2, -1, '_gSocPhys', 0),
        (40, 2, 1, 1, 2, 1, '_pe_arm_get_soc_base_phys', 0),
        (32, 2, 1, 1, 2, 1, '_kprintf', 0),
        (24, 4, 0, 1, 2, -1, 'l_.str.15', 0),
        (20, 3, 1, 1, 2, -1, 'l_.str.15', 0),
    ),
    ('pe_gen', '_pe_init_debug'): (
        (364, 4, 0, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0),
        (356, 3, 1, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0),
        (344, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (324, 4, 0, 1, 2, -1, 'l_.str.5', 0),
        (320, 3, 1, 1, 2, -1, 'l_.str.5', 0),
        (304, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0),
        (292, 4, 0, 1, 2, -1, 'l_.str.4', 0),
        (288, 3, 1, 1, 2, -1, 'l_.str.4', 0),
        (280, 4, 0, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0),
        (276, 3, 1, 1, 2, -1, '_debug_cpu_performance_degradation_factor', 0),
        (264, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (256, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (236, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (232, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (228, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (176, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (164, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (160, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (152, 2, 1, 1, 2, 1, '_PE_i_can_has_debugger', 0),
        (148, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (136, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (96, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (92, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (76, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (72, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (68, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (36, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (32, 4, 0, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
        (20, 4, 0, 1, 2, -1, 'l_.str', 0),
        (16, 3, 1, 1, 2, -1, 'l_.str', 0),
        (12, 3, 1, 1, 2, -1, '_gPEKernelConfigurationBitmask', 0),
    ),
    ('pe_bootargs', '_PE_boot_args'): (
        (4, 6, 0, 1, 2, -1, '_PE_state', 0),
        (0, 5, 1, 1, 2, -1, '_PE_state', 0),
    ),
    ('debug', '_platform_stall_panic_or_spin'): (
        (80, 2, 1, 1, 2, 1, '_panic', 0),
        (76, 4, 0, 1, 2, -1, 'l_.str.44', 0),
        (72, 3, 1, 1, 2, -1, 'l_.str.44', 0),
        (48, 2, 1, 1, 2, 1, '_paniclog_append_noflush', 0),
        (40, 4, 0, 1, 2, -1, 'l_.str.45', 0),
        (36, 3, 1, 1, 2, -1, 'l_.str.45', 0),
        (16, 4, 0, 1, 2, -1, '_xnu_platform_stall_value', 0),
        (8, 3, 1, 1, 2, -1, '_xnu_platform_stall_value', 0),
    ),
    ('machine_routines_apple', '_configure_timer_apple_regs'): (
    ),
    ('machine_routines_apple', '_configure_misc_apple_boot_args'): (
    ),
    ('machine_routines_apple', '_configure_misc_apple_regs'): (
    ),
    ('bootargs', '_PE_parse_boot_argn'): (
        (56, 2, 1, 1, 2, 0, '_PE_parse_boot_argn_internal', 0),
        (24, 2, 1, 1, 2, 1, '_PE_boot_args', 0),
    ),
    ('bootargs', '_PE_parse_boot_argn_internal'): (
        (1512, 2, 1, 1, 2, 1, '_argnumcpy', 0),
        (1312, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (1308, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (524, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (520, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (244, 2, 1, 1, 2, 1, '_strlen', 0),
        (232, 2, 1, 1, 2, 1, '_strncmp', 0),
    ),
    ('bootargs', '_argnumcpy'): (
    ),
    ('routines', '_ml_page_protection_type'): (
    ),
    ('routines', '_wfe_timeout_configure'): (
        (168, 4, 0, 1, 2, -1, '_arm64_eventi', 0),
        (156, 3, 1, 1, 2, -1, '_arm64_eventi', 0),
        (120, 2, 1, 1, 2, 1, '_flsll', 0),
        (104, 6, 0, 1, 2, -1, '_gPEClockFrequencyInfo', 0),
        (100, 5, 1, 1, 2, -1, '_gPEClockFrequencyInfo', 0),
        (32, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (16, 4, 0, 1, 2, -1, 'l_.str.60', 0),
        (12, 3, 1, 1, 2, -1, 'l_.str.60', 0),
    ),
    ('routines', '_wfe_timeout_init'): (
        (80, 2, 1, 1, 2, 1, '_panic', 0),
        (68, 4, 0, 1, 2, -1, 'l_.str.75', 0),
        (64, 3, 1, 1, 2, -1, 'l_.str.75', 0),
        (60, 4, 0, 1, 2, -1, 'l___FUNCTION__._enable_timebase_event_stream', 0),
        (56, 3, 1, 1, 2, -1, 'l___FUNCTION__._enable_timebase_event_stream', 0),
        (52, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (48, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (4, 4, 0, 1, 2, -1, '_arm64_eventi', 0),
        (0, 3, 1, 1, 2, -1, '_arm64_eventi', 0),
    ),
    ('routines', '_ml_parse_cpu_topology'): (
        (2948, 2, 1, 1, 2, 1, '_panic', 0),
        (2940, 4, 0, 1, 2, -1, 'l_.str.27', 0),
        (2936, 3, 1, 1, 2, -1, 'l_.str.27', 0),
        (2924, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2920, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2912, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2908, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2900, 2, 1, 1, 2, 1, '_panic', 0),
        (2892, 4, 0, 1, 2, -1, 'l_.str.23', 0),
        (2888, 3, 1, 1, 2, -1, 'l_.str.23', 0),
        (2876, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2872, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2864, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2860, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2852, 2, 1, 1, 2, 1, '_panic', 0),
        (2844, 4, 0, 1, 2, -1, 'l_.str.22', 0),
        (2840, 3, 1, 1, 2, -1, 'l_.str.22', 0),
        (2828, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2824, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2816, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2812, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2804, 2, 1, 1, 2, 1, '_panic', 0),
        (2796, 4, 0, 1, 2, -1, 'l_.str.21', 0),
        (2792, 3, 1, 1, 2, -1, 'l_.str.21', 0),
        (2780, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2776, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2768, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2764, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2756, 2, 1, 1, 2, 1, '_panic', 0),
        (2748, 4, 0, 1, 2, -1, 'l_.str.20', 0),
        (2744, 3, 1, 1, 2, -1, 'l_.str.20', 0),
        (2732, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2728, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2720, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2716, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2708, 2, 1, 1, 2, 1, '_panic', 0),
        (2700, 4, 0, 1, 2, -1, 'l_.str.19', 0),
        (2696, 3, 1, 1, 2, -1, 'l_.str.19', 0),
        (2684, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (2680, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (2672, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2668, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2660, 2, 1, 1, 2, 1, '_panic', 0),
        (2652, 4, 0, 1, 2, -1, 'l_.str.33', 0),
        (2648, 3, 1, 1, 2, -1, 'l_.str.33', 0),
        (2640, 4, 0, 1, 2, -1, 'l_.str.72', 0),
        (2636, 3, 1, 1, 2, -1, 'l_.str.72', 0),
        (2632, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2628, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2620, 2, 1, 1, 2, 1, '_panic', 0),
        (2612, 4, 0, 1, 2, -1, 'l_.str.32', 0),
        (2608, 3, 1, 1, 2, -1, 'l_.str.32', 0),
        (2600, 4, 0, 1, 2, -1, 'l_.str.72', 0),
        (2596, 3, 1, 1, 2, -1, 'l_.str.72', 0),
        (2592, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2588, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2580, 2, 1, 1, 2, 1, '_panic', 0),
        (2572, 4, 0, 1, 2, -1, 'l_.str.26', 0),
        (2568, 3, 1, 1, 2, -1, 'l_.str.26', 0),
        (2560, 4, 0, 1, 2, -1, 'l_.str.72', 0),
        (2556, 3, 1, 1, 2, -1, 'l_.str.72', 0),
        (2552, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2548, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2540, 2, 1, 1, 2, 1, '_panic', 0),
        (2532, 4, 0, 1, 2, -1, 'l_.str.25', 0),
        (2528, 3, 1, 1, 2, -1, 'l_.str.25', 0),
        (2520, 4, 0, 1, 2, -1, 'l_.str.72', 0),
        (2516, 3, 1, 1, 2, -1, 'l_.str.72', 0),
        (2512, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2508, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2500, 2, 1, 1, 2, 1, '_panic', 0),
        (2492, 4, 0, 1, 2, -1, 'l_.str.24', 0),
        (2488, 3, 1, 1, 2, -1, 'l_.str.24', 0),
        (2480, 4, 0, 1, 2, -1, 'l_.str.72', 0),
        (2476, 3, 1, 1, 2, -1, 'l_.str.72', 0),
        (2472, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2468, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2460, 2, 1, 1, 2, 1, '_panic', 0),
        (2452, 4, 0, 1, 2, -1, 'l_.str.68', 0),
        (2448, 3, 1, 1, 2, -1, 'l_.str.68', 0),
        (2440, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2436, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2432, 2, 1, 1, 2, 1, '_Assert', 0),
        (2424, 4, 0, 1, 2, -1, 'l_.str.39', 0),
        (2420, 3, 1, 1, 2, -1, 'l_.str.39', 0),
        (2416, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2412, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2408, 2, 1, 1, 2, 1, '_Assert', 0),
        (2400, 4, 0, 1, 2, -1, 'l_.str.38', 0),
        (2396, 3, 1, 1, 2, -1, 'l_.str.38', 0),
        (2392, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2388, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2384, 2, 1, 1, 2, 1, '_Assert', 0),
        (2376, 4, 0, 1, 2, -1, 'l_.str.37', 0),
        (2372, 3, 1, 1, 2, -1, 'l_.str.37', 0),
        (2368, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2364, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2360, 2, 1, 1, 2, 1, '_Assert', 0),
        (2352, 4, 0, 1, 2, -1, 'l_.str.16', 0),
        (2348, 3, 1, 1, 2, -1, 'l_.str.16', 0),
        (2344, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2340, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2336, 2, 1, 1, 2, 1, '_Assert', 0),
        (2328, 4, 0, 1, 2, -1, 'l_.str.16', 0),
        (2324, 3, 1, 1, 2, -1, 'l_.str.16', 0),
        (2320, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2316, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2312, 2, 1, 1, 2, 1, '_Assert', 0),
        (2304, 4, 0, 1, 2, -1, 'l_.str.31', 0),
        (2300, 3, 1, 1, 2, -1, 'l_.str.31', 0),
        (2296, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2292, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2288, 2, 1, 1, 2, 1, '_Assert', 0),
        (2280, 4, 0, 1, 2, -1, 'l_.str.30', 0),
        (2276, 3, 1, 1, 2, -1, 'l_.str.30', 0),
        (2272, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2268, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2264, 2, 1, 1, 2, 1, '_Assert', 0),
        (2256, 4, 0, 1, 2, -1, 'l_.str.29', 0),
        (2252, 3, 1, 1, 2, -1, 'l_.str.29', 0),
        (2248, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2244, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2240, 2, 1, 1, 2, 1, '_Assert', 0),
        (2232, 4, 0, 1, 2, -1, 'l_.str.17', 0),
        (2228, 3, 1, 1, 2, -1, 'l_.str.17', 0),
        (2224, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2220, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2136, 4, 0, 1, 2, -1, '_cluster_offsets', 0),
        (2132, 10, 0, 0, 2, -1, '', 40),
        (2132, 4, 0, 1, 2, -1, '_topology_info', 40),
        (2128, 3, 1, 1, 2, -1, '_cluster_offsets', 0),
        (2124, 10, 0, 0, 2, -1, '', 40),
        (2124, 3, 1, 1, 2, -1, '_topology_info', 40),
        (2120, 2, 1, 1, 2, 1, '_Assert', 0),
        (2112, 4, 0, 1, 2, -1, 'l_.str.36', 0),
        (2108, 3, 1, 1, 2, -1, 'l_.str.36', 0),
        (2104, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (2100, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (2092, 10, 0, 0, 2, -1, '', 40),
        (2092, 4, 0, 1, 2, -1, '_topology_info', 40),
        (2088, 10, 0, 0, 2, -1, '', 40),
        (2088, 3, 1, 1, 2, -1, '_topology_info', 40),
        (2056, 10, 0, 0, 2, -1, '', 4),
        (2056, 4, 0, 1, 2, -1, '_topology_info', 4),
        (2052, 10, 0, 0, 2, -1, '', 4),
        (2052, 3, 1, 1, 2, -1, '_topology_info', 4),
        (2040, 4, 0, 1, 2, -1, 'l_.str.69', 0),
        (2036, 3, 1, 1, 2, -1, 'l_.str.69', 0),
        (2032, 4, 0, 1, 2, -1, 'l_.str.67', 0),
        (2028, 3, 1, 1, 2, -1, 'l_.str.67', 0),
        (2004, 2, 1, 1, 2, 1, '_ml_readprop', 0),
        (1988, 4, 0, 1, 2, -1, 'l_.str.35', 0),
        (1984, 3, 1, 1, 2, -1, 'l_.str.35', 0),
        (1972, 2, 1, 1, 2, 1, '_ml_readprop', 0),
        (1964, 4, 0, 1, 2, -1, 'l_.str.34', 0),
        (1960, 3, 1, 1, 2, -1, 'l_.str.34', 0),
        (1900, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (1896, 4, 0, 1, 2, -1, 'l_.str.33', 0),
        (1892, 3, 1, 1, 2, -1, 'l_.str.33', 0),
        (1832, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (1812, 4, 0, 1, 2, -1, 'l_.str.32', 0),
        (1808, 3, 1, 1, 2, -1, 'l_.str.32', 0),
        (1780, 4, 0, 1, 2, -1, '_topology_info', 0),
        (1776, 3, 1, 1, 2, -1, '_topology_info', 0),
        (1688, 10, 0, 0, 2, -1, '', 12),
        (1688, 4, 0, 1, 2, -1, '_topology_info', 12),
        (1684, 10, 0, 0, 2, -1, '', 12),
        (1684, 3, 1, 1, 2, -1, '_topology_info', 12),
        (1668, 10, 0, 0, 2, -1, '', 12),
        (1668, 4, 0, 1, 2, -1, '_topology_info', 12),
        (1664, 10, 0, 0, 2, -1, '', 12),
        (1664, 3, 1, 1, 2, -1, '_topology_info', 12),
        (1644, 10, 0, 0, 2, -1, '', 32),
        (1644, 4, 0, 1, 2, -1, '_topology_info', 32),
        (1636, 10, 0, 0, 2, -1, '', 32),
        (1636, 3, 1, 1, 2, -1, '_topology_info', 32),
        (1560, 4, 0, 1, 2, -1, '_topology_info', 0),
        (1556, 3, 1, 1, 2, -1, '_topology_info', 0),
        (1124, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (1112, 4, 0, 1, 2, -1, 'l_.str.27', 0),
        (1108, 3, 1, 1, 2, -1, 'l_.str.27', 0),
        (1048, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (1044, 4, 0, 1, 2, -1, 'l_.str.26', 0),
        (1040, 3, 1, 1, 2, -1, 'l_.str.26', 0),
        (980, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (976, 4, 0, 1, 2, -1, 'l_.str.25', 0),
        (972, 3, 1, 1, 2, -1, 'l_.str.25', 0),
        (916, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (904, 4, 0, 1, 2, -1, 'l_.str.24', 0),
        (900, 3, 1, 1, 2, -1, 'l_.str.24', 0),
        (832, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (820, 4, 0, 1, 2, -1, 'l_.str.23', 0),
        (816, 3, 1, 1, 2, -1, 'l_.str.23', 0),
        (748, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (736, 4, 0, 1, 2, -1, 'l_.str.22', 0),
        (732, 3, 1, 1, 2, -1, 'l_.str.22', 0),
        (664, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (652, 4, 0, 1, 2, -1, 'l_.str.21', 0),
        (648, 3, 1, 1, 2, -1, 'l_.str.21', 0),
        (580, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (568, 4, 0, 1, 2, -1, 'l_.str.20', 0),
        (564, 3, 1, 1, 2, -1, 'l_.str.20', 0),
        (484, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (480, 4, 0, 1, 2, -1, 'l_.str.19', 0),
        (476, 3, 1, 1, 2, -1, 'l_.str.19', 0),
        (456, 2, 1, 1, 2, 1, '_ml_readprop', 0),
        (424, 4, 0, 1, 2, -1, 'l_.str.18', 0),
        (420, 3, 1, 1, 2, -1, 'l_.str.18', 0),
        (408, 10, 0, 0, 2, -1, '', 8),
        (408, 4, 0, 1, 2, -1, '_topology_info', 8),
        (404, 10, 0, 0, 2, -1, '', 8),
        (404, 3, 1, 1, 2, -1, '_topology_info', 8),
        (332, 4, 0, 1, 2, -1, '_cpu_config_correct', 0),
        (328, 3, 1, 1, 2, -1, '_cpu_config_correct', 0),
        (296, 2, 1, 1, 2, 1, '_strncmp', 0),
        (272, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (244, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0),
        (228, 10, 0, 0, 2, -1, '', 40),
        (228, 4, 0, 1, 2, -1, '_topology_info', 40),
        (224, 10, 0, 0, 2, -1, '', 40),
        (224, 3, 1, 1, 2, -1, '_topology_info', 40),
        (212, 10, 0, 0, 2, -1, '', 4),
        (212, 4, 0, 1, 2, -1, '_topology_info', 4),
        (208, 10, 0, 0, 2, -1, '', 4),
        (208, 3, 1, 1, 2, -1, '_topology_info', 4),
        (204, 4, 0, 1, 2, -1, 'l_.str.69', 0),
        (200, 3, 1, 1, 2, -1, 'l_.str.69', 0),
        (196, 4, 0, 1, 2, -1, 'l_.str.67', 0),
        (192, 3, 1, 1, 2, -1, 'l_.str.67', 0),
        (180, 2, 1, 1, 2, 1, '_SecureDTIterateEntries', 0),
        (160, 4, 0, 1, 2, -1, '_cluster_offsets', 0),
        (156, 3, 1, 1, 2, -1, '_cluster_offsets', 0),
        (140, 2, 1, 1, 2, 1, '_SecureDTInitEntryIterator', 0),
        (120, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0),
        (108, 4, 0, 1, 2, -1, 'l_.str.15', 0),
        (104, 3, 1, 1, 2, -1, 'l_.str.15', 0),
        (100, 4, 0, 1, 2, -1, '_cpu_config_correct', 0),
        (96, 3, 1, 1, 2, -1, '_cpu_config_correct', 0),
        (84, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (72, 4, 0, 1, 2, -1, 'l_.str.14', 0),
        (68, 3, 1, 1, 2, -1, 'l_.str.14', 0),
        (60, 2, 1, 1, 2, 1, '_PE_parse_boot_argn', 0),
        (40, 4, 0, 1, 2, -1, 'l_.str.13', 0),
        (36, 3, 1, 1, 2, -1, 'l_.str.13', 0),
    ),
    ('routines', '_ml_readprop'): (
        (220, 2, 1, 1, 2, 1, '_panic', 0),
        (208, 4, 0, 1, 2, -1, 'l_.str.70', 0),
        (204, 3, 1, 1, 2, -1, 'l_.str.70', 0),
        (196, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (192, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (116, 2, 1, 1, 2, 1, '_panic', 0),
        (104, 4, 0, 1, 2, -1, 'l_.str.71', 0),
        (100, 3, 1, 1, 2, -1, 'l_.str.71', 0),
        (96, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (92, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (28, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
    ),
    ('routines', '_ml_get_boot_cpu_number'): (
        (4, 10, 0, 0, 2, -1, '', 40),
        (4, 4, 0, 1, 2, -1, '_topology_info', 40),
        (0, 10, 0, 0, 2, -1, '', 40),
        (0, 3, 1, 1, 2, -1, '_topology_info', 40),
    ),
    ('routines', '_ml_get_max_cpu_number'): (
        (4, 10, 0, 0, 2, -1, '', 8),
        (4, 4, 0, 1, 2, -1, '_topology_info', 8),
        (0, 10, 0, 0, 2, -1, '', 8),
        (0, 3, 1, 1, 2, -1, '_topology_info', 8),
    ),
    ('routines', '_ml_init_timebase'): (
        (20, 6, 0, 1, 2, -1, '_RTClockData', 0),
        (16, 5, 1, 1, 2, -1, '_RTClockData', 0),
        (4, 6, 0, 1, 2, -1, '_percpu_slot_cpu_data', 0),
        (0, 5, 1, 1, 2, -1, '_percpu_slot_cpu_data', 0),
    ),
    ('routines', '_ml_io_map'): (
        (12, 2, 1, 1, 2, 0, '_io_map', 0),
    ),
    ('dt_reader', '_SecureDTInit'): (
        (100, 2, 1, 1, 2, 1, '_panic', 0),
        (84, 4, 0, 1, 2, -1, 'l_.str', 0),
        (80, 3, 1, 1, 2, -1, 'l_.str', 0),
        (72, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (68, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (48, 4, 0, 1, 2, -1, '_DTInitialized', 0),
        (40, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (36, 3, 1, 1, 2, -1, '_DTInitialized', 0),
        (32, 4, 0, 1, 2, -1, '_DTSize', 0),
        (24, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (12, 3, 1, 1, 2, -1, '_DTSize', 0),
        (8, 3, 1, 1, 2, -1, '_DTRootNode', 0),
    ),
    ('dt_reader', '_SecureDTFindEntry'): (
        (28, 2, 1, 1, 2, 0, '_find_entry', 0),
        (24, 4, 0, 1, 2, -1, '_startingP', 0),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (16, 3, 1, 1, 2, -1, '_startingP', 0),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0),
        (4, 4, 0, 1, 2, -1, '_DTInitialized', 0),
        (0, 3, 1, 1, 2, -1, '_DTInitialized', 0),
    ),
    ('dt_reader', '_find_entry'): (
        (560, 2, 1, 1, 2, 1, '_panic', 0),
        (548, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (544, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (540, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (536, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (528, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (520, 2, 1, 1, 2, 1, '_panic', 0),
        (508, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (504, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (500, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (496, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (492, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (484, 2, 1, 1, 2, 1, '_panic', 0),
        (464, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (460, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (452, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (448, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (444, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (436, 2, 1, 1, 2, 1, '_panic', 0),
        (424, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (420, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (416, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (412, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (408, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (396, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (392, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (380, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (376, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (264, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (252, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (240, 2, 1, 1, 2, 1, '_strcmp', 0),
        (220, 2, 1, 1, 2, 1, '_strcmp', 0),
        (216, 4, 0, 1, 2, -1, '_startingP', 0),
        (124, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (120, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (116, 4, 0, 1, 2, -1, '_startingP', 0),
        (92, 4, 0, 1, 2, -1, '_startingP', 0),
        (48, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (44, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (40, 4, 0, 1, 2, -1, '_startingP', 0),
        (36, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (32, 3, 1, 1, 2, -1, '_DTRootNode', 0),
        (28, 3, 1, 1, 2, -1, '_startingP', 0),
    ),
    ('dt_reader', '_SecureDTLookupEntry'): (
        (524, 2, 1, 1, 2, 1, '_panic', 0),
        (512, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (508, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (504, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (500, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (496, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (488, 2, 1, 1, 2, 1, '_panic', 0),
        (476, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (472, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (468, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (464, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (460, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (368, 2, 1, 1, 2, 1, '_SecureDTGetPropertyInternal', 0),
        (344, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (340, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (336, 2, 1, 1, 2, 1, '_skipTree', 0),
        (308, 2, 1, 1, 2, 1, '_strcmp', 0),
        (284, 2, 1, 1, 2, 1, '_SecureDTGetPropertyInternal', 0),
        (260, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (256, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (252, 2, 1, 1, 2, 1, '_skipProperties', 0),
        (228, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (212, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (116, 4, 0, 1, 2, -1, 'l_.str.4', 0),
        (112, 3, 1, 1, 2, -1, 'l_.str.4', 0),
        (68, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (52, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (48, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (40, 3, 1, 1, 2, -1, '_DTRootNode', 0),
        (32, 4, 0, 1, 2, -1, '_DTInitialized', 0),
        (28, 3, 1, 1, 2, -1, '_DTInitialized', 0),
    ),
    ('dt_reader', '_SecureDTInitEntryIterator'): (
        (24, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0),
        (4, 4, 0, 1, 2, -1, '_DTInitialized', 0),
        (0, 3, 1, 1, 2, -1, '_DTInitialized', 0),
    ),
    ('dt_reader', '_SecureDTIterateEntries'): (
        (188, 2, 1, 1, 2, 1, '_panic', 0),
        (176, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (172, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (168, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (164, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (160, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (120, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (112, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (104, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (92, 3, 1, 1, 2, -1, '_DTRootNode', 0),
        (88, 2, 1, 1, 2, 1, '_skipProperties', 0),
        (60, 2, 1, 1, 2, 1, '_skipTree', 0),
    ),
    ('dt_reader', '_SecureDTGetProperty'): (
        (20, 2, 1, 1, 2, 0, '_SecureDTGetPropertyInternal', 0),
        (12, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (8, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (4, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (0, 3, 1, 1, 2, -1, '_DTRootNode', 0),
    ),
    ('dt_reader', '_SecureDTGetPropertyInternal'): (
        (404, 2, 1, 1, 2, 1, '_panic', 0),
        (392, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (388, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (384, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (380, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (364, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (360, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (356, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (352, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (348, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (340, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (336, 2, 1, 1, 2, 1, '_panic', 0),
        (324, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (320, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (316, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (312, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (308, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (300, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (176, 2, 1, 1, 2, 1, '_strcmp', 0),
    ),
    ('dt_reader', '_skipProperties'): (
        (264, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (260, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (252, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (248, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (240, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (236, 2, 1, 1, 2, 1, '_panic', 0),
        (216, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (212, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (200, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (196, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (188, 2, 1, 1, 2, 1, '_panic', 0),
        (176, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (172, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (164, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (160, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (156, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (40, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (28, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (24, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0),
    ),
    ('dt_reader', '_skipTree'): (
        (136, 2, 1, 1, 2, 1, '_panic', 0),
        (124, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (120, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (116, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (112, 4, 0, 1, 2, -1, 'l_.str.1', 0),
        (108, 3, 1, 1, 2, -1, 'l_.str.1', 0),
        (48, 2, 1, 1, 2, 1, '_skipProperties', 0),
        (24, 4, 0, 1, 2, -1, '_DTEnd', 0),
        (20, 4, 0, 1, 2, -1, '_DTRootNode', 0),
        (16, 3, 1, 1, 2, -1, '_DTEnd', 0),
        (12, 3, 1, 1, 2, -1, '_DTRootNode', 0),
    ),
    ('loose_ends', '_flsll'): (
    ),
    ('arm_init', '_arm_init'): (
        (2736, 2, 1, 1, 2, 1, '_panic', 0),
        (2652, 4, 0, 1, 2, -1, 'l_.str.3', 0),
        (2648, 3, 1, 1, 2, -1, 'l_.str.3', 0),
        (2644, 4, 0, 1, 2, -1, 'l___FUNCTION__.arm_init', 0),
        (2640, 3, 1, 1, 2, -1, 'l___FUNCTION__.arm_init', 0),
        (2588, 4, 0, 1, 2, -1, 'l_.str', 0),
        (2584, 3, 1, 1, 2, -1, 'l_.str', 0),
        (2532, 2, 1, 1, 2, 1, '_Assert', 0),
        (2524, 4, 0, 1, 2, -1, 'l_.str.5', 0),
        (2520, 3, 1, 1, 2, -1, 'l_.str.5', 0),
        (2516, 4, 0, 1, 2, -1, 'l_.str', 0),
        (2512, 3, 1, 1, 2, -1, 'l_.str', 0),
        (1732, 2, 1, 1, 2, 1, '_thread_bootstrap', 0),
        (1700, 10, 0, 0, 2, -1, '', 8),
        (1700, 4, 0, 1, 2, -1, '_const_boot_args', 8),
        (1696, 10, 0, 0, 2, -1, '', 8),
        (1696, 3, 1, 1, 2, -1, '_const_boot_args', 8),
        (1688, 6, 0, 1, 2, -1, '_CpuDataEntries', 0),
        (1680, 6, 0, 1, 2, -1, '_excepstack_top', 0),
        (1672, 6, 0, 1, 2, -1, '_intstack_top', 0),
        (1668, 5, 1, 1, 2, -1, '_CpuDataEntries', 0),
        (1664, 5, 1, 1, 2, -1, '_excepstack_top', 0),
        (1660, 5, 1, 1, 2, -1, '_intstack_top', 0),
        (1648, 2, 1, 1, 2, 1, '_ml_get_max_cpu_number', 0),
        (1632, 6, 0, 1, 2, -1, '_master_cpu', 0),
        (1628, 5, 1, 1, 2, -1, '_master_cpu', 0),
        (1624, 2, 1, 1, 2, 1, '_ml_get_boot_cpu_number', 0),
        (1620, 2, 1, 1, 2, 1, '_ml_parse_cpu_topology', 0),
        (1612, 4, 0, 1, 2, -1, '_page_shift_user32', 0),
        (1604, 3, 1, 1, 2, -1, '_page_shift_user32', 0),
        (1600, 6, 0, 1, 2, -1, '_PAGE_SHIFT_CONST', 0),
        (1592, 5, 1, 1, 2, -1, '_PAGE_SHIFT_CONST', 0),
        (1584, 2, 1, 1, 2, 1, '_platform_stall_panic_or_spin', 0),
        (1572, 6, 0, 1, 2, -1, '_xnu_platform_stall_value', 0),
        (1564, 5, 1, 1, 2, -1, '_xnu_platform_stall_value', 0),
        (1548, 2, 1, 1, 2, 1, '_SecureDTGetProperty', 0),
        (1536, 4, 0, 1, 2, -1, 'l_.str.4', 0),
        (1532, 3, 1, 1, 2, -1, 'l_.str.4', 0),
        (1516, 2, 1, 1, 2, 1, '_SecureDTLookupEntry', 0),
        (1500, 4, 0, 1, 2, -1, 'l_.str.2', 0),
        (1496, 3, 1, 1, 2, -1, 'l_.str.2', 0),
        (1492, 2, 1, 1, 2, 1, '_configure_misc_apple_regs', 0),
        (1484, 2, 1, 1, 2, 1, '_configure_misc_apple_boot_args', 0),
        (1480, 2, 1, 1, 2, 1, '_wfe_timeout_init', 0),
        (1476, 2, 1, 1, 2, 1, '_wfe_timeout_configure', 0),
        (1472, 2, 1, 1, 2, 1, '_configure_timer_apple_regs', 0),
        (1468, 2, 1, 1, 2, 1, '_PE_init_platform', 0),
        (1456, 2, 1, 1, 2, 1, '_cpu_data_init', 0),
        (1448, 6, 0, 1, 2, -1, '_percpu_slot_cpu_data', 0),
        (1444, 4, 0, 1, 2, -1, '_BootArgs', 0),
        (1440, 5, 1, 1, 2, -1, '_percpu_slot_cpu_data', 0),
        (1436, 3, 1, 1, 2, -1, '_BootArgs', 0),
        (1432, 2, 1, 1, 2, 1, '_memcpy', 0),
        (1424, 4, 0, 1, 2, -1, '_const_boot_args', 0),
        (1420, 3, 1, 1, 2, -1, '_const_boot_args', 0),
        (1412, 6, 0, 1, 2, -1, '_vm_kernel_slide', 0),
        (1400, 5, 1, 1, 2, -1, '_vm_kernel_slide', 0),
        (100, 4, 0, 1, 2, -1, '_static_kernelcache', 0),
        (84, 3, 1, 1, 2, -1, '_static_kernelcache', 0),
        (76, 6, 0, 1, 2, -1, 'section$end$__TEXT$__thread_starts', 0),
        (72, 6, 0, 1, 2, -1, 'section$start$__TEXT$__thread_starts', 0),
        (64, 5, 1, 1, 2, -1, 'section$end$__TEXT$__thread_starts', 0),
        (60, 5, 1, 1, 2, -1, 'section$start$__TEXT$__thread_starts', 0),
        (48, 6, 0, 1, 2, -1, '__mh_execute_header', 0),
        (44, 5, 1, 1, 2, -1, '__mh_execute_header', 0),
        (40, 2, 1, 1, 2, 1, '_arm_set_kernel_tbi', 0),
    ),
}

FUNC_OWNER = {name: obj for obj, name in FUNCTIONS}
DATA_OWNER = {w[0]: w[1] for w in W_SYMBOLS if w[5] == 'obj'}
TEST_DATA = {w[0] for w in W_SYMBOLS if w[5] == 'test'}
GLOBAL_TARGETS = (set(STOPS) | set(SYNTHETIC) | set(TEST_ADDR) | set(TEST_DATA)
                  | set(ALIASES) | set(ALIASES.values()) | set(FUNC_OWNER)
                  | {w[0] for w in W_SYMBOLS})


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
            for rel, kind, pcrel, ext, width, branch, target, addend in recs:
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
            for rel, kind, pcrel, ext, width, branch, target, addend in recs:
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
            if sec['sect'] != '__text' or sec['seg'] != '__TEXT' or sec['size'] != 0x124:
                raise ValueError('Unexpected strnlen text layout')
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
                actual.append((off - base, ADDEND, 0, 0, 2, -1, '', value))
                continue
            if low >= len(m['syms']):
                raise ValueError('Bad symbol index in ' + key[1])
            sym = m['syms'][low]
            actual.append((off - base, kind, pcrel, extern, width,
                           1 if (kind == 2 and struct.unpack_from(
                               '<I', m['data'], m['sections'][0]['offset'] + off)[0]
                                 & 0x80000000) else (0 if kind == 2 else -1),
                           sym['name'], 0))
        # Fallback: addends are folded into the site below, but the table
        # sequence keeps the ADDEND row exactly where the object has it.
        resolved = []
        addend_at = {}
        for i, rec in enumerate(contract):
            rel, kind, pcrel, extern, width, branch, target, addend = rec
            if kind == ADDEND:
                if i + 1 >= len(contract):
                    raise ValueError('Trailing ADDEND in contract')
                nxt = contract[i + 1]
                if nxt[0] != rel or nxt[1] in (ADDEND, BRANCH26) or nxt[7] != addend:
                    raise ValueError('ADDEND is not adjacent to its site')
                if rel in addend_at:
                    raise ValueError('Duplicate ADDEND in contract')
                addend_at[rel] = addend
            elif kind in (PAGE21, PAGEOFF12, GOT_PAGE21, GOT_PAGEOFF12):
                if addend != addend_at.get(rel, 0):
                    raise ValueError('Addend mismatch in contract')
            else:
                if addend:
                    raise ValueError('Unexpected addend in contract')
        if len(actual) != len(contract):
            raise ValueError('Relocation record count mismatch in ' + key[1])
        seen = set()
        for index, (got, want) in enumerate(zip(actual, contract)):
            if got[0] != want[0] or got[1] != want[1]:
                raise ValueError('Relocation mismatch in %s at record %d' % (key[1], index))
            if got[1] == ADDEND:
                if got[6] != want[6] or got[7] != want[7]:
                    raise ValueError('ADDEND mismatch in ' + key[1])
                continue
            if want[5] != -1 and want[0] in seen:
                raise ValueError('Duplicate relocation site in ' + key[1])
            seen.add(want[0])
            if (want[3], want[4]) != (1, 2):
                raise ValueError('Invalid relocation width/extern in ' + key[1])
            if want[1] == BRANCH26 and (want[2] != 1 or want[5] not in (0, 1)):
                raise ValueError('Invalid branch relocation in ' + key[1])
            if want[1] == PAGE21 and want[2] != 1:
                raise ValueError('PAGE21 must be PC-relative in ' + key[1])
            if want[1] == PAGEOFF12 and want[2] != 0:
                raise ValueError('PAGEOFF12 must not be PC-relative in ' + key[1])
            if want[1] == GOT_PAGE21 and want[2] != 1:
                raise ValueError('GOT_PAGE21 must be PC-relative in ' + key[1])
            if want[1] == GOT_PAGEOFF12 and want[2] != 0:
                raise ValueError('GOT_PAGEOFF12 must not be PC-relative in ' + key[1])
            if got[6] != want[6] or got[5] != want[5] or got[2] != want[2] \
                    or got[3] != want[3] or got[4] != want[4]:
                raise ValueError('Relocation fields mismatch in ' + key[1])
        # Check the symbol table entry referred to by each relocation.
        reloc_by_site = {}
        for item in m['relocs'][1]:
            off, kind, extern, width, pcrel, low = item
            if kind == -1 or kind == ADDEND or not any(a <= off < b for a, b in spans):
                continue
            reloc_by_site[off - base] = low
        for rec in contract:
            rel, kind, pcrel, extern, width, branch, target, addend = rec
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
        rel, kind, pcrel, extern, width, branch, target, addend = rec
        sec = m['sections'][0]
        if off < 0 or off + 4 > sec['size']:
            raise ValueError('Instruction outside text')
        word, = struct.unpack_from('<I', m['data'], sec['offset'] + off)
        dec = decode_insn(word)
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
            form = word & 0xffc00000
            if form not in PAGE_OFF_SCALE:
                raise ValueError('PAGEOFF12 site has unsupported opcode')
            if kind == GOT_PAGEOFF12 and target not in self.got:
                raise ValueError('GOT target not declared: ' + target)

    def check_edges(self, modules, key):
        obj, name = key
        base, m, text, sec, spans, entries, addrs = self.unit_instructions(modules, key)
        text_off = sec['offset']
        sites = {}
        for rec in RELOC_CONTRACT[key]:
            rel, kind, pcrel, extern, width, branch, target, addend = rec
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
                rel, kind, pcrel, extern, width, branch, target, addend = site
                word = word_at(off)
                if kind in (PAGE21, GOT_PAGE21):
                    new[word & 31] = (target, kind, addend)
                elif kind in (PAGEOFF12, GOT_PAGEOFF12):
                    bn = (word >> 5) & 31
                    if bn not in st:
                        raise ValueError('PAGEOFF12 without page base at %#x' % (off - base))
                    pt, pk, pa = st[bn]
                    if pt != target or pa != addend or (pk == GOT_PAGE21) != (kind == GOT_PAGEOFF12):
                        raise ValueError('Page/base mismatch at %#x' % (off - base))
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
        form = insn & 0xffc00000
        if form not in PAGE_OFF_SCALE:
            raise ValueError('Unsupported PAGEOFF12 opcode')
        scale = PAGE_OFF_SCALE[form]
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
            if (raw & 0xffc00000) not in PAGE_OFF_SCALE:
                raise ValueError('Patched PAGEOFF form changed')
            if ((raw ^ patched) & ~0x003ffc00) != 0:
                raise ValueError('PAGEOFF patch touched reserved bits')
            scale = PAGE_OFF_SCALE[patched & 0xffc00000]
            low = ((patched >> 10) & 0xfff) * scale
            if low != (target_off & 0xfff):
                raise ValueError('Patched PAGEOFF target mismatch')

    def patch_unit(self, key, image_base, source, case):
        out = bytearray(source)
        obj, name = key
        for rec in RELOC_CONTRACT[key]:
            rel, kind, pcrel, extern, width, branch, target, addend = rec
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
                rel, kind, pcrel, extern, width, branch, target, addend = rec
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


def stop_table_bytes():
    out = bytearray()
    for k in range(1, STOP_COUNT + 1):
        row = STOP_TABLE + 8 * (k - 1)
        movz = 0x52800000 | ((k & 0xffff) << 5) | 16
        delta = STOP_ENTRY - (row + 4)
        branch = 0x14000000 | ((delta // 4) & 0x3ffffff)
        out += struct.pack('<II', movz, branch)
    return bytes(out)


def harness_bytes():
    stop = stop_table_bytes() + bytes(0x8)
    pinned = bytes.fromhex(HARNESS_HEX)
    if len(pinned) != REPORT - TRAP:
        raise ValueError('Harness constant length mismatch')
    return stop + pinned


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
    """Independent host model for one scenario (never reads generator results)."""

    def __init__(self, case):
        if case not in CASES:
            raise ValueError('Unknown scenario ' + case)
        self.case = case
        self._objs = {}
        self._walk_cache = {}
        self.place()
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

    # ---- independent placement ------------------------------------------
    def module(self, obj):
        if obj not in self._objs:
            self._objs[obj] = parse_macho(read_blob('out/xnu-objects/%s.o' % obj))
        return self._objs[obj]

    def place(self):
        code = bytearray()
        self.func = {}
        self.spans = []
        cursor = CODE
        for obj, name in FUNCTIONS:
            m = self.module(obj)
            if obj == 'strnlen':
                sec = m['sections'][0]
                if sec['sect'] != '__text' or sec['size'] != 0x124 or sec['offset'] == 0:
                    raise ValueError('Unexpected strnlen section')
                blob = m['data'][sec['offset']:sec['offset'] + 0x124]
                pad = align_up(cursor, 16) - cursor
                code += struct.pack('<I', 0xd503201f) * (pad // 4)
                cursor += pad
                self.func['_strnlen'] = cursor + 0x20
                self.func['_strlen'] = cursor + 0xc0
                code += blob
                self.spans += [(cursor + 0x20, cursor + 0xc0), (cursor + 0xc0, cursor + 0x124)]
                cursor += len(blob)
                continue
            start, end, sec = function_span(m, name)
            blob = m['data'][sec['offset'] + start:sec['offset'] + end]
            pad = align_up(cursor, 16) - cursor
            code += struct.pack('<I', 0xd503201f) * (pad // 4)
            cursor += pad
            self.func[name] = cursor
            self.spans.append((cursor, cursor + len(blob)))
            code += blob
            cursor += len(blob)
        self.func['_memmove'] = self.func['_memcpy']
        self.literal = {}
        for obj, sym in sorted({(key[0], rec[6]) for key, recs in RELOC_CONTRACT.items()
                                for rec in recs
                                if rec[1] != ADDEND and rec[6] not in GLOBAL_TARGETS}):
            m = self.module(obj)
            s, sec, off = find_symbol(m, sym, kinds=(0xe,))
            if sec['sect'] == '__cstring':
                end = m['data'].index(b'\0', sec['offset'] + off)
                blob = m['data'][sec['offset'] + off:end + 1]
            elif sec['sect'] == '__literal16':
                blob = m['data'][sec['offset'] + off:sec['offset'] + off + 16]
            else:
                raise ValueError('Unsupported literal section')
            pad = align_up(cursor, 16) - cursor
            code += b'\x00' * pad
            cursor += pad
            self.literal[(obj, sym)] = cursor
            code += blob
            cursor += len(blob)
        self.code_end = CODE + len(code)
        if self.code_end > WINDOW:
            raise ValueError('XNU code exceeds budget')
        self.raw_code = bytes(code)
        self.data_off = {}
        cur = WINDOW
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            cur = align_up(cur, alignment)
            self.data_off[name] = cur - WINDOW
            cur += width
        self.window_end = cur
        if self.window_end > BUF:
            raise ValueError('Window exceeds budget')
        self.got_names = GOT_NAMES
        self.got_off = {name: GOT + 8 * i for i, name in enumerate(GOT_NAMES)}
        if GOT + 8 * len(self.got_names) > EMPTY:
            raise ValueError('GOT exceeds budget')
        self.patched_code = self.patch_code()
        self.arminit_blocks = {case: self.patch_arminit(case) for case in CASES}
        self.vector_table = vector_bytes()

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

    def site_target(self, obj, sym, addend):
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
        return base + addend

    def encode_word(self, insn, pc_off, target_off, kind, branch):
        if kind == BRANCH26:
            if (1 if insn & 0x80000000 else 0) != branch:
                raise ValueError('Branch flag mismatch')
            delta = target_off - pc_off
            if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
                raise ValueError('Branch range')
            return (insn & 0xfc000000) | ((delta // 4) & 0x3ffffff)
        if kind in (PAGE21, GOT_PAGE21):
            pages = (target_off >> 12) - (pc_off >> 12)
            if not -(1 << 20) <= pages < (1 << 20):
                raise ValueError('Page range')
            return (insn & 0x9f00001f) | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5)
        form = insn & 0xffc00000
        if form not in PAGE_OFF_SCALE:
            raise ValueError('Pageoff opcode')
        scale = PAGE_OFF_SCALE[form]
        imm = target_off & 0xfff
        if imm % scale:
            raise ValueError('Pageoff alignment')
        imm //= scale
        if imm >= 4096:
            raise ValueError('Pageoff overflow')
        return (insn & 0xffc003ff) | (imm << 10)

    def patch_code(self):
        out = bytearray(self.raw_code)
        for key, recs in RELOC_CONTRACT.items():
            if key == ('arm_init', '_arm_init'):
                continue
            base = self.func[key[1]] if key[1] != '_strlen' else self.func['_strlen'] - 0xc0
            for rel, kind, pcrel, extern, width, branch, target, addend in recs:
                if kind == ADDEND:
                    continue
                target_off = self.got_off[target] if kind in (GOT_PAGE21, GOT_PAGEOFF12) \
                    else self.site_target(key[0], target, addend)
                pc_off = base + rel
                insn, = struct.unpack_from('<I', out, pc_off - CODE)
                struct.pack_into('<I', out, pc_off - CODE,
                                 self.encode_word(insn, pc_off, target_off, kind, branch))
        return bytes(out)

    def patch_arminit(self, case):
        m = self.module('arm_init')
        _, sec, base = find_symbol(m, '_arm_init')
        text = sec['offset']
        out = bytearray(b'\x00' * A_SIZE)
        cover = bytearray(A_SIZE)
        for a, b in A_RANGES:
            out[a:b] = m['data'][text + base + a:text + base + b]
            cover[a:b] = b'\x01' * (b - a)
        for i in range(0, A_SIZE, 4):
            if not any(cover[i:i + 4]):
                struct.pack_into('<I', out, i, 0xd4200000)
        for rel, kind, pcrel, extern, width, branch, target, addend in \
                RELOC_CONTRACT[('arm_init', '_arm_init')]:
            if kind == ADDEND:
                continue
            extra = 2 if case == 'arminitreloc' and (rel, target) in (
                (0x5d8, 'l_.str.2'), (0x5dc, 'l_.str.2')) else 0
            if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                target_off = self.got_off[target]
            else:
                target_off = self.site_target('arm_init', target, addend + extra)
            pc_off = A_OFF + rel
            insn, = struct.unpack_from('<I', out, rel)
            struct.pack_into('<I', out, rel,
                             self.encode_word(insn, pc_off, target_off, kind, branch))
        return bytes(out)

    def got_values(self, case):
        values = {}
        for name in GOT_NAMES:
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
        return values

    def got_bytes(self, case):
        out = bytearray()
        for name in GOT_NAMES:
            out += struct.pack('<Q', self.got_values(case)[name])
        return bytes(out)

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
        stop_table = STOP_TABLE
        img = bytearray(stop_table)
        def put(off, blob):
            if off + len(blob) > len(img):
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
        put(A_OFF, self.arminit_blocks[self.case])
        put(CODE, self.patched_code)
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
            'arminit': self.hash_bytes(self.arminit_blocks[self.case]),
            'code': self.hash_bytes(self.patched_code),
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

    def ignorable_ok(self, pc):
        if RAM <= pc < RAM + IMAGE_END:
            off = pc - RAM
            return (ENTRY <= off < ENTRY + ENTRY_SIZE or
                    START <= off < START + len(self.start_text) or
                    TTB <= off < TTB + 16 or
                    IDENTITY <= off < IDENTITY_END or
                    REPORT_END <= off < REPORT_END + 8 or
                    REPORT <= off < IMAGE_END)
        if V <= pc < V + IMAGE_END:
            off = pc - V
            if any(a <= off < b for a, b in self.spans):
                return True
            if any(A_OFF + a <= off < A_OFF + b for a, b in A_RANGES):
                return True
            return TRAP <= off < REPORT
        return False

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
    def reverse_check(self, image):
        for key, recs in RELOC_CONTRACT.items():
            if key == ('arm_init', '_arm_init'):
                base = A_OFF
            elif key[1] == '_strlen':
                base = self.func['_strlen'] - 0xc0
            else:
                base = self.func[key[1]]
            for rel, kind, pcrel, extern, width, branch, target, addend in recs:
                if kind == ADDEND:
                    continue
                if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                    target_off = self.got_off[target]
                else:
                    extra = 2 if (self.case == 'arminitreloc' and
                                  key == ('arm_init', '_arm_init') and
                                  (rel, target) in ((0x5d8, 'l_.str.2'),
                                                    (0x5dc, 'l_.str.2'))) else 0
                    target_off = self.site_target(key[0], target, addend + extra)
                pc_off = base + rel
                word, = struct.unpack('<I', _read_image(image, RAM + pc_off, 4))
                if kind == BRANCH26:
                    if (word & 0x7c000000) != 0x14000000 or \
                            (1 if word & 0x80000000 else 0) != branch:
                        raise ValueError('Linked branch opcode mismatch at %#x' % pc_off)
                    imm = word & 0x3ffffff
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    if pc_off + imm * 4 != target_off:
                        raise ValueError('Linked branch target mismatch at %#x' % pc_off)
                elif kind in (PAGE21, GOT_PAGE21):
                    if (word & 0x9f000000) != 0x90000000:
                        raise ValueError('Linked ADRP opcode mismatch at %#x' % pc_off)
                    pages = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
                    if pages & (1 << 20):
                        pages -= 1 << 21
                    page_base = ((pc_off >> 12) + pages) << 12
                    if page_base != (target_off & ~0xfff):
                        raise ValueError('Linked ADRP target mismatch at %#x' % pc_off)
                else:
                    form = word & 0xffc00000
                    if form not in PAGE_OFF_SCALE:
                        raise ValueError('Linked PAGEOFF opcode mismatch at %#x' % pc_off)
                    scale = PAGE_OFF_SCALE[form]
                    low = ((word >> 10) & 0xfff) * scale
                    if low != (target_off & 0xfff):
                        raise ValueError('Linked PAGEOFF target mismatch at %#x' % pc_off)
        for name in GOT_NAMES:
            value, = struct.unpack('<Q', _read_image(image, RAM + self.got_off[name], 8))
            if value != self.got_values(self.case)[name]:
                raise ValueError('Linked GOT slot mismatch: ' + name)
        for (obj, name), specs in DATA_RELOC_CONTRACT.items():
            base = self.data_off[name]
            for rel, kind, target, declared in specs:
                value, = struct.unpack('<Q', _read_image(image, RAM + WINDOW + base + rel, 8))
                target_addr = V + WINDOW + self.data_off[target]
                expected_ptr = int.from_bytes(
                    self.initial_window[base + rel:base + rel + 8], 'little')
                if value != expected_ptr:
                    raise ValueError('Linked data pointer mismatch in ' + name)
                if value - target_addr != declared:
                    raise ValueError('Linked data addend mismatch in ' + name)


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


def check_elf(elf, case, expectation):
    data = Path(elf).read_bytes() if isinstance(elf, (str, Path)) else bytes(elf)
    if expectation.case != case:
        raise ValueError('Scenario mismatch')
    image = load_elf(data)
    if image['entry'] != RAM + ENTRY:
        raise ValueError('Unexpected ELF entry')
    read = image['read']
    expected = expectation.expected_low_image()
    actual = read(RAM, STOP_TABLE)
    if actual != expected:
        for index, (a, b) in enumerate(zip(actual, expected)):
            if a != b:
                raise ValueError('Low image mismatch at offset %#x' % index)
        raise ValueError('Low image length mismatch')
    harness = harness_bytes()
    if read(RAM + STOP_TABLE, REPORT - STOP_TABLE) != harness:
        raise ValueError('Stop table or harness code mismatch')
    report = read(RAM + REPORT, image['end'] - (RAM + REPORT))
    for marker in (b'ARM-INIT-BEGIN\n', b'DATA-BEGIN\n', b'DATA-END\n', b'ARM-INIT-END\n'):
        if marker not in report:
            raise ValueError('Report program missing its frame strings')
    if not any(report[:64]):
        raise ValueError('Report program is empty')
    expectation.reverse_check(image)
    return image


def generate_elf(case, layout, tree, start_text, entry, tcr):
    args = case_args(tree, case)
    arm_block = layout.patched_arminit(case)
    code = layout.patched_code()
    got = bytearray()
    for name in layout.got_names:
        got += struct.pack('<Q', layout.got_values(case)[name])
    ttb = helper(read_blob('out/xnu-objects/machine.o'))
    if len(ttb) != 16:
        raise ValueError('Unexpected TTBY helper')
    OUT.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'early/arminit.S').read_text()
    includes = {
        'start.inc': start_text, 'ttb.inc': ttb, 'args.inc': args, 'tree.inc': tree,
        'arm_block.inc': arm_block, 'code.inc': code, 'win.inc': bytes(layout.win),
        'got.inc': bytes(got),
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
    base_low = loaded[CASES[0]]['read'](RAM, STOP_TABLE)
    base_expected = expectations[CASES[0]].expected_low_image()
    base_harness = loaded[CASES[0]]['read'](RAM + STOP_TABLE, REPORT - STOP_TABLE)
    for case in CASES[1:]:
        this_low = loaded[case]['read'](RAM, STOP_TABLE)
        diff = {i for i, (a, b) in enumerate(zip(this_low, base_low)) if a != b}
        exp_diff = {i for i, (a, b) in enumerate(zip(
            expectations[case].expected_low_image(), base_expected)) if a != b}
        if diff != exp_diff:
            raise ValueError('Scenario injection differs from the model: ' + case)
        if loaded[case]['read'](RAM + STOP_TABLE, REPORT - STOP_TABLE) != base_harness:
            raise ValueError('Scenario harness differs: ' + case)
    build_manifest.finish('arminit', outputs)


# ---- serial frame ----------------------------------------------------------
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
    def __init__(self, pcs, cancels, rewinds, lines):
        self.pcs = pcs
        self.cancels = cancels
        self.rewinds = rewinds
        self.lines = lines


class _Probe:
    def __init__(self, points):
        self.points = points
        self.seen = []

    def get(self, pc):
        self.seen.append(pc)
        return self.points.get(pc)


def parse_trace(text, points):
    if not isinstance(text, str) or not text.endswith('\n') or '\r' in text:
        raise ValueError('Trace text is incomplete')
    lines = text[:-1].split('\n')
    if not lines:
        raise ValueError('Empty execution trace')
    cancels = 0
    rewinds = 0
    parsed = []
    for index, line in enumerate(lines):
        if not line:
            raise ValueError('Blank trace line')
        r = REWIND_LINE.match(line)
        if r:
            pc = int(r.group(1), 16)
            if not RAM + REPORT <= pc < RAM + IMAGE_END:
                raise ValueError('TB rewind outside the report program')
            if index + 1 >= len(lines):
                raise ValueError('Trailing TB rewind line')
            nxt = TRACE_LINE.match(lines[index + 1])
            if not nxt or int(nxt.group(4), 16) != pc:
                raise ValueError('TB rewind does not match the next entry')
            rewinds += 1
            parsed.append(('rewind', pc))
            continue
        m = TRACE_LINE.match(line)
        if m:
            cpu = int(m.group(1))
            if cpu != 0:
                raise ValueError('Trace event on unexpected CPU')
            pc = int(m.group(4), 16)
            if index + 1 < len(lines):
                s = STOP_LINE.match(lines[index + 1])
                if s:
                    if s.group(1).lower() != m.group(2).lower() or int(s.group(2), 16) != pc:
                        raise ValueError('Mismatched TB chain cancellation')
                    cancels += 1
            parsed.append(('trace', pc))
            continue
        s = STOP_LINE.match(line)
        if s:
            prev = TRACE_LINE.match(lines[index - 1]) if index else None
            if not prev or prev.group(2).lower() != s.group(1).lower() or \
                    int(prev.group(4), 16) != int(s.group(2), 16):
                raise ValueError('Orphan TB chain cancellation')
            continue
        raise ValueError('Unexpected trace line: ' + line[:80])
    probe = _Probe(points)
    events = xnu_smp.trace_events(text, probe)
    if len(events) != len(probe.seen):
        raise ValueError('Trace event projection mismatch')
    for cpu, _ in events:
        if cpu != 0:
            raise ValueError('Trace event on unexpected CPU')
    return TraceData(probe.seen, cancels, rewinds, len(lines))


def verify_trace(trace, expectation, points=None):
    points = points if points is not None else expectation.observation_points()
    if isinstance(trace, str):
        trace = parse_trace(trace, points)
    end_pc = RAM + REPORT_END
    observed = []
    ended = False
    if expectation.case in NEGATIVE_CASES:
        forbidden = {V + A_OFF + ARM_INIT_BURST, RAM + A_OFF + ARM_INIT_BURST,
                     expectation.stop_addr('_thread_bootstrap')}
    else:
        forbidden = set()
    for index, pc in enumerate(trace.pcs):
        if ended:
            raise ValueError('TB entry after the end marker')
        if pc in forbidden:
            raise ValueError('Forbidden endpoint observed at %#x' % pc)
        if pc in points:
            observed.append(pc)
            if pc == end_pc:
                ended = True
        elif not expectation.ignorable_ok(pc):
            raise ValueError('Unexpected TB entry at %#x (entry %d)' % (pc, index))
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


def _signal_stderr(pid):
    return re.compile(
        r'^qemu-system-aarch64: terminating on signal 15 from pid %d'
        r'(?: \([^\n()]{1,64}\))?\n$' % pid)


def boot(case, *, timeout=30):
    if case not in CASES:
        raise ValueError('Unknown scenario ' + case)
    target = 'out/virt/' + case + '.elf'
    image = build_manifest.require([target])[target]
    expectation = Expectation(case)
    points = expectation.observation_points()
    image_bytes = image.read_bytes()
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
    terminated_ok = False
    child = None
    sel = None
    try:
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 stdin=subprocess.DEVNULL)
        sel = selectors.DefaultSelector()
        for stream in (child.stdout, child.stderr):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ)
        frame_end = False
        trace_end = False
        returncode = None
        while True:
            now = time.monotonic()
            if now >= deadline:
                raise ValueError('QEMU run timed out')
            polled = child.poll()
            if polled is not None:
                returncode = polled
                break
            if not frame_end and marker in out:
                frame_end = True
            if not trace_end:
                trace_end = _trace_has_end(trace_path, RAM + REPORT_END)
            if frame_end and trace_end and not sig_sent:
                child.send_signal(signal.SIGTERM)
                sig_sent = True
                sig_time = now
            if sig_sent and now - sig_time > 5:
                raise ValueError('QEMU did not exit after SIGTERM')
            for key, _ in sel.select(0.02):
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                if stream is child.stdout:
                    out.extend(chunk)
                    if len(out) > cap_out:
                        raise ValueError('QEMU stdout overflow')
                else:
                    err.extend(chunk)
                    if len(err) > cap_err:
                        raise ValueError('QEMU stderr overflow')
        # The process exited; drain remaining bytes with the deadline.
        while time.monotonic() < deadline:
            pending = False
            for stream in (child.stdout, child.stderr):
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except (BlockingIOError, OSError):
                    continue
                if chunk:
                    pending = True
                    if stream is child.stdout:
                        out.extend(chunk)
                        if len(out) > cap_out:
                            raise ValueError('QEMU stdout overflow')
                    else:
                        err.extend(chunk)
                        if len(err) > cap_err:
                            raise ValueError('QEMU stderr overflow')
            if not pending:
                break
        if returncode != 0:
            raise ValueError('Unexpected QEMU exit status')
        if err:
            try:
                stderr = err.decode('ascii', errors='strict')
            except UnicodeDecodeError:
                raise ValueError('QEMU diagnostic is not ASCII') from None
            if not sig_sent or not _signal_stderr(os.getpid()).match(stderr):
                raise ValueError('Unexpected QEMU termination diagnostic')
            terminated_ok = True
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
        trace_bytes = trace_path.read_bytes()
        try:
            trace_text = trace_bytes.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('Trace file is not ASCII') from None
        if not trace_text.strip():
            raise ValueError('Empty execution trace')
        trace = parse_trace(trace_text, points)
        events = verify_trace(trace, expectation, points)
        values, window = verify_frame(text, expectation)
        (ROOT / 'out' / f'arminit-{case}.log').write_text(text)
        return RunResult(case, values, window, events,
                         'signal' if terminated_ok else 'exit', returncode, trace)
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
