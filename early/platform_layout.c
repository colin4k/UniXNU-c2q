// Offsets read by platform.S, checked against this build's actual XNU headers.
#include <arm/cpu_data_internal.h>
#include <pexpert/pexpert.h>
#define AT(type, field, byte) _Static_assert(__builtin_offsetof(type, field)==byte, #field)
AT(cpu_data_t, cpu_flags, 2);
AT(cpu_data_t, cpu_signal, 0x40);
AT(cpu_data_t, cpu_base_timebase, 0x50);
AT(cpu_data_t, cpu_decrementer, 0x64);
AT(cpu_data_t, cpu_get_decrementer_func, 0x68);
AT(cpu_data_t, cpu_set_decrementer_func, 0x70);
AT(cpu_data_t, rtcPop, 0x100);
AT(cpu_data_t, rtclock_datap, 0x150);
AT(cpu_data_t, cpu_sleep_token, 0x1cc);
AT(cpu_data_t, cpu_pmap_cpu_data.cpu_number, 0x280);
AT(PE_state_t, initialized, 0);
AT(PE_state_t, video.v_pixelFormat, 0x38);
AT(PE_state_t, deviceTreeHead, 0x98);
AT(PE_state_t, bootArgs, 0xa0);
AT(PE_state_t, deviceTreeSize, 0xa8);
