// Included after the pinned platform source in the QEMU-only translation unit.
// The host supplies only known-good ADT layouts. Never execute the frequency
// divisions with a missing, zero, over-wide or ambiguous input.
clock_frequency_info_t gPEClockFrequencyInfo;
unsigned long results[25];

static unsigned long read_hz(DTEntry node, const char *name)
{
    const void *value = NULL;
    unsigned size = 0;
    if (SecureDTGetProperty(node, name, &value, &size) != kSuccess ||
        (size != 4 && size != 8))
        return 0;
    unsigned long hz = 0;
    const unsigned char *raw = value;
    for (unsigned i = 0; i < size; ++i)
        hz |= (unsigned long)raw[i] << (8*i);
    return hz;
}

void identify_probe(boot_args *args)
{
    DTEntry root, node;
    OpaqueDTEntryIterator iter;
    unsigned count = 0, running = 0, index = 0;
    unsigned long timer = 0, bus = 0, cpu = 0;
    results[0] = (unsigned long)args;
    results[1] = (unsigned long)args->deviceTreeP;
    results[2] = args->deviceTreeLength;
    if (SecureDTLookupEntry(NULL, "/cpus", &root) != kSuccess ||
        SecureDTInitEntryIterator(root, &iter) != kSuccess)
        return;
    while (SecureDTIterateEntries(&iter, &node) == kSuccess) {
        const void *state = NULL;
        unsigned size = 0;
        ++count;
        if (SecureDTGetProperty(node, "state", &state, &size) != kSuccess ||
            size != sizeof("running") || __builtin_strncmp(state, "running", sizeof("running")))
            continue;
        ++running;
        index = count - 1;
        timer = read_hz(node,"timebase-frequency");
        bus = read_hz(node,"bus-frequency");
        cpu = read_hz(node,"clock-frequency");
    }
    results[3] = count;
    results[4] = running;
    results[5] = index;
    results[6] = timer;
    results[7] = bus;
    results[8] = cpu;
    results[9] = pe_arm_get_soc_base_phys();
    if (count != 8 || running != 1 || !results[9] || !timer || timer > 0xffffffffUL ||
        !bus || bus > 0xffffffffUL || !cpu || cpu > 0xffffffffUL)
        return;
    pe_identify_machine(args);
    results[10] = 1;
    const clock_frequency_info_t *info = &gPEClockFrequencyInfo;
    results[11] = info->timebase_frequency_hz;
    results[12] = info->dec_clock_rate_hz;
    results[13] = info->bus_frequency_hz;
    results[14] = info->cpu_frequency_hz;
    results[15] = info->bus_clock_rate_hz;
    results[16] = info->cpu_clock_rate_hz;
    results[17] = info->bus_to_cpu_rate_num;
    results[18] = info->bus_to_cpu_rate_den;
    results[19] = info->bus_to_dec_rate_num;
    results[20] = info->bus_to_dec_rate_den;
    results[21] = info->bus_frequency_min_hz;
    results[22] = info->bus_frequency_max_hz;
    results[23] = info->cpu_frequency_min_hz;
    results[24] = info->cpu_frequency_max_hz;
}
