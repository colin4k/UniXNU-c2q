enum { PORT_TIMEOUT_MS = 4, DUAL_SEND_COUNT = MACH_PORT_QLIMIT_DEFAULT+2, CHAIN_SEND_COUNT };
struct port_clock {
    uint64_t (*now)(void);
    uint64_t ticks_per_ms, deadline;
    unsigned expire;
};

// IPC runs at the kernel alias. The callback keeps scheduling and the
// per-CPU run queue at the same identity alias as Switch_context.
enum port_action { PORT_PREPARE, PORT_WAIT, PORT_BLOCK, PORT_FIND, PORT_RESUME, PORT_SPACE, PORT_FINISH, PORT_CLEAR };
typedef thread_t (*port_callback_t)(enum port_action,struct waitq *,thread_t);
