enum worker_event { WORKER_CREATE, WORKER_RUNNING, WORKER_FAULT, WORKER_EXIT, WORKER_OFF_CORE, WORKER_DRAIN, WORKER_REAP, WORKER_DONE };
extern void kthread_call(enum worker_event, thread_t, unsigned, uintptr_t);
