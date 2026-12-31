// Narrow interface between the low scheduler and high resident VM aliases.
enum resident_op { RES_BOOT, RES_EXHAUST, RES_TAKE, RES_PUT, RES_AUDIT, RES_FINISH };
extern uintptr_t resident_call(unsigned, uintptr_t);
