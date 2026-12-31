// Resident and VM bootstrap units both execute through the high alias.
enum { HASH_PAGES = 13 };
struct vm_page;
extern struct vm_page *resident_lookup(vm_object_t,vm_object_offset_t);
extern void resident_insert(vm_object_t,struct vm_page *,vm_object_offset_t);
extern void resident_remove(vm_object_t,struct vm_page *);
extern void exercise_hash(vm_object_t,vm_object_t,volatile uint64_t *);
