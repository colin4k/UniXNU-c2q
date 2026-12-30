#include "tables.h"
#include <assert.h>

static uint64_t storage[8*512];
static const uint64_t base=0x40212000;

static uint64_t leaf(uint64_t va) {
    unsigned table=0;
    for (int shift=30; shift>12; shift-=9) {
        uint64_t entry=storage[table*512+((va>>shift)&511)];
        assert((entry&4095)==3 && entry>=base && entry<base+sizeof storage);
        table=(entry-base)/4096;
    }
    return storage[table*512+((va>>12)&511)];
}

int main(void) {
    struct tables t;
    assert(!tables_init(&t,storage,base+1,8));
    assert(!tables_init(&t,storage,0xfffffff000ULL,2));
    assert(!tables_init(&t,storage,base,0));
    assert(tables_init(&t,storage,base,8));
    assert(!map_page(&t,0,1,DATA_RW));
    assert(!map_page(&t,1,0,DATA_RW));
    assert(!map_page(&t,1ULL<<39,0,DATA_RW));
    assert(!map_page(&t,0,1ULL<<40,DATA_RW));
    assert(!map_page(&t,0,0,(enum permission)99));
    assert(t.used==1);
    assert(map_page(&t,0x40080000,0x40080000,TEXT_RX));
    assert(map_page(&t,0x40081000,0x40081000,CONST_RO));
    assert(map_page(&t,0x80000000,0x40200000,DATA_RW));
    assert(map_page(&t,0x09000000,0x09000000,DEVICE_RW));
    assert(!map_page(&t,0x40080000,0x40080000,DATA_RW));
    assert(t.used==7);
    assert(leaf(0x40080000)==0x0040000040080783ULL);
    assert(leaf(0x40081000)==0x0060000040081783ULL);
    assert(leaf(0x80000000)==0x0060000040200703ULL);
    assert(leaf(0x09000000)==0x0060000009000607ULL);
    assert(!leaf(0x80001000));
    assert(map_page(&t,0x40200000,0x40200000,DATA_RW));
    assert(t.used==8);
    assert(!map_page(&t,0x40400000,0x40400000,DATA_RW));
    assert(tables_init(&t,storage,base,8));
    assert(map_page(&t,(1ULL<<39)-4096,0xfffffff000ULL,CONST_RO));
    assert(leaf((1ULL<<39)-4096)==0x006000fffffff783ULL);
}
