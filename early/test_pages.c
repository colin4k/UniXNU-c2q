#include "pages.h"
#include <assert.h>
int main(void) {
    struct pool p={.cursor=1,.end=0x10000};
    uint64_t a=0;
    assert(block(&p,0x3000,0x1001));
    assert(block(&p,0x1fff,0x1002));
    assert(take(&p,1,4096,&a) && a==0x5000);
    assert(!take(&p,0,4096,&a) && !take(&p,1,12288,&a));
    assert(!take(&p,UINT64_MAX,4096,&a) && p.cursor==0x6000);
    assert(take(&p,8,32768,&a) && a==0x8000);
    assert(!take(&p,1,4096,&a));
    assert(!block(&p,UINT64_MAX,1));
    p.cursor=UINT64_MAX-1;
    p.end=UINT64_MAX;
    assert(!take(&p,1,4096,&a));
    uint8_t dt[72]={0xd0,0x0d,0xfe,0xed,[7]=72,[11]=72,[15]=72,[19]=40,
                    [46]=0x10,[54]=0x20};
    struct pool q={.cursor=4096,.end=65536};
    assert(reserve_map(&q,dt,sizeof dt));
    assert(take(&q,1,4096,&a) && a==0x3000);
    dt[71]=1;
    assert(!reserve_map(&q,dt,sizeof dt));
    assert(!reserve_map(&q,dt,71));
    while(q.count<32) assert(block(&q,0,1));
    assert(!block(&q,0,1));

    struct arena r={0};
    assert(!add_bank(&r,UINT64_MAX,1));
    assert(add_bank(&r,0x10000,0x5000));
    assert(add_bank(&r,0x1000,0x2000));
    assert(!add_bank(&r,0x2000,0xf000));
    assert(block(&r.pool,0x2fff,0xe001));
    assert(!alloc_pages(&r,5,4096,&a));
    assert(alloc_pages(&r,1,4096,&a) && a==0x1000);
    assert(!add_bank(&r,0x20000,4096));
    assert(!alloc_pages(&r,10,4096,&a));
    assert(alloc_pages(&r,2,8192,&a) && a==0x12000);
    assert(alloc_pages(&r,1,4096,&a) && a==0x14000);
    assert(!alloc_pages(&r,1,4096,&a));
    struct arena full={0};
    for(unsigned i=0;i<MAX_BANKS;i++) assert(add_bank(&full,i*4096,4096));
    assert(!add_bank(&full,MAX_BANKS*4096,4096));
    assert(!alloc_pages(&full,2,4096,&a));
}
