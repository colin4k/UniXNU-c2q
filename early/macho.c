#include "macho.h"

static uint32_t u32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static uint64_t u64(const uint8_t *p) {
    return u32(p) | (uint64_t)u32(p+4)<<32;
}

int parse_image(const uint8_t *p, size_t n, struct image *out) {
    const size_t end=32+72*2+288;
    if (!p || !out || n<end || n>8192 || u32(p)!=0xfeedfacf || u32(p+4)!=0x100000c ||
        u32(p+8)!=0 || u32(p+12)!=2 || u32(p+16)!=3 || u32(p+20)!=end-32 ||
        u32(p+24)!=1 || u32(p+28)) return 0;
    for (unsigned i=0;i<2;i++) {
        const uint8_t *c=p+32+72*i;
        const char *name=i?"__DATA":"__TEXT";
        for (unsigned j=0;j<16;j++)
            if (c[8+j]!=(j<6 ? name[j] : 0)) return 0;
        uint64_t va=u64(c+24), off=u64(c+40), bytes=u64(c+48);
        unsigned prot=u32(c+60);
        if (u32(c)!=0x19 || u32(c+4)!=72 || va!=FIXTURE_BASE+i*4096 ||
            u64(c+32)!=4096 || off!=4096*i || !bytes || bytes>4096 ||
            off>n || bytes>n-off || (i && bytes!=n-off) ||
            prot!=(i?3u:5u) || u32(c+56)!=prot || u64(c+64)) return 0;
        out->seg[i]=(struct segment){va,off,bytes,prot};
    }
    const uint8_t *thread=p+176;
    if (u32(thread)!=5 || u32(thread+4)!=288 || u32(thread+8)!=6 || u32(thread+12)!=68)
        return 0;
    // This fixture supplies only the PC. The loader owns SP and argument registers.
    for (unsigned i=16;i<288;i++)
        if ((i<272 || i>=280) && thread[i]) return 0;
    uint64_t pc=u64(thread+272);
    if (pc%4 || pc<FIXTURE_BASE+512 || pc>FIXTURE_BASE+out->seg[0].bytes-4) return 0;
    out->entry=pc;
    return 1;
}
