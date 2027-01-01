// Scheduler side of the shared XNU FIFO. Each task's first event must
// come from a peer. Its second event competes with a timeout on the
// blocking CPU. The contenders take separate turns under the ticket.
extern void fifo_start(unsigned);
extern void fifo_prepare(unsigned,unsigned,uint64_t);
extern void fifo_block(unsigned);
extern unsigned fifo_try(unsigned,unsigned,unsigned);
extern void fifo_check(unsigned,unsigned,unsigned);

enum { PREPARE=15, PULSE, EXPIRE, DUPLICATE, INVITE };
static struct {
    unsigned origin, attempts, winner, announced;
} race[NT];

static void prepare_wait(unsigned i,unsigned id)
{
    lock();
    struct task *t=&task[id];
    unsigned generation=t->step+1;
    uint64_t delay=generation==1 ? 0 : unit*(2+(id+generation)%5);
    race[id].origin=i;
    race[id].attempts=race[id].winner=race[id].announced=0;
    uint64_t start=event(PREPARE,i,id,delay);
    t->due=delay ? start+delay : 0;
    fifo_prepare(id,generation,t->due);
    unlock();
}

// No other CPU can dispatch this thread until the idle stack has
// committed its context. Wake parked peers for untimed event delivery.
static void commit_wait(unsigned i,unsigned id)
{
    fifo_block(id);
    event(SLEEP,i,id,0);
    if (task[id].step==1) notify(i);
}

// Return true when parked peers should check for work. A second attempt
// must run on the opposing CPU role, even if the first already succeeded.
static int contend(unsigned i,unsigned id,uint64_t now)
{
    struct task *t=&task[id];
    unsigned local=i==race[id].origin;
    unsigned bit=1u<<local;
    if (t->step==1) {
        if (local) return 0;
        CHECK(fifo_try(id,1,0));
        event(PULSE,i,id,1);
        CHECK(!fifo_try(id,1,0));
        event(DUPLICATE,i,id,0);
    } else {
        CHECK(t->step==2);
        if (now<t->due || (race[id].attempts&bit)) return 0;
        // Force one example of each order per four jobs. The other
        // two let the first eligible core to acquire the ticket win.
        if (!race[id].attempts && id%4<2 && local!=id%4) {
            if (race[id].announced) return 0;
            race[id].announced=1;
            event(INVITE,i,id,0);
            return 1;
        }
        unsigned won=fifo_try(id,2,local);
        CHECK(won==!race[id].attempts);
        event(local ? EXPIRE : PULSE,i,id,won);
        race[id].attempts |= bit;
        if (won) {
            race[id].winner=local;
            return 1;
        }
        CHECK(race[id].attempts==3);
    }
    fifo_check(id,t->step,race[id].winner);
    enqueue(i,id,(id+t->step)%CPU_COUNT,WAKE);
    return 1;
}

static uint64_t pending_deadline(unsigned id)
{
    // After the first attempt or a peer notification, the outstanding
    // participant is running, notified or already armed for this deadline.
    return race[id].attempts || race[id].announced ? 0 : task[id].due;
}
