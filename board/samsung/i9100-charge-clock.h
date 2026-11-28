#ifndef I9100_CHARGE_CLOCK_H
#define I9100_CHARGE_CLOCK_H
#include <stdint.h>

/* These are finite-work bounds, not independent physical-time deadlines.
 * The caller still needs a qualified hardware recovery for a stuck CPU/AXI.
 * A returned error must reach the IO transaction; it is never a delay success. */
#define I9C_PAIR_TRIES 8U
#define I9C_STALL_READS 65536U
#define I9C_MAX_DELAY_US 200000U
enum {I9C_OK=0,I9C_INCOHERENT=1,I9C_BACKWARDS=2,I9C_RANGE=3,I9C_STOPPED=4,I9C_DELAY_BUDGET=5,I9C_ARGUMENT=6};
struct i9100_charge_clock {
 uint64_t last,observed;
 unsigned seen,fault,reads,same_reads,delay_calls,last_delay_us,high,low,again;
};
typedef uint32_t (*i9100_charge_clock_read)(void *,unsigned);
static inline int i9c_fail(struct i9100_charge_clock *c,unsigned reason)
{if(c && !c->fault)c->fault=reason;return 0;}
static inline int i9c_pair(struct i9100_charge_clock *c,i9100_charge_clock_read read,
 void *cookie,unsigned low,unsigned high,uint64_t *value)
{
 if(!c || !read || !value)return i9c_fail(c,I9C_ARGUMENT);
 if(c->fault)return 0;
 for(unsigned n=0;n<I9C_PAIR_TRIES;n++){
  c->high=read(cookie,high);c->low=read(cookie,low);c->again=read(cookie,high);c->reads++;
  if(c->high==c->again){*value=((uint64_t)c->high<<32)|c->low;return 1;}
 }
 return i9c_fail(c,I9C_INCOHERENT);
}
static inline int i9c_ticks(struct i9100_charge_clock *c,i9100_charge_clock_read read,
 void *cookie,uint64_t *value)
{
 uint64_t now=0;
 if(!i9c_pair(c,read,cookie,0x100U,0x104U,&now))return 0;
 c->observed=now;
 /* lpm_now converts floor(ticks/24)*1000 to ns. Reject unavailable/all-ones
  * or unrepresentable observations rather than wrapping them into new time. */
 if(now/24U>(~(uint64_t)0)/1000U)return i9c_fail(c,I9C_RANGE);
 if(c->seen && now<c->last)return i9c_fail(c,I9C_BACKWARDS);
 if(c->seen && now==c->last){
  if(++c->same_reads>=I9C_STALL_READS)return i9c_fail(c,I9C_STOPPED);
 }else c->same_reads=0;
 c->seen=1;c->last=now;*value=now;return 1;
}
static inline int i9c_delay(struct i9100_charge_clock *c,i9100_charge_clock_read read,
 void *cookie,unsigned us)
{
 if(!c)return 0;
 if(c->fault)return 0;
 c->delay_calls++;c->last_delay_us=us;
 if(us>I9C_MAX_DELAY_US)return i9c_fail(c,I9C_ARGUMENT);
 uint64_t began=0,now=0;
 if(!i9c_ticks(c,read,cookie,&began))return 0;
 if(!us)return 1;
 unsigned wanted=us*24U,bound=I9C_STALL_READS+wanted*4U;
 for(unsigned n=0;n<bound;n++){
  if(!i9c_ticks(c,read,cookie,&now))return 0;
  if(now-began>=wanted)return 1;
 }
 return i9c_fail(c,I9C_DELAY_BUDGET);
}
#endif
