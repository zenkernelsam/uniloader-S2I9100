#ifndef I9100_CHARGE_CLOCK_RECORD_H
#define I9100_CHARGE_CLOCK_RECORD_H
#include <stdint.h>
#include <string.h>

/* Four fault/outcome pairs in the existing excluded 4KiB page. Panic uses
 * 0..47, charge epoch 0x100..0x17f, USB 0x300/0x400. Only 0x500..0x8ff
 * belongs here. RAM can survive a warm reset; cold-power retention is not promised. */
#define I9CR_MAGIC 0x52433949U
#define I9CR_BYTES 128U
#define I9CR_WORDS 32U
#define I9CR_PAIRS 4U
#define I9CR_OFFSET 0x500U
#define I9CR_STRIDE 0x100U
#define I9CR_SOURCE 1U
#define I9CR_OUTCOME 2U
#define I9CR_SLOT_SHIFT 8U
#define I9CR_SLOT_MASK (3U<<I9CR_SLOT_SHIFT)
struct I9100ChargeClockRecord {
 uint32_t magic,version,bytes,flags,sequence,fault,phase,policy_polls;
 char kernel_tag[16],charger_tag[16];
 uint32_t last_low,last_high,observed_low,observed_high,delay_us,clock_reads,same_reads;
 uint32_t sample_valid,sample_enabled,stop_uncertain,stop_attempted,stop_result;
 uint32_t revision,boot_mode,fault_checksum,checksum;
};
typedef char I9CRSize[(sizeof(struct I9100ChargeClockRecord)==I9CR_BYTES)?1:-1];
static inline uint32_t i9cr_checksum(const struct I9100ChargeClockRecord *r)
{
 const uint8_t *data=(const uint8_t *)r;uint32_t hash=2166136261U;
 for(unsigned n=0;n<I9CR_BYTES-4U;n++)hash=(hash^data[n])*16777619U;return hash;
}
static inline int i9cr_tag(const char tag[16])
{
 unsigned nonzero=0;
 for(unsigned n=0;n<16;n++){
  char c=tag[n];if(!((c>='0' && c<='9') || (c>='a' && c<='f')))return 0;
  nonzero|=c!='0';
 }
 return nonzero!=0;
}
static inline int i9cr_valid(const struct I9100ChargeClockRecord *r,unsigned outcome)
{
 if(!r || r->magic!=I9CR_MAGIC || r->version!=1U || r->bytes!=I9CR_BYTES ||
    (r->flags&~(3U|I9CR_SLOT_MASK)) || ((r->flags&I9CR_OUTCOME)!=0)!=(outcome!=0) || !r->sequence ||
    !r->fault || r->fault>6U || r->phase>9U || r->sample_valid>1U || r->sample_enabled>1U ||
    r->stop_uncertain>1U || r->stop_attempted>1U || r->stop_result>2U ||
    (r->revision>15U && r->revision!=0xffffffffU) || r->checksum!=i9cr_checksum(r))return 0;
 if(r->flags&I9CR_SOURCE){if(!i9cr_tag(r->kernel_tag) || !i9cr_tag(r->charger_tag))return 0;}
 if(outcome)return r->stop_attempted==1U && r->stop_result &&
    r->stop_uncertain==(r->stop_result==2U);
 return !r->stop_attempted && !r->stop_result && !r->fault_checksum;
}
static inline unsigned i9cr_word_offset(unsigned pair,unsigned outcome)
{return (I9CR_OFFSET+pair*I9CR_STRIDE+(outcome?I9CR_BYTES:0U))/4U;}
static inline int i9cr_load(const volatile uint32_t *page,unsigned pair,unsigned outcome,
 struct I9100ChargeClockRecord *out)
{
 if(!page || !out || pair>=I9CR_PAIRS || outcome>1U)return 0;
 const volatile uint32_t *slot=page+i9cr_word_offset(pair,outcome);
 uint32_t before=slot[0],sequence=slot[4],checksum=slot[31];__sync_synchronize();
 for(unsigned n=0;n<I9CR_WORDS;n++){uint32_t word=slot[n];memcpy((uint8_t *)out+n*4U,&word,4);}
 __sync_synchronize();
 return before==slot[0] && sequence==slot[4] && checksum==slot[31] && before==out->magic &&
    sequence==out->sequence && checksum==out->checksum && i9cr_valid(out,outcome) &&
    ((out->flags&I9CR_SLOT_MASK)>>I9CR_SLOT_SHIFT)==pair;
}
static inline int i9cr_select(const volatile uint32_t *page,unsigned *pair,uint32_t *sequence)
{
 if(!page || !pair || !sequence)return 0;
 uint32_t values[4]={0},newest=0;unsigned latest=0;
 for(unsigned n=0;n<I9CR_PAIRS;n++){
  struct I9100ChargeClockRecord old;
  if(!i9cr_load(page,n,0,&old))continue;
  for(unsigned j=0;j<n;j++)if(values[j]==old.sequence)return 0;
  values[n]=old.sequence;
  if(!newest || (old.sequence!=newest && old.sequence-newest<0x80000000U)){newest=old.sequence;latest=n;}
 }
 for(unsigned n=0;n<I9CR_PAIRS;n++)if(values[n] && newest-values[n]>=0x80000000U)return 0;
 unsigned next=newest?(latest+1U)&3U:0;
 if(++newest==0)newest=1U;
 *sequence=newest;*pair=next;return 1;
}
static inline int i9cr_store(volatile uint32_t *page,unsigned pair,unsigned outcome,
 const struct I9100ChargeClockRecord *record)
{
 if(!page || pair>=I9CR_PAIRS || outcome>1U || !i9cr_valid(record,outcome) ||
    ((record->flags&I9CR_SLOT_MASK)>>I9CR_SLOT_SHIFT)!=pair)return 0;
 volatile uint32_t *slot=page+i9cr_word_offset(pair,outcome);
 slot[0]=0;__sync_synchronize();
 for(unsigned n=1;n<I9CR_WORDS;n++){uint32_t word;memcpy(&word,(const uint8_t *)record+n*4U,4);slot[n]=word;}
 __sync_synchronize();slot[0]=record->magic;__sync_synchronize();return 1;
}
static inline int i9cr_paired(const struct I9100ChargeClockRecord *fault,
 const struct I9100ChargeClockRecord *outcome)
{
 if(!i9cr_valid(fault,0) || !i9cr_valid(outcome,1) || fault->sequence!=outcome->sequence ||
    outcome->fault_checksum!=fault->checksum)return 0;
 struct I9100ChargeClockRecord expected;memcpy(&expected,fault,sizeof(expected));
 expected.flags|=I9CR_OUTCOME;expected.stop_uncertain=outcome->stop_uncertain;
 expected.stop_attempted=outcome->stop_attempted;expected.stop_result=outcome->stop_result;
 expected.fault_checksum=fault->checksum;expected.checksum=i9cr_checksum(&expected);
 return !memcmp(&expected,outcome,sizeof(expected));
}
#endif
