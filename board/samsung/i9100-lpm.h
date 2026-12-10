#ifndef I9100_LPM_H
#define I9100_LPM_H
#include <main/i9100-boot-source.h>
#ifndef UINT32_MAX
#define UINT32_MAX 0xffffffffU
#endif
/* Standalone charger: portable U1 policy, original S-Boot picture, no SD or
 * userspace launch. MCT/GIC addresses and handshake match the verified kernel. */
#include "charge/i9100_power.c"
/* Only this standalone owner replaces the shared void-delay contract. */
static int lpm_power_delay_checked(struct i9100_power_hw *,unsigned);
#ifdef I9100_STANDALONE_CHARGE_BUILD
#define I9100_POWER_DELAY_CHECKED(hw,us) lpm_power_delay_checked(hw,us)
#endif
#include "charge/i9100_power_bus.c"
#undef I9100_POWER_DELAY_CHECKED
#include "i9100-charge-clock.h"
#include <main/i9100-charge-clock-record.h>
#include "charge/i9100_charge_epoch.h"
static void lpm_charge_render_progress(void);
#define I9100_CHARGE_RENDER_PROGRESS() lpm_charge_render_progress()
#include "i9100-charge-screen.h"
#include "i9100-charge-report.h"
#include "i9100-charge-sense.h"
#include "i9100-charge-aux.h"
#include "i9100-charge-start.h"
#include <main/i9100-boot-charge.h>
#include <main/i9100-charge-handoff.h>
#ifdef I9100_STANDALONE_CHARGE_BUILD
#define I9100_PANEL_SPI_DELAY_CHECKED(s,us) lpm_power_delay_checked(0,us)
#endif
#include "charge/i9100_panel_spi.h"
#undef I9100_PANEL_SPI_DELAY_CHECKED
#include "charge/i9100_panel_sleep.h"
#ifndef LPM_BARRIER
#define LPM_BARRIER() __asm__ volatile("dsb sy" ::: "memory")
#define LPM_MASK_IRQ() __asm__ volatile("cpsid if" ::: "memory")
#define LPM_WAIT() __asm__ volatile("wfi" ::: "memory")
#endif
static struct i9100_power_state i9100_lpm_battery;
static struct i9100_power_hw i9100_lpm_hw;
static struct i9100_charge_start i9100_lpm_boot_gate;
static unsigned i9100_lpm_boot_active,i9100_lpm_boot_owned,i9100_lpm_resume_charge,i9100_lpm_boot_in_service;
static unsigned i9100_lpm_boot_polls,i9100_lpm_boot_phase;
static unsigned i9100_lpm_boot_fault,i9100_lpm_fault_phase;
static uint64_t i9100_lpm_boot_next;
static uint64_t i9100_lpm_boot_sample_ticks;
static struct I9100ChargeEpoch i9100_lpm_prior_epoch;
static unsigned i9100_lpm_epoch_marked,i9100_lpm_epoch_match,i9100_lpm_epoch_result;
static uint64_t i9100_lpm_epoch_rtc;
static uint64_t i9100_lpm_epoch_base;
static unsigned i9100_lpm_download_attempts,i9100_lpm_download_denied,i9100_lpm_download_confirmed;
#ifndef I9100_CHARGE_EPOCH_SLOT
#define I9100_CHARGE_EPOCH_SLOT ((volatile uint32_t *)(0x7ffe0000U+I9100_CHARGE_EPOCH_OFFSET))
#endif
static int lpm_boot_requested(const struct I9100BootSource *source)
{return source && source->magic==I9100_BOOT_SOURCE_MAGIC && source->version==1 &&
 source->flags==3 && source->sboot_mode==1 && source->inform2==1;}
static unsigned i9100_lpm_timer_ready;
static unsigned i9100_lpm_timer_rearms,i9100_lpm_timer_faults;
static unsigned i9100_lpm_timer_delivery,i9100_lpm_timer_probe;
static unsigned i9100_lpm_timer_waits,i9100_lpm_timer_acks;
static struct i9100_charge_clock i9100_lpm_clock;
static unsigned i9100_lpm_clock_stop_attempted,i9100_lpm_clock_stop_result;
static unsigned i9100_lpm_clock_retain_attempted,i9100_lpm_clock_retain_owned,i9100_lpm_clock_retain_outcome;
static unsigned i9100_lpm_clock_retain_pair;
static struct I9100ChargeClockRecord i9100_lpm_clock_retained;
#ifndef I9100_CHARGE_CLOCK_RETAIN_PAGE
#define I9100_CHARGE_CLOCK_RETAIN_PAGE ((volatile uint32_t *)0x7ffe0000U)
#endif
#ifndef I9100_CONTROL_TAG
#define I9100_CONTROL_TAG "0000000000000000"
#endif
#ifndef I9100_CHARGER_TAG
#define I9100_CHARGER_TAG "0000000000000000"
#endif
typedef char I9ClockKernelTagSize[(sizeof(I9100_CONTROL_TAG)==17U)?1:-1];
typedef char I9ClockLoaderTagSize[(sizeof(I9100_CHARGER_TAG)==17U)?1:-1];
const char i9100_lpm_clock_source_marker[]="I9CLK1 " I9100_CONTROL_TAG " " I9100_CHARGER_TAG;
/* Runtime diagnostics only. This BSS record is not a retained boot log. */
volatile uint32_t i9100_lpm_clock_fault_diag[16];
const uint32_t i9100_lpm_clock_policy_version=1;
const uint32_t i9100_lpm_wake_route_version=2;
/* MCT INTID89 delivery probe (timer_probe=1, acks=1) is verified on GT-I9100
 * silicon. Enable WFI by default; failed awake probe still falls back awake. */
#ifndef I9100_LPM_WFI_MODEL
#define I9100_LPM_WFI_MODEL 1
#endif
const uint32_t i9100_lpm_wait_policy_version=1;
const uint32_t i9100_lpm_wfi_enabled=I9100_LPM_WFI_MODEL;
const uint32_t i9100_lpm_fastcharge_version=1;
static uint32_t lpm_read(unsigned base,unsigned off)
{return readl((void*)(uintptr_t)(base+off));}
static void lpm_write(unsigned base,unsigned off,uint32_t value)
{writel(value,(void*)(uintptr_t)(base+off));LPM_BARRIER();}
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
static unsigned i9100_lpm_wdt_active;
#define I9100_LPM_WDT_RELOAD 60000U      /* 100MHz / 256 / 128 = 3051.76 Hz -> ~19.66 s */
#define I9100_LPM_WDT_CON    0xff39U     /* prescaler=255, WDT_EN=1, div=128, IRQ=0, RST_EN=1 */
#define I9100_LPM_WDT_MAGIC  0x57445431U /* "WDT1" one-shot guard in PMU INFORM4 (0x10020810) */
static void lpm_wdt_arm(void)
{
 lpm_write(0x10020000U,0x808U,0x12345678U);
 lpm_write(0x10020000U,0x80cU,0x12345670U);
 lpm_write(0x10020000U,0x810U,I9100_LPM_WDT_MAGIC);
 lpm_write(0x10030000U,0xc960U,lpm_read(0x10030000U,0xc960U)|(1U<<14));
 lpm_write(0x10060000U,0U,0U);
 lpm_write(0x10060000U,4U,I9100_LPM_WDT_RELOAD);
 lpm_write(0x10060000U,8U,I9100_LPM_WDT_RELOAD);
 lpm_write(0x10060000U,0U,I9100_LPM_WDT_CON);
 i9100_lpm_wdt_active=1;
}
static void lpm_wdt_pet(void)
{
 if(i9100_lpm_wdt_active)lpm_write(0x10060000U,8U,I9100_LPM_WDT_RELOAD);
}
static void lpm_wdt_disarm(void)
{
 i9100_lpm_wdt_active=0;
 lpm_write(0x10060000U,0U,0U);
 lpm_write(0x10020000U,0x810U,0U);
}
static void lpm_bc_mirror(const volatile uint32_t *bc)
{
#if defined(CONFIG_EXYNOS_CDCACM4210)
 extern unsigned usbcdc4210_charge_fault_active(void);
 if(usbcdc4210_charge_fault_active())return;
#endif
 volatile uint32_t *dst=(volatile uint32_t *)0x7ffe0400U;
 for(unsigned n=0;n<8U;n++)dst[n]=bc[n];
}
/* Wave 102A: LPM CPU power-saving helpers (ARM silicon only).
 * - Enable I-Cache (SCTLR.I) + branch prediction (SCTLR.Z) during LPM; keep
 *   D-Cache/MMU OFF. Always disable + ICIALLU + BPIALL + DSB + ISB on exit.
 * - Downclock CPU0 via CLK_DIV_CPU0 CORE_RATIO=/4 (800->200 MHz) without
 *   touching APLL or BUCK1, and restore exact saved CLK_DIV_CPU0 on exit.
 * - Power-gate unused Exynos 4210 PMU domains (CAM/TV/MFC/G3D; never LCD0)
 *   if S-Boot left them ON, and restore originally-ON domains before boot. */
static unsigned i9100_lpm_power_saved;
static unsigned i9100_lpm_icache_active;
static uint32_t i9100_lpm_saved_div_cpu0;
static unsigned i9100_lpm_div_changed;
static unsigned i9100_lpm_gated_domains;
static const unsigned i9100_lpm_unused_domains[4]={0x3c00U,0x3c20U,0x3c40U,0x3c60U};
static void lpm_icache_enable(void)
{
 uint32_t zero=0,sctlr=0;
 __asm__ volatile(
  "mcr p15, 0, %0, c7, c5, 0\n\t"
  "mcr p15, 0, %0, c7, c5, 6\n\t"
  "dsb sy\n\t"
  "isb\n\t"
  "mrc p15, 0, %1, c1, c0, 0\n\t"
  "orr %1, %1, #(1 << 12)\n\t"
  "orr %1, %1, #(1 << 11)\n\t"
  "mcr p15, 0, %1, c1, c0, 0\n\t"
  "isb\n\t"
  : "+r"(zero), "=r"(sctlr) :: "memory");
 i9100_lpm_icache_active=1;
}
static void lpm_icache_disable(void)
{
 uint32_t zero=0,sctlr=0;
 __asm__ volatile(
  "mrc p15, 0, %1, c1, c0, 0\n\t"
  "bic %1, %1, #(1 << 12)\n\t"
  "bic %1, %1, #(1 << 11)\n\t"
  "mcr p15, 0, %1, c1, c0, 0\n\t"
  "mcr p15, 0, %0, c7, c5, 0\n\t"
  "mcr p15, 0, %0, c7, c5, 6\n\t"
  "dsb sy\n\t"
  "isb\n\t"
  : "+r"(zero), "=r"(sctlr) :: "memory");
 i9100_lpm_icache_active=0;
}
static void lpm_power_save_enter(void)
{
 if(i9100_lpm_power_saved)return;
 i9100_lpm_saved_div_cpu0=lpm_read(0x10044000U,0x500U);
 i9100_lpm_div_changed=0;
 if((i9100_lpm_saved_div_cpu0&7U)<3U){
  lpm_write(0x10044000U,0x500U,(i9100_lpm_saved_div_cpu0&~7U)|3U);
  for(unsigned n=0;n<100000U && lpm_read(0x10044000U,0x600U);n++);
  i9100_lpm_div_changed=1;
 }
 i9100_lpm_gated_domains=0;
 for(unsigned i=0;i<4U;i++){
  unsigned off=i9100_lpm_unused_domains[i];
  uint32_t cfg=lpm_read(0x10020000U,off);
  if((cfg&7U)==7U){
   lpm_write(0x10020000U,off,cfg&~7U);
   for(unsigned n=0;n<10000U && (lpm_read(0x10020000U,off+4U)&7U);n++);
   i9100_lpm_gated_domains|=(1U<<i);
  }
 }
 lpm_icache_enable();
 i9100_lpm_power_saved=1;
}
static void lpm_power_save_exit(unsigned restore_domains)
{
 if(i9100_lpm_icache_active)lpm_icache_disable();
 if(!i9100_lpm_power_saved)return;
 if(i9100_lpm_div_changed){
  lpm_write(0x10044000U,0x500U,i9100_lpm_saved_div_cpu0);
  for(unsigned n=0;n<100000U && lpm_read(0x10044000U,0x600U);n++);
  i9100_lpm_div_changed=0;
 }
 if(restore_domains && i9100_lpm_gated_domains){
  for(unsigned i=0;i<4U;i++){
   if(!(i9100_lpm_gated_domains&(1U<<i)))continue;
   unsigned off=i9100_lpm_unused_domains[i];
   uint32_t cfg=lpm_read(0x10020000U,off);
   lpm_write(0x10020000U,off,(cfg&~7U)|7U);
   for(unsigned n=0;n<10000U && (lpm_read(0x10020000U,off+4U)&7U)!=7U;n++);
  }
 }
 i9100_lpm_gated_domains=0;
 i9100_lpm_power_saved=0;
}
static unsigned i9100_lpm_usb_busy_streak;
#endif
static uint32_t lpm_clock_read(void *cookie,unsigned off)
{(void)cookie;return lpm_read(0x10050000U,off);}
static unsigned lpm_clock_failed(void){return i9100_lpm_clock.fault;}
static void lpm_clock_retain_start(void)
{
#ifdef I9100_STANDALONE_CHARGE_BUILD
 if(!lpm_clock_failed() || i9100_lpm_clock_retain_attempted)return;
 i9100_lpm_clock_retain_attempted=1;
 uint32_t sequence=0;
 if(!i9cr_select(I9100_CHARGE_CLOCK_RETAIN_PAGE,&i9100_lpm_clock_retain_pair,&sequence))return;
 struct I9100ChargeClockRecord *r=&i9100_lpm_clock_retained;memset(r,0,sizeof(*r));
 r->magic=I9CR_MAGIC;r->version=1;r->bytes=I9CR_BYTES;r->sequence=sequence;
 r->flags=i9100_lpm_clock_retain_pair<<I9CR_SLOT_SHIFT;
 memcpy(r->kernel_tag,I9100_CONTROL_TAG,16);memcpy(r->charger_tag,I9100_CHARGER_TAG,16);
 if(i9cr_tag(r->kernel_tag) && i9cr_tag(r->charger_tag))r->flags|=I9CR_SOURCE;
 r->fault=i9100_lpm_clock.fault;r->phase=i9100_lpm_boot_phase;r->policy_polls=i9100_lpm_boot_polls;
 r->last_low=(uint32_t)i9100_lpm_clock.last;r->last_high=(uint32_t)(i9100_lpm_clock.last>>32);
 r->observed_low=(uint32_t)i9100_lpm_clock.observed;r->observed_high=(uint32_t)(i9100_lpm_clock.observed>>32);
 r->delay_us=i9100_lpm_clock.last_delay_us;r->clock_reads=i9100_lpm_clock.reads;r->same_reads=i9100_lpm_clock.same_reads;
 r->sample_valid=i9100_lpm_battery.valid;r->sample_enabled=i9100_lpm_battery.enabled;
 r->stop_uncertain=i9100_lpm_battery.stop_uncertain;
 r->revision=i9100_lpm_battery.io.pmic_read && i9100_lpm_battery.revision<=15U?i9100_lpm_battery.revision:0xffffffffU;
 r->boot_mode=(i9100_boot_source.flags&2U)?i9100_boot_source.sboot_mode:0xffffffffU;
 r->checksum=i9cr_checksum(r);
 /* Evict only the oldest ring pair. Invalidate its old outcome before
  * publishing the new fault; the other three faults remain untouched. */
 I9100_CHARGE_CLOCK_RETAIN_PAGE[i9cr_word_offset(i9100_lpm_clock_retain_pair,1)]=0;
 LPM_BARRIER();
 i9100_lpm_clock_retain_owned=i9cr_store(I9100_CHARGE_CLOCK_RETAIN_PAGE,i9100_lpm_clock_retain_pair,0,r);
#endif
}
static void lpm_clock_retain_stop(void)
{
#ifdef I9100_STANDALONE_CHARGE_BUILD
 if(!i9100_lpm_clock_retain_owned || i9100_lpm_clock_retain_outcome || !i9100_lpm_clock_stop_attempted)return;
 struct I9100ChargeClockRecord current;
 if(!i9cr_load(I9100_CHARGE_CLOCK_RETAIN_PAGE,i9100_lpm_clock_retain_pair,0,&current) ||
    memcmp(&current,&i9100_lpm_clock_retained,sizeof(current)))return;
 struct I9100ChargeClockRecord result;
 memcpy(&result,&current,sizeof(result));
 result.flags|=I9CR_OUTCOME;result.stop_attempted=1;result.stop_result=i9100_lpm_clock_stop_result;
 result.stop_uncertain=i9100_lpm_battery.stop_uncertain;result.fault_checksum=current.checksum;
 result.checksum=i9cr_checksum(&result);
 i9100_lpm_clock_retain_outcome=i9cr_store(I9100_CHARGE_CLOCK_RETAIN_PAGE,i9100_lpm_clock_retain_pair,1,&result);
#endif
}
static uint64_t lpm_ticks(void)
{
 uint64_t now=0;
 if(!i9c_ticks(&i9100_lpm_clock,lpm_clock_read,0,&now)){lpm_clock_retain_start();return 0;}
 return now;
}
static int lpm_mct_write(unsigned off,uint32_t value,uint32_t mask)
{
 lpm_write(0x10050000U,off,value);
 for(unsigned n=0;n<65536;n++)if(lpm_read(0x10050000U,0x24c)&mask){
  lpm_write(0x10050000U,0x24c,mask);return 1;}
 return 0;
}
static void lpm_delay(void *cookie,unsigned us)
{
 (void)cookie;
 if(!i9c_delay(&i9100_lpm_clock,lpm_clock_read,0,us))lpm_clock_retain_start();
}
static int lpm_power_delay_checked(struct i9100_power_hw *hw,unsigned us)
{
 (void)hw;int ok=i9c_delay(&i9100_lpm_clock,lpm_clock_read,0,us);
 if(!ok)lpm_clock_retain_start();return ok;
}
static uint64_t lpm_now(void *cookie)
{(void)cookie;return (lpm_ticks()/24U)*1000U;}
#ifdef I9100_STANDALONE_CHARGE_BUILD
static void lpm_clock_hold(unsigned policy_stopped)
{
 if(!lpm_clock_failed())return;
 lpm_clock_retain_start();
 if(!i9100_lpm_clock_fault_diag[0]){
  const unsigned fields[16]={0x434b3949U,1,64,i9100_lpm_clock.fault,
   i9100_lpm_boot_phase,i9100_lpm_boot_polls,(unsigned)i9100_lpm_clock.last,
   (unsigned)(i9100_lpm_clock.last>>32),(unsigned)i9100_lpm_clock.observed,
   (unsigned)(i9100_lpm_clock.observed>>32),i9100_lpm_clock.last_delay_us,
   i9100_lpm_battery.errors,i9100_lpm_battery.valid,i9100_lpm_battery.enabled,0,0};
  for(unsigned n=1;n<16;n++)i9100_lpm_clock_fault_diag[n]=fields[n];
  LPM_BARRIER();i9100_lpm_clock_fault_diag[0]=fields[0];
 }
 if(!i9100_lpm_boot_fault){i9100_lpm_boot_fault=14;i9100_lpm_fault_phase=i9100_lpm_boot_phase;}
 i9100_lpm_boot_gate.samples=i9100_lpm_boot_gate.ready=0;
 i9100_lpm_boot_gate.first_ns=i9100_lpm_boot_gate.last_ns=0;
 i9100_lpm_battery.valid=0;i9100_lpm_battery.reason=I9100_POWER_IO;
 if(policy_stopped){
  i9100_lpm_clock_stop_attempted=1;
  i9100_lpm_clock_stop_result=i9100_lpm_battery.stop_uncertain?2U:1U;
 }
 if(!i9100_lpm_clock_stop_attempted && i9100_lpm_boot_owned && i9100_lpm_battery.ready){
  i9100_lpm_clock_stop_attempted=1;i9100_lpm_boot_in_service=1;
  i9100_lpm_clock_stop_result=i9100_power_stop(&i9100_lpm_battery)?1U:2U;
  i9100_lpm_boot_in_service=0;
 }
 i9100_lpm_clock_fault_diag[14]=i9100_lpm_clock_stop_attempted;
 i9100_lpm_clock_fault_diag[15]=i9100_lpm_clock_stop_result;
 lpm_clock_retain_stop();
#if defined(CONFIG_EXYNOS_CDCACM4210)
 extern void usbcdc4210_charge_set_boot_ready(unsigned);
 usbcdc4210_charge_set_boot_ready(0);
#endif
}
#endif
static void lpm_capture_charge_epoch(void)
{
 /* Consume once before timer/USB changes and before i9100_init consumes the
  * same PMU diagnostic pair. No arbitrary DRAM address or firmware call. */
 unsigned marker=lpm_read(0x10020000U,0x818),check=lpm_read(0x10020000U,0x81c);
 volatile uint32_t *slot=I9100_CHARGE_EPOCH_SLOT;
 i9100_lpm_epoch_marked=marker==I9100_CHARGE_EPOCH_MARKER || slot[0]==I9100_CHARGE_EPOCH_MAGIC;
 if(i9100_lpm_epoch_marked){
  i9100_lpm_epoch_match=marker==I9100_CHARGE_EPOCH_MARKER && i9100_charge_epoch_read(slot,&i9100_lpm_prior_epoch) &&
   i9100_lpm_prior_epoch.checksum==check;
  slot[0]=0;LPM_BARRIER();
  if(marker==I9100_CHARGE_EPOCH_MARKER){lpm_write(0x10020000U,0x818,0);lpm_write(0x10020000U,0x81c,0);}
 }
}
static void lpm_restore_charge_epoch(void)
{
 uint64_t rtc=0,began=lpm_now(0);unsigned rtc_valid=0;
 if(i9100_lpm_epoch_marked)rtc_valid=i9100_power_rtc_seconds(&i9100_lpm_hw,&rtc);
 uint64_t finished=lpm_now(0);rtc_valid=rtc_valid && finished>=began && finished-began<=500000000ULL;
 i9100_lpm_epoch_rtc=rtc;
 i9100_lpm_epoch_result=i9100_charge_epoch_restore(&i9100_lpm_battery,
  i9100_lpm_epoch_match?&i9100_lpm_prior_epoch:0,i9100_lpm_epoch_marked,
  finished,rtc_valid,rtc);
 i9100_lpm_epoch_base=i9100_lpm_battery.charge_elapsed_base;
}
static void lpm_charge_epoch_report(void)
{
#if defined(CONFIG_EXYNOS_CDCACM4210)
 extern void usbcdc4210_charge_epoch_report(const unsigned[8]);
 uint64_t elapsed=((uint64_t)i9100_lpm_prior_epoch.elapsed_high<<32)|i9100_lpm_prior_epoch.elapsed_low;
 const unsigned fields[8]={i9100_lpm_epoch_result,i9100_lpm_epoch_marked,
  i9100_lpm_epoch_match,i9100_lpm_prior_epoch.checksum,(unsigned)(elapsed/1000000000ULL),
  (unsigned)(i9100_lpm_epoch_base/1000000000ULL),
  (unsigned)i9100_lpm_epoch_rtc,(unsigned)(i9100_lpm_epoch_rtc>>32)};
 usbcdc4210_charge_epoch_report(fields);
 extern void usbcdc4210_charge_rtc_report(const unsigned[6]);
 const unsigned rtc_fields[6]={i9100_rtc_read_diag[2],i9100_rtc_read_diag[3],
  i9100_rtc_read_diag[4],i9100_rtc_read_diag[5],i9100_rtc_read_diag[8],i9100_rtc_read_diag[1]};
 usbcdc4210_charge_rtc_report(rtc_fields);
#endif
}
static void lpm_timer_prove_delivery(void)
{
 /* A writable route and a moving counter do not prove that this CPU can
  * leave WFI. First observe a real pending INTID89, acknowledge that exact
  * interrupt and release it while still awake. HPPIR is read-only; never
  * pop an unknown firmware interrupt just to clear its priority stack. */
 uint64_t began=lpm_ticks();
 i9100_lpm_timer_delivery=0;i9100_lpm_timer_probe=2;
 for(unsigned n=0;n<1048576U;n++){
  uint64_t now=lpm_ticks();
  if(now<began || now-began>720000U)break;
  unsigned pending=lpm_read(0x10480000U,0x18)&1023U;
  if(pending!=89U)continue;
  unsigned token=lpm_read(0x10480000U,0x0c),irq=token&1023U;
  if(irq==89U){
   lpm_write(0x10050000U,0x244,1);
   lpm_write(0x10480000U,0x10,token);
   i9100_lpm_timer_acks++;
   if(!(lpm_read(0x10050000U,0x244)&1U) &&
      !(lpm_read(0x10490000U,0x308)&(1U<<25))){
    i9100_lpm_timer_delivery=1;i9100_lpm_timer_probe=1;
   }else i9100_lpm_timer_probe=3;
  }else{
   /* Only this IAR read created this lease; release it without touching a
    * pre-existing active bit, and do not qualify another WFI. */
   if(irq<1020U)lpm_write(0x10480000U,0x10,token);
   i9100_lpm_timer_probe=3;
  }
  return;
 }
}
static int lpm_timer_init(void)
{
 i9100_lpm_timer_delivery=i9100_lpm_timer_probe=0;
 i9100_lpm_timer_waits=i9100_lpm_timer_acks=0;
 LPM_MASK_IRQ();
 lpm_write(0x10490000U,0,0);
 unsigned groups=(lpm_read(0x10490000U,4)&31U)+1U;
 if(groups<3 || groups>8)return 0;
 for(unsigned n=0;n<groups*32;n+=32){lpm_write(0x10490000U,0x180+(n/32)*4,0xffffffffU);
  lpm_write(0x10490000U,0x280+(n/32)*4,0xffffffffU);}
 unsigned off=(89U/4)*4,shift=(89U%4)*8;
 lpm_write(0x10490000U,0x800+off,(lpm_read(0x10490000U,0x800+off)&~(255U<<shift))|(1U<<shift));
 lpm_write(0x10490000U,0x400+off,(lpm_read(0x10490000U,0x400+off)&~(255U<<shift))|(0x80U<<shift));
 /* Exynos4210 MCT G0 holds a LEVEL_HIGH output until CSTAT is cleared.
  * Do not inherit an edge configuration or an arbitrary grouping mask. */
 lpm_write(0x10490000U,0xc00+(89U/16)*4,lpm_read(0x10490000U,0xc00+(89U/16)*4)&~(3U<<((89U%16)*2)));
 lpm_write(0x10480000U,8,0);lpm_write(0x10480000U,4,0xf0);
 lpm_write(0x10480000U,0,1);lpm_write(0x10490000U,0,1);
 lpm_write(0x10050000U,0x10,1);lpm_write(0x10050000U,0x248,0);
 if(!lpm_mct_write(0x240,256,1U<<16))return 0;
 uint64_t before=lpm_ticks();unsigned n;
 for(n=0;n<65536 && lpm_ticks()==before;n++);
 /* The advance proof is void if the clock faulted mid-loop: a stalled clock
  * trips the i9c STOPPED protection exactly around the same iteration count,
  * after which reads return 0 — different from a nonzero 'before' — and the
  * loop would exit early looking like progress. Refuse the timer outright;
  * a dead clock can never prove a future comparator. */
 if(n==65536 || lpm_clock_failed())return 0;
 uint64_t match=lpm_ticks()+240000U;
 if(!lpm_mct_write(0x200,(uint32_t)match,1) ||
    !lpm_mct_write(0x204,(uint32_t)(match>>32),2) ||
    !lpm_mct_write(0x208,240000,4) || !lpm_mct_write(0x240,259,1U<<16))return 0;
 lpm_write(0x10050000U,0x244,1);lpm_write(0x10050000U,0x248,1);
 lpm_write(0x10490000U,0x108,1U<<25);
 lpm_timer_prove_delivery();
 i9100_lpm_timer_ready=1;return 1;
}
static void lpm_sleep_tick(void)
{
 if(lpm_clock_failed()){
  /* Finite awake pacing in a fault hold; this is not a calibrated delay. */
  for(unsigned n=0;n<100000U;n++)__asm__ volatile("nop");
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_wdt_pet();
#endif
  return;
 }
 if(!i9100_lpm_wfi_enabled){
  /* At most 1ms between USB/key/supervisor service, with an iteration cap
   * if the counter stops. Poll USB continuously while awake-spinning so
   * EP0/EP1 transfers never wait a full 1ms slow-poll slot. */
  uint64_t began=lpm_ticks();unsigned n;
  for(n=0;n<65536U;n++){
#if defined(CONFIG_EXYNOS_CDCACM4210)
   extern void usbcdc_poll(void);
   usbcdc_poll();
#endif
   uint64_t now=lpm_ticks();if(now<began || now-began>=24000U)break;
  }
  if(n==65536U)i9100_lpm_timer_faults++;
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_wdt_pet();
#endif
  return;
 }
#if defined(__arm__) && defined(CONFIG_EXYNOS_CDCACM4210) && defined(I9100_STANDALONE_CHARGE_BUILD)
 {
  /* Keep USB enumeration, I9CHC2 remote commands, and TX bursts responsive
   * with zero 10ms WFI stalls, while capping consecutive busy skips so a
   * stalled host can never trap CPU0 out of WFI. */
  extern unsigned usbcdc4210_charge_usb_active(void);
  extern void usbcdc_poll(void);
  if(usbcdc4210_charge_usb_active() && i9100_lpm_usb_busy_streak<5U){
   i9100_lpm_usb_busy_streak++;
   uint64_t began=lpm_ticks();
   for(unsigned n=0;n<64U;n++){
    usbcdc_poll();
    if(!usbcdc4210_charge_usb_active())break;
    uint64_t cur=lpm_ticks();if(cur<began || cur-began>=24000U)break;
   }
   lpm_wdt_pet();
   return;
  }
  i9100_lpm_usb_busy_streak=0;
 }
#endif
 /* A failed awake probe keeps USB, keys and charging supervision alive.
  * Rewriting the same route is not a new proof and cannot re-enable WFI. */
 if(!i9100_lpm_timer_delivery)goto no_wait;
 /* A large first draw or a USB setup can outlast the comparator period.
  * Never enter WFI against a comparator which is already behind the MCT.
  * Rebase only that expired comparator; the charge/USB/Power loop remains
  * live even if a write handshake fails. IRQ89 is still the only wake IRQ. */
 uint64_t now=lpm_ticks();
 uint64_t match=0;
 if(!i9c_pair(&i9100_lpm_clock,lpm_clock_read,0,0x200U,0x204U,&match))goto no_wait;
 if(!i9100_lpm_timer_ready || match<=now+24000U ||
    !(lpm_read(0x10050000U,0x248)&1U) || (lpm_read(0x10050000U,0x240)&259U)!=259U){
  i9100_lpm_timer_rearms++;
  lpm_write(0x10050000U,0x248,0);
  if(!lpm_mct_write(0x240,256,1U<<16))goto no_wait;
  lpm_write(0x10050000U,0x244,1);lpm_write(0x10490000U,0x288,1U<<25);
  match=lpm_ticks()+240000U;
  if(!lpm_mct_write(0x200,(uint32_t)match,1) ||
     !lpm_mct_write(0x204,(uint32_t)(match>>32),2) ||
     !lpm_mct_write(0x240,259,1U<<16))goto no_wait;
  lpm_write(0x10050000U,0x248,1);
  if(lpm_ticks()>=match)goto no_wait;
  i9100_lpm_timer_ready=1;
 }
 /* A future comparator is insufficient if the GIC cannot deliver IRQ89.
  * Polling remains safe when a firmware active-priority stack or failed
  * route write blocks delivery; never clear an unknown active interrupt. */
 if(!(lpm_read(0x10490000U,0)&1U) || !(lpm_read(0x10480000U,0)&1U) ||
    !(lpm_read(0x10490000U,0x108)&(1U<<25)) ||
    ((lpm_read(0x10490000U,0x858)>>8)&255U)!=1U ||
    ((lpm_read(0x10490000U,0x458)>>8)&255U)!=0x80U ||
    (lpm_read(0x10490000U,0xc14)&(2U<<18)) ||
    (lpm_read(0x10480000U,4)&255U)!=0xf0U ||
    (lpm_read(0x10480000U,8)&7U)>3U ||
    (lpm_read(0x10480000U,0x14)&255U)!=255U ||
    (lpm_read(0x10490000U,0x308)&(1U<<25)) ||
    lpm_read(0x10050000U,0x208)!=240000U)goto no_wait;
 /* Complete MMIO validation just before the wait. A missed deadline must
  * return to temperature/USB/keys instead of sleeping on an expired edge. */
 now=lpm_ticks();
 if(match<=now+24000U)goto no_wait;
 LPM_BARRIER();LPM_WAIT();i9100_lpm_timer_waits++;
 unsigned token=lpm_read(0x10480000U,0x0c),irq=token&1023U;
 if(irq==89)lpm_write(0x10050000U,0x244,1);
 if(irq<1020)lpm_write(0x10480000U,0x10,token);
 if(irq==89)i9100_lpm_timer_acks++;
 else{i9100_lpm_timer_delivery=0;i9100_lpm_timer_faults++;}
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 lpm_wdt_pet();
#endif
 return;
no_wait:
 i9100_lpm_timer_ready=0;i9100_lpm_timer_faults++;
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 lpm_wdt_pet();
#endif
 /* Fail awake: future main-loop iterations still monitor temperature,
  * timeout, cable and USB. Do not reset the cell's charging deadline. */
}
#ifdef I9100_PANEL_SLEEP_BUILD
static uint32_t lpm_panel_gpio_read(void *cookie,unsigned off)
{(void)cookie;return lpm_read(0x11000000U,off);}
static void lpm_panel_gpio_write(void *cookie,unsigned off,uint32_t value)
{(void)cookie;lpm_write(0x11000000U,off,value);}
static void lpm_panel_delay(void *cookie,unsigned us){lpm_delay(cookie,us);}
static unsigned lpm_panel_enter(void *cookie){(void)cookie;return 0;}
static void lpm_panel_leave(void *cookie,unsigned token){(void)cookie;(void)token;}
static int lpm_panel_read_byte(void *cookie,unsigned command,uint8_t *value)
{return i9100_panel_spi_read_byte(cookie,command,value);}
static int lpm_panel_command(void *cookie,unsigned command)
{return i9100_panel_spi_word(cookie,command);}
static uint32_t lpm_panel_scan_read(void *cookie){(void)cookie;return lpm_read(0x11c00000U,0);}
static void lpm_panel_scan_write(void *cookie,uint32_t value){(void)cookie;lpm_write(0x11c00000U,0,value);}
static void lpm_panel_wait(void *cookie,unsigned ms)
{
 (void)cookie;uint64_t end=lpm_ticks()+(uint64_t)ms*24000U;
 while(!lpm_clock_failed() && lpm_ticks()<end)lpm_sleep_tick();
}
static int lpm_panel_awake(struct i9100_panel_sleep *panel)
{return !panel->qualified || !i9100_panel_sleep_change(panel,1);}
#endif
static uint32_t lpm_hw_read(void *cookie,unsigned region,unsigned off)
{
 static const unsigned bases[4]={0x11400000U,0x11000000U,0x10030000U,0x13910000U};
 (void)cookie;if(region>=4 || (off&3) || off>=(region==2?65536U:4096U))return 0xffffffffU;
 return lpm_read(bases[region],off);
}
static void lpm_hw_write(void *cookie,unsigned region,unsigned off,uint32_t value)
{
 static const unsigned bases[4]={0x11400000U,0x11000000U,0x10030000U,0x13910000U};
 (void)cookie;if(region<4 && !(off&3) && off<(region==2?65536U:4096U))lpm_write(bases[region],off,value);
}
static void lpm_enter(void *cookie){(void)cookie;}
static void lpm_leave(void *cookie){(void)cookie;}
static unsigned lpm_revision(void)
{
 unsigned address=boot_reg_r2?boot_reg_r2:0x40000100U;
 if(address<0x40000000U || address>0x4000f000U || (address&3))return 0xffffffffU;
 unsigned end=address+4096U;volatile uint32_t *p=(void*)(uintptr_t)address;
 while((unsigned)p+8<=end){unsigned size=p[0],tag=p[1];
  if(size<2 || size>(end-(unsigned)p)/4)break;
  if(tag==0x54410007U && size>=3 && p[2]<=15)return p[2];p+=size;}
 return 0xffffffffU;
}
static int lpm_prepare_download(void)
{
#ifdef I9100_STANDALONE_CHARGE_BUILD
 /* Only a charger already controlled by this loader can be checked here.
  * Pre-initialization firmware fallback keeps its original reset route. */
 if(i9100_lpm_boot_owned && i9100_lpm_battery.ready &&
    i9100_lpm_battery.io.pmic_read && i9100_lpm_battery.io.pmic_write &&
    i9100_lpm_battery.io.sub_enable){
  unsigned in_service=i9100_lpm_boot_in_service;
  i9100_lpm_download_attempts++;i9100_lpm_download_confirmed=0;
  i9100_lpm_boot_in_service=1;
  unsigned stopped=i9100_power_stop(&i9100_lpm_battery);
#if defined(CONFIG_EXYNOS_CDCACM4210)
  extern void usbcdc4210_charge_stop_proof(unsigned);
  usbcdc4210_charge_stop_proof(stopped);
#endif
  i9100_lpm_boot_in_service=in_service;
  if(!stopped){
   i9100_lpm_download_denied++;
   i9100_lpm_battery.valid=0;i9100_lpm_battery.reason=I9100_POWER_IO;i9100_lpm_battery.errors++;
   i9100_lpm_boot_gate.samples=i9100_lpm_boot_gate.ready=0;i9100_lpm_boot_gate.first_ns=0;
   if(!i9100_lpm_boot_fault){i9100_lpm_boot_fault=12;i9100_lpm_fault_phase=i9100_lpm_boot_phase;}
#if defined(CONFIG_EXYNOS_CDCACM4210)
   extern void usbcdc4210_charge_set_boot_ready(unsigned);
   usbcdc4210_charge_set_boot_ready(0);
#endif
   return 0;
  }
  /* No callback or synchronous USB log runs between confirmed off/reset. */
  i9100_lpm_download_confirmed=1;i9100_lpm_boot_active=0;
 }
#endif
 return 1;
}
static int lpm_download(void)
{
 if(!lpm_prepare_download())return 0;
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 lpm_power_save_exit(0);
 lpm_wdt_disarm();
#endif
 lpm_write(0x10020000U,0x808,0x12345678U);lpm_write(0x10020000U,0x80c,0x12345671U);
 lpm_write(0x10020000U,0x400,1);for(;;)LPM_WAIT();
}
static int lpm_screen_bind(struct i9100_charge_screen *screen,unsigned *window)
{
 /* S-Boot 4d4209f8 programs window2/ARGB8888; XNU uses window0/RGB888.
  * Only the original full-screen sole enabled layer is eligible. */
 unsigned selected=5;
 for(unsigned n=0;n<5;n++)if(lpm_read(0x11c00000U,0x20+n*4)&1U){
  if(selected!=5)return 0;selected=n;
 }
 if(selected!=0 && selected!=2)return 0;
 unsigned con=lpm_read(0x11c00000U,0x20+selected*4);
 unsigned base=lpm_read(0x11c00000U,0xa0+selected*8),pitch=lpm_read(0x11c00000U,0x100+selected*4);
 unsigned xy=lpm_read(0x11c00000U,0x44+selected*16),end=lpm_read(0x11c00000U,0xd0+selected*8);
 if(!i9100_charge_bind(screen,con,base,pitch,xy,end) || !i9100_charge_screen_valid(screen))return 0;
 *window=selected;return 1;
}
#ifdef I9100_STANDALONE_CHARGE_BUILD
uint64_t i9100_boot_charge_ticks(void){return lpm_ticks();}
void i9100_boot_charge_service(void)
{
 if(!i9100_lpm_boot_active || i9100_lpm_boot_in_service)return;
 uint64_t now=lpm_ticks();
 if(lpm_clock_failed()){lpm_clock_hold(0);return;}
 if(now<i9100_lpm_boot_next)return;
 i9100_lpm_boot_in_service=1;
 unsigned result=i9100_power_poll(&i9100_lpm_battery);
 uint64_t sampled=lpm_ticks();
 if(lpm_clock_failed()){
  i9100_lpm_boot_in_service=0;
  lpm_clock_hold(result==(unsigned)I9100_POWER_IO);return;
 }
 i9100_lpm_boot_sample_ticks=sampled;
 i9100_charge_start_update(&i9100_lpm_boot_gate,&i9100_lpm_battery,result,(sampled/24U)*1000U);
 i9100_lpm_boot_polls++;i9100_lpm_boot_next=sampled+24000000U;
#if defined(CONFIG_EXYNOS_CDCACM4210)
 /* A sample from USB/draw progress can revoke an earlier main-loop
  * admission. Never ACK boot against a stale, separate local gate. */
 extern void usbcdc4210_charge_set_boot_ready(unsigned);
 if(result || i9100_lpm_boot_fault ||
    !i9100_charge_start_ready(&i9100_lpm_boot_gate,(sampled/24U)*1000U))
  usbcdc4210_charge_set_boot_ready(0);
#endif
 i9100_lpm_boot_in_service=0;
}
static void lpm_boot_report(unsigned stage)
{
 i9100_lpm_boot_phase=stage;
#if defined(CONFIG_EXYNOS_CDCACM4210)
 extern void usbcdc4210_charge_boot_report(const unsigned[8]);
 extern void usbcdc4210_charge_boot_report_passive(const unsigned[8]);
 unsigned fields[8]={stage,i9100_lpm_boot_polls,i9100_lpm_battery.valid,
  i9100_lpm_battery.percent,i9100_lpm_battery.millivolts,i9100_lpm_battery.charging,
  (unsigned)i9100_lpm_battery.reason,i9100_lpm_battery.timeout};
 if(stage==7U)usbcdc4210_charge_boot_report_passive(fields);
 else usbcdc4210_charge_boot_report(fields);
#endif
}
void i9100_boot_charge_stage(unsigned stage)
{
 if(!i9100_lpm_boot_active)return;
 i9100_boot_charge_service();lpm_boot_report(stage);
}
#endif
static void lpm_charge_render_progress(void)
{
#ifdef I9100_STANDALONE_CHARGE_BUILD
 i9100_boot_charge_service();
#if defined(CONFIG_EXYNOS_CDCACM4210)
 usbcdc_poll();
#endif
#endif
}
static void lpm_fimd_trigger(void)
{
 /* Wait up to 25ms for any in-flight I80 transfer (SWTRGCMD_I80, bit 1) to
  * finish before issuing the next trigger, so a blank/unblank transition
  * colliding with a 1Hz draw is never silently dropped by FIMD. */
 uint64_t limit=lpm_ticks()+600000U;
 while(!lpm_clock_failed() && (lpm_read(0x11c00000U,0x1a4)&2U) && lpm_ticks()<limit){
#if defined(CONFIG_EXYNOS_CDCACM4210)
  extern void usbcdc_poll(void);
  usbcdc_poll();
#endif
 }
 LPM_BARRIER();lpm_write(0x11c00000U,0x1a4,3);
}
void i9100_standalone_charge_gate(void)
{
#ifdef I9100_STANDALONE_CHARGE_BUILD
 unsigned resuming=i9100_lpm_resume_charge;
 i9100_lpm_resume_charge=0;
 if(!resuming && (i9100_boot_source.flags&1U))lpm_capture_charge_epoch();
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 if(!resuming && lpm_read(0x10020000U,0x810U)==I9100_LPM_WDT_MAGIC){
  lpm_wdt_disarm();
  lpm_write(0x10020000U,0x808U,0x12345678U);
  lpm_write(0x10020000U,0x80cU,0x12345670U);
  return;
 }
#endif
 if(!resuming && !lpm_boot_requested(&i9100_boot_source))return;
 /* A resumed clock-fault hold keeps its checked OFF result. Reinitializing
  * the broken timer and retrying Download must not erase that stop debt. */
 if(!lpm_clock_failed()){
  if(!lpm_timer_init() && (!lpm_clock_failed() || !i9100_lpm_boot_owned))(void)lpm_download();
 }else if(!i9100_lpm_boot_owned)(void)lpm_download();
 /* Bootloader watchdog must not reset a supervised charger every few seconds. */
 lpm_write(0x10060000U,0,lpm_read(0x10060000U,0)&~((1U<<5)|1U));
 /* The IO cookie must outlive this gate while bootstrap supervision runs. */
 i9100_lpm_hw=(struct i9100_power_hw){0,lpm_hw_read,lpm_hw_write,lpm_delay,lpm_enter,lpm_leave};
 struct i9100_power_io io={0};io.cookie=&i9100_lpm_hw;io.pmic_read=i9100_power_pmic_read;
 io.pmic_write=i9100_power_pmic_write;io.fuel_read=i9100_power_fuel_read;
 io.adc_read=i9100_power_adc_read;io.sub_read=i9100_power_sub_read;
 io.sub_enable=i9100_power_sub_enable;io.muic_read=i9100_power_muic_read;
 io.muic_write=i9100_power_muic_write;io.now_ns=lpm_now;
 if(!resuming){
  if(i9100_power_init(&i9100_lpm_battery,&io,lpm_revision()))lpm_download();
  lpm_restore_charge_epoch();
  i9100_lpm_boot_gate=(struct i9100_charge_start){0};i9100_lpm_boot_polls=0;
 }
 /* Enable and supervise the safe charger BEFORE lengthy USB setup. Resume
  * keeps the original full/timeout/thermal latches and charge_start epoch. */
 i9100_lpm_boot_active=i9100_lpm_boot_owned=1;i9100_lpm_boot_next=0;i9100_boot_charge_service();
#if defined(CONFIG_EXYNOS_CDCACM4210)
   extern void usbcdc4210_charge_render_report(const unsigned[8]);
   extern void usbcdc4210_charge_dirty_report(const unsigned[8]);
   extern void usbcdc4210_charge_start_report(const unsigned[8]);
   extern void usbcdc4210_charge_transport_report(void);
   extern void usbcdc4210_charge_fault_report(const unsigned[8]);
 extern void usbcdc4210_charge_identity(int);
 extern void usbcdc4210_charge_timed_report(const struct i9100_charge_report *);
 extern void usbcdc4210_charge_sense_report(const unsigned[8],const unsigned[8]);
 extern void usbcdc4210_charge_aux_session(struct i9100_charge_aux_session *);
 extern void usbcdc4210_charge_policy_report(const unsigned[8]);
 extern void usbcdc4210_charge_download_report(const unsigned[8]);
 extern void usbcdc4210_charge_screen_report(unsigned,unsigned,unsigned,unsigned);
 extern void usbcdc4210_charge_fimd_report(const unsigned[8]);
 extern unsigned usbcdc4210_charge_take_action(void);
 extern unsigned usbcdc4210_charge_release_action(unsigned);
 extern void usbcdc4210_charge_set_boot_ready(unsigned);
 usbcdc4210_charge_identity(1);usbcdc4210_init();
#endif
 uint64_t next_report=0,pressed=0,show_until=lpm_ticks()+720000000U;unsigned report_sequence=0;
 struct i9100_charge_sense latest_sense;struct i9100_charge_aux aux={0};unsigned sense_reported_sequence=0;
 i9100_charge_sense_unknown(&latest_sense);
 unsigned window=0,blanked=0;
 i9100_charge_renderer_reset(); /* Normal boot may have reused this scanout. */
 struct i9100_charge_screen screen={0};unsigned screen_ok=lpm_screen_bind(&screen,&window),animation=0,drawn=0;
#ifdef I9100_PANEL_SLEEP_BUILD
 struct i9100_panel_spi panel_spi={0};struct i9100_panel_sleep panel={0};
 panel_spi.io=(struct i9100_panel_spi_io){0,lpm_panel_gpio_read,lpm_panel_gpio_write,
  lpm_panel_delay,lpm_panel_enter,lpm_panel_leave};
 panel.io=(struct i9100_panel_sleep_io){&panel_spi,lpm_panel_read_byte,lpm_panel_command,
  lpm_panel_scan_read,lpm_panel_scan_write,lpm_panel_wait};
 /* Unknown wiring/state uses the original supervised black-map path. Its
  * qualification error remains visible; no sleep command is sent. */
 if(screen_ok)(void)i9100_panel_probe(&panel);
#endif
 if(!screen_ok && (lpm_read(0x11c00000U,0x28)&1U))window=2;
 unsigned winmap=0x180+window*4,saved_map=lpm_read(0x11c00000U,winmap);
 uint64_t next_draw=0,remote_deadline=0;unsigned remote_action=0;
 struct i9100_charge_start *start_gate=&i9100_lpm_boot_gate;
 unsigned denied_press=0,download_held=0,wake_failed_held=0,home_stuck_low=!(lpm_read(0x11000000U,0xc64)&(1U<<5));
 unsigned detach_pending=0;
 unsigned clock_reported=0;
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 volatile uint32_t *lpm_bc=(volatile uint32_t *)0x7ffe0200U;
 unsigned lpm_bc_seq=0;
 lpm_bc[0]=0x4c503949U;lpm_bc[1]=0;lpm_bc[2]=0;lpm_bc[3]=0;
 lpm_bc[4]=0;lpm_bc[5]=0;lpm_bc[6]=0;lpm_bc[7]=0;
 lpm_bc_mirror(lpm_bc);
 lpm_wdt_arm();
 lpm_power_save_enter();
#endif
 for(;;){
  /* Main loop, USB delay and draw progress share one supervised sample
   * schedule. Only the service owns power_poll and startup admission. */
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_wdt_pet();
  lpm_bc[1]=++lpm_bc_seq;lpm_bc[2]=1U;lpm_bc_mirror(lpm_bc);
#endif
  i9100_boot_charge_service();uint64_t now=lpm_ticks();
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_bc[2]=2U;lpm_bc[3]=(uint32_t)now;lpm_bc[4]=(uint32_t)(now>>32);lpm_bc[5]=i9100_lpm_boot_polls;lpm_bc_mirror(lpm_bc);
#endif
  if(lpm_clock_failed()){
   lpm_clock_hold(0);
   if(!clock_reported){
    lpm_write(0x11c00000U,winmap,(saved_map&~0x01ffffffU)|0x01000000U);
    lpm_write(0x11c00000U,0x1a4,3);blanked=1;
   }
#if defined(CONFIG_EXYNOS_CDCACM4210)
   extern void usbcdc4210_charge_clock_report(const unsigned[8]);
   extern unsigned usbcdc4210_charge_report_requested(void);
   if(!clock_reported || usbcdc4210_charge_report_requested()){
    clock_reported=1;
    const unsigned fault[8]={14,i9100_lpm_fault_phase,i9100_lpm_boot_polls,0,
     i9100_lpm_battery.percent,i9100_lpm_battery.millivolts,i9100_lpm_battery.enabled,(unsigned)I9100_POWER_IO};
    const unsigned clock[8]={i9100_lpm_clock.fault,i9100_lpm_clock.reads,i9100_lpm_clock.same_reads,
     (unsigned)i9100_lpm_clock.last,(unsigned)(i9100_lpm_clock.last>>32),
     i9100_lpm_clock.last_delay_us,i9100_lpm_clock_stop_attempted,i9100_lpm_clock_stop_result};
    usbcdc4210_charge_fault_report(fault);usbcdc4210_charge_clock_report(clock);
   }
   usbcdc_poll();
   unsigned action=usbcdc4210_charge_take_action();
   if(action)(void)usbcdc4210_charge_release_action(action);
   if(remote_action)(void)usbcdc4210_charge_release_action(remote_action);
   remote_action=0;
#else
   clock_reported=1;
#endif
   lpm_sleep_tick();continue;
  }
  if(i9100_lpm_battery.valid)detach_pending=!i9100_lpm_battery.connected;
  if(detach_pending && !i9100_lpm_battery.valid){lpm_sleep_tick();continue;}
#if defined(CONFIG_EXYNOS_CDCACM4210)
   extern unsigned usbcdc4210_charge_take_recovery(void);
   extern unsigned usbcdc4210_charge_report_requested(void);
   unsigned usb_fault=detach_pending?0:usbcdc4210_charge_take_recovery();
   if(usb_fault){
    /* USB never resets directly. Lease one existing, checked-stop route;
     * a failed stop remains supervised and does not retry this recovery. */
    if(!lpm_download()){
     if(!i9100_lpm_boot_fault){i9100_lpm_boot_fault=13;i9100_lpm_fault_phase=i9100_lpm_boot_phase;}
    }
   }
   if(usbcdc4210_charge_report_requested())next_report=0;
   unsigned boot_ready=!i9100_lpm_boot_fault && i9100_charge_start_ready(start_gate,lpm_now(0));
#ifdef I9100_PANEL_SLEEP_BUILD
   if(panel.qualified && panel.stage==I9P_FAULT)boot_ready=0;
#endif
   usbcdc4210_charge_set_boot_ready(boot_ready);
   struct i9100_charge_aux_session aux_session;
   usbcdc4210_charge_aux_session(&aux_session);
   unsigned aux_safe=!i9100_lpm_boot_fault && i9100_lpm_battery.valid && i9100_lpm_battery.present &&
    i9100_lpm_battery.connected && !i9100_lpm_battery.stop_uncertain &&
    !i9100_lpm_battery.thermal_block && !remote_action;
   unsigned aux_published=i9100_charge_aux_progress(&aux,&latest_sense,&i9100_lpm_battery,&i9100_lpm_hw,&aux_session,aux_safe);
   if(aux_published==1)next_report=0;
   if(now>=next_report){
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
    lpm_bc[2]=3U;lpm_bc_mirror(lpm_bc);
#endif
    /* Freeze EVERY policy field before the first USB writer can call the
     * supervisor again. Sending this group remains interruptible by safe
     * monitoring; it never locks out sampling to preserve a log record. */
    struct i9100_power_state observed;
    struct i9100_charge_start observed_gate;
    memcpy(&observed,&i9100_lpm_battery,sizeof(observed));
    memcpy(&observed_gate,start_gate,sizeof(observed_gate));
    unsigned observed_polls=i9100_lpm_boot_polls;
    uint64_t observed_ticks=i9100_lpm_boot_sample_ticks,observed_next=i9100_lpm_boot_next;
    struct i9100_charge_sense sense;i9100_charge_sense_copy(&sense,&latest_sense);
    ++report_sequence;
    uint64_t measured=lpm_ticks();
    if(lpm_clock_failed()){i9100_boot_charge_service();continue;}
    next_report=measured+720000000U;
    struct i9100_charge_report report={0};
    report.sequence=report_sequence;report.milliseconds=measured/24000U;
    report.valid=observed.valid;report.percent=observed.percent;
    report.millivolts=observed.millivolts;report.temperature_deci_c=observed.temperature_deci_c;
    report.charging=observed.charging;report.reason=observed.reason;
    report.full=observed.full;report.timeout=observed.timeout;report.recharging=observed.recharging;
    report.elapsed_seconds=i9100_power_elapsed(observed.charge_start,
      observed.charge_elapsed_base,measured/24U*1000U)/1000000000ULL;
    unsigned sense_timing[8],sense_registers[8];
    unsigned sense_availability=I9100_CHARGE_SENSE_V2_UNKNOWN;
    if(sense.sequence && sense.mask && sense.finished_ns>=sense.started_ns){
     uint64_t finished_ms=sense.finished_ns/1000000ULL,measured_ms=measured/24000U;
     unsigned fresh=finished_ms<=measured_ms && measured_ms-finished_ms<=1502U;
     sense_availability=sense.sequence!=sense_reported_sequence && fresh?
      I9100_CHARGE_SENSE_V2_CURRENT:I9100_CHARGE_SENSE_V2_HISTORICAL;
    }
    i9100_charge_sense_words_v2(&sense,report.sequence,sense_availability,sense_timing,sense_registers);
    if(sense_availability==I9100_CHARGE_SENSE_V2_CURRENT)sense_reported_sequence=sense.sequence;
    unsigned policy[8]={report_sequence,observed_polls,(unsigned)observed_ticks,(unsigned)(observed_ticks>>32),
      (unsigned)observed_next,(unsigned)(observed_next>>32),observed_gate.samples,boot_ready};
    unsigned download[8]={report_sequence,i9100_lpm_download_attempts,i9100_lpm_download_denied,
      i9100_lpm_download_confirmed,observed.valid,observed.enabled,observed.stop_uncertain,(unsigned)observed.reason};
    unsigned fb[8]={lpm_read(0x11c00000U,0x20),lpm_read(0x11c00000U,0x28),
      lpm_read(0x11c00000U,0xb0),lpm_read(0x11c00000U,0x108),
      lpm_read(0x11c00000U,0x64),lpm_read(0x11c00000U,0xe0),
      lpm_read(0x11c00000U,0x188),blanked};
    unsigned render[8]={i9100_charge_render.art_ok,i9100_charge_render.art_frame,
      i9100_charge_render.frames,i9100_charge_render.stores,i9100_charge_render.last_stores,
      i9100_charge_render.unchanged,i9100_lpm_timer_rearms,i9100_lpm_timer_faults};
    unsigned dirty[8]={i9100_charge_render.frames,i9100_charge_render.compared,
      i9100_charge_render.last_compared,i9100_charge_render.body_rebuilds,
      i9100_charge_render.progress_calls,i9100_charge_render.initial_hidden,
      i9100_charge_render.initial_committed,drawn};
    unsigned startup[8]={boot_ready,observed_gate.samples,observed_gate.blocked_presses,
      observed.present,observed.millivolts,observed.percent,observed.errors,(unsigned)observed.reason};
    unsigned fault[8]={i9100_lpm_boot_fault,i9100_lpm_fault_phase,observed_polls,
      observed.valid,observed.percent,observed.millivolts,observed.enabled,(unsigned)observed.reason};
#ifdef I9100_PANEL_SLEEP_BUILD
    extern void usbcdc4210_charge_panel_report(const unsigned[8]);
    extern void usbcdc4210_charge_panel_identity_report(const unsigned[4]);
    extern void usbcdc4210_charge_panel_recovery_report(const unsigned[4]);
    unsigned panel_fields[8]={panel.qualified,panel.stage,panel.error,panel.mode,panel.commands,
      panel.saved_scanout,panel.owned_scanout,lpm_panel_scan_read(0)};
    unsigned panel_identity[4]={panel.identity_reads,panel.id[0],panel.id[1],panel.id[2]};
    unsigned panel_recovery[4]={panel.recovery_attempts,panel.recovery_commands,panel.cleanup_error,panel.stage};
#endif
    /* Fits in the FIRST 64-byte packet. A stalled bulk stream still leaves
     * the actual wake/epoch result instead of half a long battery line. */
    extern void usbcdc4210_charge_liveness_report(const unsigned[6]);
    const unsigned liveness[6]={i9100_lpm_timer_probe|(i9100_lpm_wfi_enabled?0U:0x100U),i9100_lpm_timer_waits,
      i9100_lpm_timer_acks,observed_polls,i9100_lpm_epoch_result,(unsigned)observed.reason};
    usbcdc4210_charge_liveness_report(liveness);
    lpm_charge_epoch_report();
    usbcdc4210_charge_timed_report(&report);
    usbcdc4210_charge_sense_report(sense_timing,sense_registers);
    usbcdc4210_charge_policy_report(policy);
    usbcdc4210_charge_download_report(download);
    usbcdc4210_charge_screen_report(drawn,(unsigned)screen.pixels,screen.stride,screen.bpp);
    usbcdc4210_charge_fimd_report(fb);usbcdc4210_charge_render_report(render);
    usbcdc4210_charge_dirty_report(dirty);usbcdc4210_charge_start_report(startup);
    usbcdc4210_charge_transport_report();
    if(fault[0])usbcdc4210_charge_fault_report(fault);
#ifdef I9100_PANEL_SLEEP_BUILD
    usbcdc4210_charge_panel_report(panel_fields);
    usbcdc4210_charge_panel_identity_report(panel_identity);
    usbcdc4210_charge_panel_recovery_report(panel_recovery);
#endif
   }
#endif
  if(i9100_lpm_battery.valid && !i9100_lpm_battery.connected){
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
   lpm_bc[2]=4U;lpm_bc_mirror(lpm_bc);
#endif
   /* Act on a sampled detach before examining key or serial boot requests.
    * A failed disable leaves supervision active for the next fresh sample. */
   detach_pending=1;
   if(i9100_power_stop(&i9100_lpm_battery)){
    if(!blanked){
     lpm_write(0x11c00000U,winmap,(saved_map&~0x01ffffffU)|0x01000000U);
     lpm_fimd_trigger();
    }
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
    lpm_power_save_exit(0);
    lpm_wdt_disarm();
#endif
    LPM_BARRIER();
    lpm_write(0x10020000U,0x330c,lpm_read(0x10020000U,0x330c)&~256U);
    LPM_BARRIER();
    for(;;)LPM_WAIT();
   }
   i9100_lpm_battery.valid=0;
   lpm_sleep_tick();
   continue;
  }
  /* Battery IO/report/USB may have taken time. The two-second Power hold
   * starts at the observed key state, never at the loop's stale timestamp. */
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_bc[2]=5U;lpm_bc_mirror(lpm_bc);
#endif
  unsigned keys=lpm_read(0x11000000U,0xc44),home=lpm_read(0x11000000U,0xc64);
  now=lpm_ticks();
  if(lpm_clock_failed()){i9100_boot_charge_service();continue;}
  if(!(keys&1U) && !(home&(1U<<5))){
   if(!download_held){download_held=1;(void)lpm_download();}
  }else download_held=0;
  unsigned power_held=!(keys&(1U<<7));
  if(home&(1U<<5))home_stuck_low=0;
  unsigned home_wake=!home_stuck_low && !(home&(1U<<5)) && (keys&1U);
  if(power_held && !pressed)pressed=now;
  if(power_held || home_wake){
   show_until=now+720000000U;
   if(blanked && !wake_failed_held){
#ifdef I9100_PANEL_SLEEP_BUILD
    if(lpm_panel_awake(&panel)){
#endif
     lpm_write(0x11c00000U,winmap,saved_map);
     /* An unchanged battery sprite will not schedule a later redraw.
      * Submit the restored window now so I80 can leave its black frame. */
     lpm_fimd_trigger();blanked=0;
     now=lpm_ticks();show_until=now+720000000U;
#ifdef I9100_PANEL_SLEEP_BUILD
    }else wake_failed_held=1;
#endif
   }
  }else wake_failed_held=0;
  if(power_held){
   if(now-pressed>=48000000U && !i9100_lpm_boot_fault && i9100_charge_start_ready(start_gate,lpm_now(0)) && !denied_press){
#ifdef I9100_PANEL_SLEEP_BUILD
    if(!lpm_panel_awake(&panel)){(void)lpm_download();continue;}
#endif
    break;
   }
   if(now-pressed>=48000000U && (i9100_lpm_boot_fault || !i9100_charge_start_ready(start_gate,lpm_now(0))) && !denied_press){
    start_gate->blocked_presses++;denied_press=1;
   }
  }else{pressed=0;denied_press=0;}
  now=lpm_ticks();
  if(!blanked && now>=show_until){
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
   lpm_bc[2]=6U;lpm_bc_mirror(lpm_bc);
#endif
   lpm_write(0x11c00000U,winmap,(saved_map&~0x01ffffffU)|0x01000000U);
   /* WINMAP is only the requested scanout. I80 retains the visible old
    * image until a transfer is triggered, even while the loop is alive. */
   lpm_fimd_trigger();blanked=1;
#ifdef I9100_PANEL_SLEEP_BUILD
   if(panel.qualified)(void)i9100_panel_sleep_change(&panel,0);
#endif
  }
  /* A panel wake may sleep120ms; schedule the next draw from the actual
   * post-transition MCT value, not the loop's earlier timestamp. */
  now=lpm_ticks();
  if(screen_ok && !blanked && now>=next_draw){
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
   lpm_bc[2]=7U;lpm_bc_mirror(lpm_bc);
#endif
   unsigned hide_initial=!drawn;
   if(hide_initial){
    lpm_write(0x11c00000U,winmap,(saved_map&~0x01ffffffU)|0x01000000U);
    i9100_charge_render.initial_hidden++;
   }
   if(i9100_charge_draw(&screen,i9100_lpm_battery.valid,i9100_lpm_battery.percent,
      i9100_lpm_battery.connected,i9100_lpm_battery.charging,i9100_lpm_battery.reason,
      i9100_lpm_battery.full,animation++)){
    /* Refresh only after actual final-pixel changes. No transfer is needed
     * for an unchanged SOC/charger state or a sleeping display. */
    if(i9100_charge_render.last_stores && !hide_initial){LPM_BARRIER();lpm_write(0x11c00000U,0x1a4,3);}drawn=1;
    if(hide_initial)i9100_charge_render.initial_committed++;
   }else screen_ok=0;
   if(hide_initial){
    lpm_write(0x11c00000U,winmap,saved_map);
    /* I80 consumers latch the window on the trigger. Release WINMAP first,
     * otherwise the only initial transfer would carry the hidden black. */
    if(drawn && i9100_charge_render.last_stores){LPM_BARRIER();lpm_write(0x11c00000U,0x1a4,3);}
    show_until=lpm_ticks()+720000000U;
   }
   next_draw=lpm_ticks()+24000000U; /* Actual completion time; at most 1Hz. */
  }
#if defined(CONFIG_EXYNOS_CDCACM4210)
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_bc[2]=8U;lpm_bc[6]=boot_ready;lpm_bc[7]=(blanked<<1)|drawn;lpm_bc_mirror(lpm_bc);
#endif
  usbcdc_poll();
  unsigned received_action=usbcdc4210_charge_take_action();
  /* Drawing, panel transitions and USB polling may have consumed time.
   * The grace period starts after the completed ACK is actually leased,
   * never from the older timestamp taken before those operations. */
  now=lpm_ticks();
  if(lpm_clock_failed()){
   if(received_action)(void)usbcdc4210_charge_release_action(received_action);
   if(remote_action)(void)usbcdc4210_charge_release_action(remote_action);
   remote_action=0;i9100_boot_charge_service();continue;
  }
  if(received_action && !remote_action){remote_action=received_action;remote_deadline=now+12000000U;}
  if(remote_action && now>=remote_deadline){
   if(remote_action==2)(void)lpm_download();
   if(remote_action==1 && !i9100_lpm_boot_fault && i9100_charge_start_ready(start_gate,lpm_now(0))){
#ifdef I9100_PANEL_SLEEP_BUILD
    if(lpm_panel_awake(&panel))break;
#else
    break;
#endif
   }
   (void)usbcdc4210_charge_release_action(remote_action);
   remote_action=0;
  }
#endif
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
  lpm_bc[2]=9U;lpm_bc_mirror(lpm_bc);
#endif
  lpm_sleep_tick();
 }
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 lpm_power_save_exit(1);
 lpm_wdt_disarm();
#endif
#ifdef I9100_PANEL_SLEEP_BUILD
 if(!lpm_panel_awake(&panel)){
  (void)lpm_download();i9100_boot_charge_failure(12);return;
 }
#endif
 if(blanked){lpm_write(0x11c00000U,winmap,saved_map);lpm_fimd_trigger();}
 i9100_lpm_boot_next=0;i9100_lpm_boot_phase=1;
 /* The plain bootstrap supervisor replaces the standalone periodic gate;
  * retaining an enabled comparator without its loop leaves pending IRQ89. */
 (void)lpm_mct_write(0x240,256,1U<<16);
 lpm_write(0x10050000U,0x244,1);lpm_write(0x10050000U,0x248,0);
 lpm_write(0x10490000U,0x188,1U<<25);lpm_write(0x10490000U,0x288,1U<<25);
 lpm_write(0x10020000U,0x808,0x12345678U);
 lpm_write(0x10020000U,0x80c,0x12345670U);
#if defined(CONFIG_EXYNOS_CDCACM4210)
 usbcdc4210_charge_identity(0);
#endif
#endif
}
#ifdef I9100_STANDALONE_CHARGE_BUILD
void i9100_boot_charge_finish(void *tree,unsigned bytes)
{
 if(!i9100_lpm_boot_active)return;
 uint8_t *slot=i9100_charge_handoff_slot(tree,bytes);
 if(!slot){i9100_boot_charge_failure(11);return;}
 uint8_t *epoch_slot=i9100_charge_property_slot(tree,bytes,"i9100-charge-epoch",160);
 if(!epoch_slot){i9100_boot_charge_failure(11);return;}
 if(i9100_lpm_epoch_marked){
  const uint32_t header[8]={0x57453949U,1,160,i9100_lpm_epoch_result,
   i9100_lpm_epoch_marked,i9100_lpm_epoch_match,(uint32_t)i9100_lpm_epoch_rtc,(uint32_t)(i9100_lpm_epoch_rtc>>32)};
  memcpy(epoch_slot,header,sizeof(header));memcpy(epoch_slot+32,&i9100_lpm_prior_epoch,128);
 }
 struct I9100ChargeHandoff record={0};
 for(;;){
  /* Force one fresh supervised sample immediately before the actual jump,
   * after staging/decode and the host wait, not before either operation. */
  i9100_lpm_boot_next=0;i9100_boot_charge_service();
  if(i9100_charge_start_ready(&i9100_lpm_boot_gate,lpm_now(0))){
   const struct i9100_power_state *battery=&i9100_lpm_battery;
   record.magic=I9100_CHARGE_HANDOFF_MAGIC;record.version=1;record.bytes=sizeof(record);record.flags=7;
   record.revision=battery->revision;record.sub_charger=battery->use_sub;record.polls=i9100_lpm_boot_polls;
   record.valid=battery->valid;record.present=battery->present;record.connected=battery->connected;
   record.percent=battery->percent;record.millivolts=battery->millivolts;
   record.temperature_deci_c=(uint32_t)battery->temperature_deci_c;record.reason=(uint32_t)battery->reason;
   record.full=battery->full;record.timeout=battery->timeout;record.recharging=battery->recharging;
   record.enabled_before=battery->enabled;record.charging_before=battery->charging;
   record.sampled_low=(uint32_t)i9100_lpm_boot_sample_ticks;record.sampled_high=(uint32_t)(i9100_lpm_boot_sample_ticks>>32);
   uint64_t now_ns=(i9100_lpm_boot_sample_ticks/24U)*1000U;
   record.elapsed_seconds=(uint32_t)(i9100_power_elapsed(battery->charge_start,
    battery->charge_elapsed_base,now_ns)/1000000000ULL);
   record.qualified_samples=i9100_lpm_boot_gate.samples;
   record.recovery_seconds=(uint32_t)((i9100_lpm_boot_gate.last_ns-i9100_lpm_boot_gate.first_ns)/1000000000ULL);
   record.fault=i9100_lpm_boot_fault;
   if(i9100_power_stop(&i9100_lpm_battery)){
    uint64_t stopped=lpm_ticks();
    if(!lpm_clock_failed()){
     record.stopped_low=(uint32_t)stopped;record.stopped_high=(uint32_t)(stopped>>32);
     record.enabled_after=battery->enabled;record.charging_after=battery->charging;break;
    }
    lpm_clock_hold(1);
   }
  }
  /* No low-cell reset loop: return to the same charging policy and wait for
   * another qualified Power/remote boot. The cell's deadline is not reset. */
  i9100_boot_charge_stage(8);i9100_lpm_resume_charge=1;
  i9100_standalone_charge_gate();
#if defined(CONFIG_EXYNOS_CDCACM4210)
  usbcdc4210_init(); /* Re-establish normal-loader USB after the held charger. */
#endif
 }
 /* No callback may re-enable the charger after the final checked stop. */
 lpm_write(0x10050000U,0x248,0);lpm_write(0x10490000U,0x188,1U<<25);
 i9100_lpm_boot_active=0;lpm_boot_report(7);
 /* A queued status does not poll USB or call hardware after the stop.
  * Publish the owned DT slot last, then return directly to jump_to_xnu. */
 uint64_t published=lpm_ticks();
 if(lpm_clock_failed()){
  lpm_clock_hold(1);i9100_boot_charge_failure(15);return;
 }
 record.published_low=(uint32_t)published;record.published_high=(uint32_t)(published>>32);
 record.checksum=i9100_charge_handoff_checksum(&record);
 *(volatile uint32_t*)slot=0;LPM_BARRIER();
 memcpy(slot+4,(const uint8_t*)&record+4,sizeof(record)-4U);LPM_BARRIER();
 *(volatile uint32_t*)slot=record.magic;LPM_BARRIER();
#if defined(__arm__) && defined(I9100_STANDALONE_CHARGE_BUILD)
 lpm_icache_disable();
#endif
}
void i9100_boot_charge_failure(unsigned reason)
{
 /* Ordinary boots do not own the charger. A supervised bootstrap cannot
  * leave charging enabled behind an old permanent-spin failure path. */
 if(!i9100_lpm_boot_owned)return;
 if(!i9100_lpm_boot_fault){
  i9100_lpm_boot_fault=reason?reason:1U;i9100_lpm_fault_phase=i9100_lpm_boot_phase;
 }
 i9100_lpm_boot_active=1;i9100_boot_charge_stage(9);
 for(;;){
  i9100_lpm_resume_charge=1;
  /* The failure latch forbids Power/remote boot of the same bad payload.
   * Temperature, charge deadline, logs, unplug and Download stay live. */
  i9100_standalone_charge_gate();
 }
}
#endif
#endif
