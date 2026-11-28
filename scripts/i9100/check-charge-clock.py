#!/usr/bin/env python3
"""Actual standalone clock, bus, policy and gate; all peripheral IO is modeled."""
import os,sys
if os.environ.get('I9100_CPU_CAPPED')!='1':
    os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',sys.executable,'-B',__file__],dict(os.environ,I9100_CPU_CAPPED='1'))
from datetime import datetime,timezone
import hashlib,json,subprocess,uuid
from pathlib import Path
REPO=Path(__file__).resolve().parents[2];ROOT=REPO.parent
FILES=('board/samsung/i9100-charge-clock.h','board/samsung/i9100-lpm.h',
       'board/samsung/charge/i9100_power.c','board/samsung/charge/i9100_power.h',
       'board/samsung/charge/i9100_power_bus.c','board/samsung/charge/i9100_panel_spi.h')
SOURCE=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <setjmp.h>
#include "main/i9100-boot-source.h"
static uint32_t readl(void *);
static void writel(uint32_t,void *);
void usbcdc_poll(void);
int usbcdc4210_init(void);
static jmp_buf escaped;
static uint32_t retained_page[1024];
#define I9100_CHARGE_CLOCK_RETAIN_PAGE retained_page
#define I9100_CONTROL_TAG "0123456789abcdef"
#define I9100_CHARGER_TAG "fedcba9876543210"
#define CONFIG_EXYNOS_CDCACM4210 1
#define CONFIG_SAMSUNG_I9100 1
#define I9100_STANDALONE_CHARGE_BUILD 1
#define LPM_BARRIER() do{}while(0)
#define LPM_MASK_IRQ() do{}while(0)
#define LPM_WAIT() do{assert(!"Unexpected model WFI/reset");}while(0)
unsigned boot_reg_r2=0;
struct I9100BootSource i9100_boot_source;
#include "board/samsung/i9100-lpm.h"
enum {MOVE,FROZEN,HIGH_BROKEN,SLOW};
static unsigned mode,step,clock_read_count,freeze_read,hi_calls,gate_running;
static uint64_t ticks,freeze_at;
static uint32_t gpio0[1024],gpio1[1024],cmu[16384],adc_regs[16],mct[1024],gicd[1024],gicc[1024],fimd[2304];
static unsigned gpio_writes,adc_starts,adc_poll,enters,leaves,connected,thermistor,force_bus;
static unsigned pmic_status_reads,sub_off_calls,sub_on_calls,valid_after_fault,black_presentations;
static unsigned fault_reports,clock_reports,release_calls,action_given,late_report;
static unsigned rtc_transfers,rtc_readbacks,rtc_fail_settle;
static unsigned fail_stop_clock,stop_confirm_reads,fail_publish_clock,expected_stop_result=2;
static uint8_t pmic[256],muic[256];
static uint32_t readl(void *pointer){
 uintptr_t address=(uintptr_t)pointer;
 if(address>=0x10050000U && address<0x10051000U){
  unsigned off=(unsigned)(address-0x10050000U);
  if(off==0x104U){if(mode==HIGH_BROKEN)return ++hi_calls;return (uint32_t)(ticks>>32);}
  if(off==0x100U){
   clock_read_count++;
   if(freeze_read && clock_read_count>=freeze_read)mode=FROZEN;
   if(freeze_at && ticks>=freeze_at)mode=FROZEN;
   if(mode==MOVE)ticks+=step;
   if(mode==SLOW && !(clock_read_count%32768U))ticks++;
   return (uint32_t)ticks;
  }
  return mct[off/4U];
 }
 if(address>=0x11400000U && address<0x11401000U)return gpio0[(address-0x11400000U)/4U];
 if(address>=0x11000000U && address<0x11001000U){
  unsigned off=(unsigned)(address-0x11000000U);uint32_t value=gpio1[off/4U];
  if(off==0x104U){value=(value&~0x30U)|(connected?0U:0x20U);if(!(value&4U))value|=0x10U;}
  return value;
 }
 if(address>=0x10030000U && address<0x10040000U)return cmu[(address-0x10030000U)/4U];
 if(address>=0x13910000U && address<0x13910040U){
  unsigned off=(unsigned)(address-0x13910000U);
  if(off==0 && adc_regs[0]&1U && ++adc_poll>=2U)adc_regs[0]=(adc_regs[0]&~1U)|(1U<<15);
  return off==0xcU?700U:adc_regs[off/4U];
 }
 if(address>=0x10490000U && address<0x10491000U)return address==0x10490004U?2U:gicd[(address-0x10490000U)/4U];
 if(address>=0x10480000U && address<0x10481000U)return address==0x10480018U?1023U:gicc[(address-0x10480000U)/4U];
 if(address>=0x11c00000U && address<0x11c02400U)return fimd[(address-0x11c00000U)/4U];
 if(address==0x10060000U)return 0x21U;
 assert(!"Unexpected model MMIO read");return 0;
}
static void writel(uint32_t value,void *pointer){
 uintptr_t address=(uintptr_t)pointer;
 if(address>=0x10050000U && address<0x10051000U){
  unsigned off=(unsigned)(address-0x10050000U);
  if(off==0x24cU){mct[off/4U]&=~value;return;}
  mct[off/4U]=value;
  if(off==0x240U)mct[0x24cU/4U]|=1U<<16;
  if(off==0x200U)mct[0x24cU/4U]|=1U;
  if(off==0x204U)mct[0x24cU/4U]|=2U;
  if(off==0x208U)mct[0x24cU/4U]|=4U;return;
 }
 if(address>=0x11400000U && address<0x11401000U){gpio_writes++;gpio0[(address-0x11400000U)/4U]=value;return;}
 if(address>=0x11000000U && address<0x11001000U){gpio_writes++;gpio1[(address-0x11000000U)/4U]=value;return;}
 if(address>=0x10030000U && address<0x10040000U){cmu[(address-0x10030000U)/4U]=value;return;}
 if(address>=0x13910000U && address<0x13910040U){
  unsigned off=(unsigned)(address-0x13910000U);adc_regs[off/4U]=value;
  if(off==0 && value&1U){adc_starts++;adc_poll=0;}return;
 }
 if(address>=0x10490000U && address<0x10491000U){gicd[(address-0x10490000U)/4U]=value;return;}
 if(address>=0x10480000U && address<0x10481000U){gicc[(address-0x10480000U)/4U]=value;return;}
 if(address>=0x11c00000U && address<0x11c02400U){fimd[(address-0x11c00000U)/4U]=value;if(address==0x11c001a4U && fimd[0x188U/4U]&0x01000000U)black_presentations++;return;}
 if(address==0x10060000U){assert(!(value&0x21U));return;}
 assert(!"Unexpected model reset/physical write");
}
static void counted_enter(void *cookie){(void)cookie;enters++;}
static void counted_leave(void *cookie){(void)cookie;leaves++;}
static unsigned adc_for(int temperature){
 for(unsigned n=0;n<sizeof(i9100_temp_adc7)/sizeof(*i9100_temp_adc7);n++)if(i9100_temp_adc7[n].temperature==temperature)return i9100_temp_adc7[n].adc;
 assert(0);return 0;
}
static void reset(void){
 mode=MOVE;step=24;ticks=24000000U;clock_read_count=freeze_read=hi_calls=0;freeze_at=0;
 gate_running=gpio_writes=adc_starts=adc_poll=enters=leaves=force_bus=0;connected=1;thermistor=adc_for(250);
 pmic_status_reads=sub_off_calls=sub_on_calls=valid_after_fault=black_presentations=0;
 fault_reports=clock_reports=release_calls=action_given=late_report=0;
 rtc_transfers=rtc_readbacks=rtc_fail_settle=0;
 fail_stop_clock=stop_confirm_reads=fail_publish_clock=0;expected_stop_result=2;
 memset(gpio0,0,sizeof(gpio0));memset(gpio1,0,sizeof(gpio1));memset(cmu,0,sizeof(cmu));memset(adc_regs,0,sizeof(adc_regs));
 memset(mct,0,sizeof(mct));memset(gicd,0,sizeof(gicd));memset(gicc,0,sizeof(gicc));memset(fimd,0,sizeof(fimd));
 memset(pmic,0,sizeof(pmic));memset(muic,0,sizeof(muic));pmic[0]=0x42;pmic[0x10]=2;
 gpio0[0x44U/4U]=0xc0U;gpio0[0x104U/4U]=14;gpio1[0xc44U/4U]=gpio1[0xc64U/4U]=0xffU;
 fimd[0x28U/4U]=1U; /* Invalid framebuffer binding; no host pointer is rendered. */
 memset(&i9100_lpm_clock,0,sizeof(i9100_lpm_clock));memset((void*)i9100_lpm_clock_fault_diag,0,sizeof(i9100_lpm_clock_fault_diag));
 memset(retained_page,0,sizeof(retained_page));memset(&i9100_lpm_clock_retained,0,sizeof(i9100_lpm_clock_retained));
 i9100_lpm_clock_retain_attempted=i9100_lpm_clock_retain_owned=i9100_lpm_clock_retain_outcome=i9100_lpm_clock_retain_pair=0;
 memset(&i9100_lpm_battery,0,sizeof(i9100_lpm_battery));memset(&i9100_lpm_boot_gate,0,sizeof(i9100_lpm_boot_gate));
 memset((void*)i9100_rtc_reset_init_diag,0,sizeof(i9100_rtc_reset_init_diag));i9100_rtc_reset_init_diag[0]=1;
 i9100_lpm_boot_active=i9100_lpm_boot_owned=i9100_lpm_resume_charge=i9100_lpm_boot_in_service=0;
 i9100_lpm_boot_polls=i9100_lpm_boot_phase=i9100_lpm_boot_fault=i9100_lpm_fault_phase=0;
 i9100_lpm_boot_next=i9100_lpm_boot_sample_ticks=0;i9100_lpm_clock_stop_attempted=i9100_lpm_clock_stop_result=0;
 i9100_lpm_hw=(struct i9100_power_hw){0,lpm_hw_read,lpm_hw_write,lpm_delay,counted_enter,counted_leave};
}
static int fake_pmic_read(void *cookie,unsigned reg,uint8_t *out){
 if(reg==0x10U)pmic_status_reads++;
 if(force_bus || lpm_clock_failed())return i9100_power_pmic_read(cookie,reg,out);
 *out=pmic[reg];
 if(fail_stop_clock && reg==0x51U && ++stop_confirm_reads==2U)mode=HIGH_BROKEN;
 return 1;
}
static int fake_pmic_write(void *cookie,unsigned reg,uint8_t value){
 if(force_bus || lpm_clock_failed())return i9100_power_pmic_write(cookie,reg,value);
 pmic[reg]=value;return 1;
}
static int fake_fuel_read(void *cookie,unsigned reg,uint16_t *out){
 if(force_bus || lpm_clock_failed())return i9100_power_fuel_read(cookie,reg,out);
 switch(reg){case 0x21:*out=0x12;break;case 0:*out=0;break;case 9:*out=51200;break;case 0xff:*out=50U*256U;break;default:assert(0);}
 return 1;
}
static int fake_thermistor(void *cookie,unsigned channel,unsigned *out){(void)cookie;assert(channel==7U);*out=thermistor;return 1;}
static int fake_sub_enable(void *cookie,unsigned enabled){if(enabled)sub_on_calls++;else sub_off_calls++;return i9100_power_sub_enable(cookie,enabled);}
static int fake_muic_read(void *cookie,unsigned reg,uint8_t *out){(void)cookie;*out=muic[reg];return 1;}
static int fake_muic_write(void *cookie,unsigned reg,uint8_t value){(void)cookie;muic[reg]=value;return 1;}
static void prime(void){
 struct i9100_power_io io={0};io.cookie=&i9100_lpm_hw;io.pmic_read=fake_pmic_read;io.pmic_write=fake_pmic_write;
 io.fuel_read=fake_fuel_read;io.adc_read=fake_thermistor;io.sub_read=i9100_power_sub_read;io.sub_enable=fake_sub_enable;
 io.muic_read=fake_muic_read;io.muic_write=fake_muic_write;io.now_ns=lpm_now;
 assert(!i9100_power_init(&i9100_lpm_battery,&io,14));i9100_lpm_boot_active=i9100_lpm_boot_owned=1;
 for(unsigned n=0;n<11;n++){if(n)ticks+=24000000U;i9100_boot_charge_service();}
 assert(i9100_lpm_battery.valid && i9100_lpm_battery.enabled && i9100_lpm_boot_gate.ready && i9100_lpm_boot_polls==11U);
}
#define REPORT8(name) void name(const unsigned values[8]){(void)values;}
REPORT8(usbcdc4210_charge_epoch_report) REPORT8(usbcdc4210_charge_boot_report)
void usbcdc4210_charge_boot_report_passive(const unsigned values[8]){assert(values[0]==7U);if(fail_publish_clock)mode=HIGH_BROKEN;}
REPORT8(usbcdc4210_charge_render_report) REPORT8(usbcdc4210_charge_dirty_report) REPORT8(usbcdc4210_charge_start_report)
REPORT8(usbcdc4210_charge_policy_report) REPORT8(usbcdc4210_charge_download_report) REPORT8(usbcdc4210_charge_fimd_report)
void usbcdc4210_charge_rtc_report(const unsigned values[6]){(void)values;}
void usbcdc4210_charge_liveness_report(const unsigned values[6]){(void)values;}
void usbcdc4210_charge_sense_report(const unsigned a[8],const unsigned b[8]){(void)a;(void)b;}
void usbcdc4210_charge_screen_report(unsigned a,unsigned b,unsigned c,unsigned d){(void)a;(void)b;(void)c;(void)d;}
void usbcdc4210_charge_transport_report(void){}
void usbcdc4210_charge_timed_report(const struct i9100_charge_report *r){if(lpm_clock_failed() && r->valid)valid_after_fault++;assert(!valid_after_fault);}
void usbcdc4210_charge_set_boot_ready(unsigned value){if(lpm_clock_failed())assert(!value);}
void usbcdc4210_charge_identity(int value){assert(value==0 || value==1);}
int usbcdc4210_init(void){return 0;}
void usbcdc4210_charge_stop_proof(unsigned stopped){(void)stopped;}
unsigned usbcdc4210_charge_take_recovery(void){return 0;}
void usbcdc4210_charge_fault_report(const unsigned values[8]){assert(values[0]==14U && !values[3]);fault_reports++;}
void usbcdc4210_charge_clock_report(const unsigned values[8]){assert(values[0] && values[6]==1U && values[7]==expected_stop_result);clock_reports++;}
unsigned usbcdc4210_charge_report_requested(void){if(gate_running && clock_reports==1U && !late_report){late_report=1;return 1;}return 0;}
unsigned usbcdc4210_charge_take_action(void){if(gate_running && lpm_clock_failed() && !action_given){action_given=1;return 2;}return 0;}
unsigned usbcdc4210_charge_release_action(unsigned value){assert(value==2U);release_calls++;return 1;}
void usbcdc_poll(void){if(gate_running && clock_reports==2U && release_calls==1U)longjmp(escaped,1);}
static unsigned cases;
static void event(const char *name){
 printf("{\"case\":\"%s\",\"clock_fault\":%u,\"clock_reads\":%u,\"valid\":%u,\"enabled\":%u,\"stop_uncertain\":%u,"
        "\"stop_attempts\":%u,\"stop_result\":%u,\"gpio_writes\":%u,\"enters\":%u,\"leaves\":%u}\n",name,
        i9100_lpm_clock.fault,i9100_lpm_clock.reads,i9100_lpm_battery.valid,i9100_lpm_battery.enabled,i9100_lpm_battery.stop_uncertain,
        i9100_lpm_clock_stop_attempted,i9100_lpm_clock_stop_result,gpio_writes,enters,leaves);cases++;
}
static uint32_t spi_read(void *cookie,unsigned off){(void)cookie;return readl((void*)(uintptr_t)(0x11000000U+off));}
static void spi_write(void *cookie,unsigned off,uint32_t value){(void)cookie;writel(value,(void*)(uintptr_t)(0x11000000U+off));}
static unsigned spi_enter(void *cookie){(void)cookie;enters++;return 9;}
static void spi_leave(void *cookie,unsigned token){(void)cookie;assert(token==9);leaves++;}
static struct i9100_panel_spi spi_setup(void){
 gpio1[0x180U/4U]=(1U<<4)|(1U<<12);gpio1[0x184U/4U]=I9P_CLK;
 gpio1[0x1a0U/4U]=(1U<<12)|(2U<<20);gpio1[0x1a4U/4U]=I9P_CS|(1U<<5);
 struct i9100_panel_spi s={0};s.io=(struct i9100_panel_spi_io){0,spi_read,spi_write,lpm_delay,spi_enter,spi_leave};return s;
}
static int rtc_transfer_facade(struct i9100_power_hw *hw,unsigned fuel,unsigned slave,unsigned reg,
 uint8_t *data,unsigned count,int writing){
 assert(hw==&i9100_lpm_hw && !fuel && slave==6U);rtc_transfers++;
 if(rtc_transfers==1){assert(reg==2U && count==2U && writing && data[0]==3U && data[1]==2U);return 1;}
 if(rtc_transfers==2){assert(reg==4U && count==1U && writing && data[0]==1U);if(rtc_fail_settle)mode=FROZEN;return 1;}
 assert(rtc_transfers==3 && reg==3U && count==1U && !writing);rtc_readbacks++;data[0]=2;return 1;
}
/* ACTUAL_RTC_INITIALIZER */
int main(int argc,char **argv){
 assert(argc==2);uint8_t tree[4096] __attribute__((aligned(4)));
 FILE *tree_file=fopen(argv[1],"rb");assert(tree_file);unsigned tree_bytes=(unsigned)fread(tree,1,sizeof(tree),tree_file);fclose(tree_file);
 assert(tree_bytes && i9100_charge_handoff_slot(tree,tree_bytes));
 reset();uint64_t before=ticks;assert(lpm_power_delay_checked(&i9100_lpm_hw,20000));assert(ticks-before>=480000U && !lpm_clock_failed());event("normal_20ms_delay");
 reset();mode=FROZEN;assert(!lpm_power_delay_checked(&i9100_lpm_hw,5) && lpm_clock_failed()==I9C_STOPPED);event("frozen_delay_returns_failure");
 assert(!lpm_power_delay_checked(&i9100_lpm_hw,0) && lpm_clock_failed()==I9C_STOPPED && i9100_lpm_clock.last_delay_us==5U);event("zero_readiness_preserves_clock_failure");
 assert(!lpm_power_delay_checked(&i9100_lpm_hw,I9C_MAX_DELAY_US+1U) && lpm_clock_failed()==I9C_STOPPED && i9100_lpm_clock.last_delay_us==5U);event("first_clock_fault_is_not_overwritten");
 reset();mode=SLOW;assert(!lpm_power_delay_checked(&i9100_lpm_hw,1) && lpm_clock_failed()==I9C_DELAY_BUDGET);event("moving_too_slow_delay_has_finite_budget");
 reset();mode=HIGH_BROKEN;assert(!lpm_ticks() && lpm_clock_failed()==I9C_INCOHERENT && i9100_lpm_clock.reads==8U);event("incoherent_read_is_bounded");
 reset();(void)lpm_ticks();ticks-=1000U;assert(!lpm_ticks() && lpm_clock_failed()==I9C_BACKWARDS);event("backwards_clock_does_not_underflow_delay");
 reset();mode=FROZEN;ticks=~(uint64_t)0;assert(!lpm_now(0) && lpm_clock_failed()==I9C_RANGE);event("unrepresentable_time_is_not_wrapped");
 reset();ticks=0xffffffffU;uint64_t rolled=lpm_ticks();assert(rolled>0xffffffffU && !lpm_clock_failed());event("normal_low_word_rollover");
 reset();assert(!lpm_power_delay_checked(&i9100_lpm_hw,I9C_MAX_DELAY_US+1U) && lpm_clock_failed()==I9C_ARGUMENT);event("unsupported_delay_is_failure");
 reset();mode=FROZEN;freeze_read=0;uint8_t value=0x5a;uint32_t con=gpio0[0x40U/4U],pull=gpio0[0x48U/4U];
 assert(!i9100_power_pmic_read(&i9100_lpm_hw,0,&value) && value==0x5a && enters==1 && leaves==1);
 assert(gpio0[0x40U/4U]==con && gpio0[0x48U/4U]==pull);event("real_bus_failure_reaches_cleanup");
 unsigned writes=gpio_writes;assert(!i9100_power_pmic_write(&i9100_lpm_hw,0x51,0xc0) && gpio_writes==writes);event("known_bad_clock_blocks_new_transaction");
 reset();adc_regs[0]=0x1234;adc_regs[7]=9;uint32_t adc_con=adc_regs[0],adc_mux=adc_regs[7],gate=cmu[0xc950U/4U];mode=FROZEN;
 unsigned output=0xabcdefU;assert(!i9100_power_adc_read(&i9100_lpm_hw,7,&output) && output==0xabcdefU && adc_starts==1U);
 assert(adc_regs[0]==adc_con && adc_regs[7]==adc_mux && cmu[0xc950U/4U]==gate);event("adc_failure_restores_controller_mux_clock");
 reset();mode=FROZEN;assert(i9100_power_revision(&i9100_lpm_hw)==0xffffffffU);event("revision_delay_failure_is_not_revision14");
 reset();mode=FROZEN;assert(!i9100_power_sub_enable(&i9100_lpm_hw,1) && !(gpio1[0x104U/4U]&4U) && !gpio_writes);event("failed_5ms_interval_does_not_enable");
 assert(i9100_power_sub_enable(&i9100_lpm_hw,0) && !(gpio1[0x104U/4U]&4U));event("direct_gpio_disable_survives_clock_fault");
 reset();struct i9100_panel_spi spi=spi_setup();uint32_t con3=gpio1[0x180U/4U],dat3=gpio1[0x184U/4U],con4=gpio1[0x1a0U/4U],dat4=gpio1[0x1a4U/4U];
 assert(i9100_panel_spi_word(&spi,0x29U) && enters==1 && leaves==1 && !spi.active);
 assert(gpio1[0x180U/4U]==con3 && gpio1[0x184U/4U]==dat3 && gpio1[0x1a0U/4U]==con4 && gpio1[0x1a4U/4U]==dat4);event("healthy_spi_preserves_gpio_state");
 reset();spi=spi_setup();freeze_read=2;
 assert(!i9100_panel_spi_word(&spi,0x29U) && lpm_clock_failed()==I9C_STOPPED && enters==1 && leaves==1 && !spi.active);
 assert(gpio1[0x180U/4U]==con3 && gpio1[0x184U/4U]==dat3 && gpio1[0x1a0U/4U]==con4 && gpio1[0x1a4U/4U]==dat4);event("spi_write_delay_failure_reaches_cleanup");
 reset();spi=spi_setup();freeze_read=42;uint8_t panel_byte=0x5a;
 assert(!i9100_panel_spi_read_byte(&spi,0x0aU,&panel_byte) && panel_byte==0x5a && lpm_clock_failed()==I9C_STOPPED && enters==1 && leaves==1 && !spi.active);event("spi_read_delay_failure_does_not_publish_byte");
 reset();const uint8_t reset_calendar[7]={0,0,0,1,1,0,1};
 checked_rtc_initializer(&i9100_lpm_hw,0,reset_calendar,reset_calendar);
 assert(rtc_transfers==3 && rtc_readbacks==1 && i9100_rtc_reset_init_diag[2]==4 && !lpm_clock_failed());event("rtc_wait_completes_before_readback");
 reset();rtc_fail_settle=1;checked_rtc_initializer(&i9100_lpm_hw,0,reset_calendar,reset_calendar);
 assert(rtc_transfers==2 && !rtc_readbacks && i9100_rtc_reset_init_diag[2]==3 && lpm_clock_failed()==I9C_STOPPED);event("rtc_wait_failure_skips_readback");
 reset();prime();uint64_t start=i9100_lpm_battery.charge_start,base=i9100_lpm_battery.charge_elapsed_base;unsigned polls=pmic_status_reads;
 ticks-=12000000U;i9100_boot_charge_service();assert(lpm_clock_failed()==I9C_BACKWARDS && pmic_status_reads==polls);
 assert(!i9100_lpm_battery.valid && !i9100_lpm_boot_gate.ready && i9100_lpm_boot_fault==14U && !i9100_lpm_battery.enabled && i9100_lpm_battery.stop_uncertain);
 assert(i9100_lpm_battery.charge_start==start && i9100_lpm_battery.charge_elapsed_base==base);event("scheduler_handles_reverse_before_future_deadline");
 writes=gpio_writes;for(unsigned n=0;n<20;n++)i9100_boot_charge_service();assert(gpio_writes==writes && pmic_status_reads==polls);event("fault_hold_never_reenables_or_retries_stop");
 reset();prime();polls=pmic_status_reads;mode=FROZEN;connected=0;thermistor=adc_for(500);lpm_sleep_tick();i9100_boot_charge_service();
 assert(lpm_clock_failed()==I9C_STOPPED && pmic_status_reads==polls && !i9100_lpm_battery.valid && !i9100_lpm_boot_gate.ready && !(gpio1[0x104U/4U]&4U));event("frozen_schedule_revokes_stale_validity");
 reset();prime();force_bus=1;mode=FROZEN;i9100_lpm_boot_next=0;unsigned off=sub_off_calls;i9100_boot_charge_service();
 assert(lpm_clock_failed()==I9C_STOPPED && sub_off_calls==off+1U && i9100_lpm_clock_stop_result==2U && !i9100_lpm_battery.valid);
 assert(enters==leaves);event("policy_bus_clock_failure_stops_once_unknown_stays_unknown");
 reset();prime();i9100_lpm_resume_charge=1;gate_running=1;step=24000U;freeze_at=ticks+5ULL*24000000U;
 if(!setjmp(escaped)){i9100_standalone_charge_gate();assert(!"Clock fault gate booted or returned");}
 assert(lpm_clock_failed() && i9100_lpm_boot_fault==14U && !i9100_lpm_boot_gate.ready && !i9100_lpm_battery.valid);
 assert(fault_reports==2U && clock_reports==2U && late_report==1U && release_calls==1U && black_presentations==1U && !valid_after_fault);
 event("full_gate_fault_report_late_reader_action_cancel_single_black");
 for(unsigned phase=0;phase<2;phase++){
  reset();prime();gate_running=1;expected_stop_result=1;
  if(!phase)fail_stop_clock=1;else fail_publish_clock=1;
  uint8_t *handoff=i9100_charge_handoff_slot(tree,tree_bytes);memset(handoff,0,128);
  unsigned stopped_before=sub_off_calls;
  if(!setjmp(escaped)){i9100_boot_charge_finish(tree,tree_bytes);assert(!"Clock-fault handoff returned to kernel jump");}
  uint32_t magic=0;memcpy(&magic,handoff,4);
  assert(!magic && lpm_clock_failed() && i9100_lpm_clock_stop_result==1U && !i9100_lpm_battery.stop_uncertain && !i9100_lpm_boot_gate.ready);
  assert(sub_off_calls==stopped_before+1U && release_calls==1U);
  event(phase?"publication_clock_fault_withholds_handoff":"post_stop_clock_fault_preserves_confirmed_off_hold");
 }
 printf("SUMMARY cases=%u runtime_diagnostics_are_bss_not_persistent=1\n",cases);return 0;
}
'''

def main():
    out=ROOT/'_relay/display'/('charge-clock-check-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f-')+uuid.uuid4().hex[:8]);out.mkdir()
    hashes={name:hashlib.sha256((REPO/name).read_bytes()).hexdigest() for name in FILES}
    bus_text=(REPO/'board/samsung/charge/i9100_power_bus.c').read_text()
    start=bus_text.index('static void rtc_init_reset_state(');begin=bus_text.index('{',start);depth=1;end=begin+1
    while depth:
        depth+=(bus_text[end]=='{')-(bus_text[end]=='}');end+=1
    rtc_original=bus_text[start:end]
    rtc_fixture=rtc_original.replace('rtc_init_reset_state','checked_rtc_initializer',1).replace('transfer(', 'rtc_transfer_facade(')
    code=out/'actual.c';code.write_text(SOURCE.replace('/* ACTUAL_RTC_INITIALIZER */',rtc_fixture))
    import importlib.util
    spec=importlib.util.spec_from_file_location('clock_check_tree',REPO/'scripts/i9100/prepare-payloads.py')
    tree_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(tree_module)
    tree=out/'tree.bin';tree.write_bytes(tree_module.device_tree())
    report=dict(created=datetime.now(timezone.utc).isoformat(),hardware_tested=False,device_actions=0,sources=hashes,commands=[])
    try:
        commands=[['clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-pointer-to-int-cast',
                   '-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(REPO),'-I'+str(REPO/'include'),str(code),'-o',str(out/'actual')],[str(out/'actual'),str(tree)]]
        for n,args in enumerate(commands):
            log=out/('command-'+str(n)+'.log')
            with log.open('xb') as stream:r=subprocess.run(args,cwd=out,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,check=False)
            report['commands'].append(dict(argv=args,exit_code=r.returncode,log=str(log),log_sha256=hashlib.sha256(log.read_bytes()).hexdigest()))
            if r.returncode:raise RuntimeError('Inspect '+str(log))
        report['cases']=[json.loads(line) for line in (out/'command-1.log').read_text().splitlines() if line.startswith('{')]
        assert len(report['cases'])==28
        report['rtc_function_sha256']=hashlib.sha256(rtc_original.encode()).hexdigest()
        report['rtc_fixture_io_limit']='Actual initializer body with only transfer calls renamed to a register-write/readback facade; its clock/delay is real production code.'
        assert hashes=={name:hashlib.sha256((REPO/name).read_bytes()).hexdigest() for name in FILES}
        report.update(result='PASS_ACTUAL_CLOCK_BUS_POLICY_GATE',source_unchanged=True,
                      limit='Actual clock/bus/policy/service/full gate; peripheral values, positive policy IO, USB transport and MMIO are facades. No actual clock duration, USB, current, GPIO, display, reset or durable fault log claim.')
    except Exception:
        import traceback
        report.update(result='FAIL',failure=traceback.format_exc())
    with (out/'result.json').open('x',encoding='utf8') as saved:json.dump(report,saved,indent=2);saved.write('\n')
    print(json.dumps(dict(result=report['result'],evidence=str(out/'result.json'),cases=len(report.get('cases',[])),device_actions=0)),flush=True)
    return 0 if report['result']=='PASS_ACTUAL_CLOCK_BUS_POLICY_GATE' else 1
if __name__=='__main__':raise SystemExit(main())
