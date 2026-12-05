#!/usr/bin/env python3
"""Test the actual charger USB receive and ACK-completion path in a register model.

No device/flash/reset. W1C register effects are explicitly modeled between polls;
the FIFO payload, framing, transfer counters and endpoint actions are production.
"""
import os,sys
if os.environ.get('I9100_CPU_CAPPED')!='1':
    os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',sys.executable,'-B',__file__],dict(os.environ,I9100_CPU_CAPPED='1'))
from pathlib import Path
from datetime import datetime
import subprocess
import importlib.util,json,hashlib
repo=Path(__file__).resolve().parents[2];out=repo/'out'/('charge-control-check-'+datetime.now().strftime('%Y%m%d-%H%M%S'));out.mkdir()
code=r'''
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
static uint32_t registers[8192],phy[1024],clockgate,pmu;
static uint32_t receive_fifo[32];static unsigned fifo_index,fifo_limit;
#define DWC2_BASE ((uintptr_t)registers)
#define PHY_BASE ((uintptr_t)phy)
#define PMU_USBPHYCTRL ((uintptr_t)&pmu)
#define CMU_GATE_IP_FSYS clockgate
#define FIFO_RD(n) rxpop(n)
#define USB_DIEPINT_ACK(n,bits) do { DIEPINT(n)&=~(bits); } while(0)
#define I9100_CONTROL_TAG "1234567890abcdef"
#define I9100_CHARGER_TAG "fedcba0987654321"
static uint32_t rxpop(unsigned ep){assert(ep==0 && fifo_index<32);uint32_t v=receive_fifo[fifo_index++];if(fifo_limit && fifo_index>=fifo_limit)registers[0x014/4]&=~(1u<<4);return v;}
/* This variant exercises the driver's real delay-service scheduling. The
 * charger supervisor is modeled; controller reset/FIFO remains the old model. */
#define CONFIG_SAMSUNG_I9100 1
#define I9100_STANDALONE_CHARGE_BUILD 1
static unsigned supervisor_calls,console_calls;
static uint64_t model_ticks;
static uint32_t live_trace[32],fault_trace[32];
#define I9100_CHARGE_USB_TRACE_LIVE live_trace
#define I9100_CHARGE_USB_TRACE_FAULT fault_trace
#define USB_GINT_ACK(bits) do { GINTSTS&=~(bits); } while(0)
uint64_t i9100_boot_charge_ticks(void){return model_ticks;}
void i9100_boot_charge_service(void){supervisor_calls++;}
void i9100_boot_charge_stage(unsigned stage){(void)stage;}
void i9100_boot_charge_finish(void *tree,unsigned bytes){(void)tree;(void)bytes;}
void i9100_boot_charge_failure(unsigned reason){(void)reason;}
void printk(int level,const char*fmt,...){(void)level;(void)fmt;console_calls++;}
#include "driver.c"
void console_register(const struct console*c){(void)c;}
static void reset(void){memset(registers,0,sizeof(registers));memset(&charge_control,0,sizeof(charge_control));
 charge_identity=1;usb_ok=1;configured=host_open=1;in_poll=ep1_busy=0;
 fifo_limit=0;charge_action_ready=tx_written_total=tx_drained_total=tx_completed_total=ep1_transfer_total=0;
 charge_boot_available=1;
 i9u_init(&charge_session,0);charge_session.configured=charge_session.opened=charge_session.had_open=1;charge_session.state=I9U_OPEN;
 charge_ep0_state=CE0_WAIT;charge_ep0_inflight=charge_ep0_remaining=charge_ep0_need_zlp=0;
 charge_recovery_used=charge_fault_saved=charge_trace_sequence=0;charge_trace_at=model_ticks=0;
 tx_head=tx_tail=0;bulk_mps=512;DTXFSTS(0)=256;DTXFSTS(1)=512;DIEPCTL(1)=DXEPCTL_USBACTEP|DXEPCTL_MPS(512);}
static void received(const char*line){unsigned n=strlen(line);assert(n<=64);memset(receive_fifo,0,sizeof(receive_fifo));
 memcpy(receive_fifo,line,n);fifo_index=0;fifo_limit=(n+3U)/4U;GINTSTS=GINTSTS_RXFLVL;GRXSTSP=1U|(n<<4)|(PKTSTS_OUTRX<<17);usbcdc_poll();GINTSTS=0;fifo_limit=0;}
static void complete(void){GINTSTS=GINTSTS_IEPINT;DAINT=2;DIEPINT(1)=DXEPINT_XFERCOMPL;usbcdc_poll();GINTSTS=0;DIEPINT(1)=0;}
static void setup_pending(unsigned rt,unsigned rq,unsigned value){
 charge_ep0_new_setup();memset(setup_pkt,0,8);setup_pkt[0]=rt;setup_pkt[1]=rq;setup_pkt[2]=value;ep0_setup();}
static void setup(unsigned rt,unsigned rq,unsigned value){setup_pending(rt,rq,value);
 if(charge_identity && charge_ep0_state==CE0_SIN)charge_ep0_indone(DXEPINT_XFERCOMPL);
 if(charge_identity)charge_open_ready();}
int main(void){
 /* Dispatch the prior real DTR status before the next non-DTR SETUP.
    No XFRC cancels it, errors prevent opening, and a new DTR0 wins. */
 for(unsigned variant=0;variant<7;variant++){
  reset();host_open=charge_session.opened=charge_session.had_open=0;
  setup_pending(0x21,0x22,1);
  unsigned bits[7]={DXEPINT_XFERCOMPL,0,DXEPINT_XFERCOMPL|DXEPINT_TIMEOUT,
   DXEPINT_XFERCOMPL|DXEPINT_AHBERR,DXEPINT_XFERCOMPL|DXEPINT_EPDISBLD,
   DXEPINT_XFERCOMPL,DXEPINT_XFERCOMPL};
  DIEPINT(0)=bits[variant];memset(receive_fifo,0,sizeof(receive_fifo));
  uint8_t *wire=(uint8_t*)receive_fifo;
  if(variant==5){wire[0]=0x21;wire[1]=0x22;}
  else if(variant==6){wire[0]=0x00;wire[1]=0x09;}
  else{wire[0]=0xa1;wire[1]=0x21;wire[6]=7;}
  fifo_index=0;fifo_limit=2U;GRXSTSP=(8U<<4)|(PKTSTS_SETUPRX<<17);
  GINTSTS=GINTSTS_RXFLVL|GINTSTS_IEPINT;DAINT=1;usbcdc_poll();
  assert((host_open!=0)==(variant==0) && charge_session.opened==(variant==0));
  assert(charge_session.had_open==(variant==0 || variant>=5));
  assert((charge_session.fault!=0)==(variant>=2 && variant<=4));
  assert(charge_ep0_inflight && !DIEPINT(0));
  /* The following control-IN owns a new completion. Its uncompleted
     FIFO/arm must not be counted as done by the old W1C bit. */
  assert(charge_ep0_state==(variant>=5?CE0_SIN:CE0_DIN));
 }
 /* Polling may see endpoint completion after the earlier summary read.
  * Real EP0 XFRC releases DTR; a fault+XFRC never opens it. */
 reset();host_open=charge_session.opened=0;
 setup_pending(0x21,0x22,1);
 assert(!host_open && charge_ep0_inflight && charge_session.pending_dtr==1);
 GINTSTS=0;DAINT=0;DIEPINT(0)=DXEPINT_XFERCOMPL;
 usbcdc_poll();
 assert(host_open && charge_session.opened && !charge_session.pending_dtr &&
        !charge_ep0_inflight && !(DIEPINT(0)&DXEPINT_XFERCOMPL) && ep1_busy);
 reset();host_open=charge_session.opened=0;setup_pending(0x21,0x22,1);
 GINTSTS=0;DAINT=0;DIEPINT(0)=DXEPINT_XFERCOMPL|DXEPINT_TIMEOUT;usbcdc_poll();
 assert(!host_open && charge_session.fault==I9U_IO && !ep1_busy);
 reset();host_open=charge_session.opened=0;setup_pending(0x21,0x22,1);
 GINTSTS=0;DAINT=0;DIEPINT(0)=0;usbcdc_poll();
 assert(!host_open && !ep1_busy && charge_ep0_inflight);
 /* Bulk stays unarmed until the real DTR status completes. Reset/RX
  * combinations must not pop an old FIFO after endpoint reinitialization. */
 reset();host_open=charge_session.opened=0;ring_push("closed log\n");ep1_kick();assert(!ep1_busy);
 setup_pending(0x21,0x22,1);ep1_kick();assert(!ep1_busy&&!host_open);
 assert(DIEPTSIZ(0)==(1U<<19));
 charge_ep0_indone(DXEPINT_XFERCOMPL);charge_open_ready();ep1_kick();
 assert(host_open&&ep1_busy&&ep1_transfer_total==47U);
 reset();memset(setup_pkt,0,8);charge_ep0_new_setup();setup_pkt[0]=0x80;setup_pkt[1]=6;
 setup_pkt[3]=2;setup_pkt[6]=67;ep0_setup();
 assert(charge_ep0_state==CE0_DIN && charge_ep0_remaining==3 && DIEPTSIZ(0)==((1U<<19)|64U));
 charge_ep0_indone(DXEPINT_XFERCOMPL);
 assert(charge_ep0_remaining==0 && DIEPTSIZ(0)==((1U<<19)|3U));
 charge_ep0_indone(DXEPINT_XFERCOMPL);assert(charge_ep0_state==CE0_SOUT);
 reset();fifo_index=0;GINTSTS=GINTSTS_USBRST|GINTSTS_RXFLVL;
 GRXSTSP=(8U<<4)|(PKTSTS_SETUPRX<<17);usbcdc_poll();assert(!fifo_index&&!configured&&!host_open);
 reset();host_open=charge_session.opened=0;setup_pending(0x21,0x22,1);
 charge_ep0_indone(DXEPINT_XFERCOMPL|DXEPINT_TIMEOUT);assert(!host_open&&charge_session.fault==I9U_IO);
 reset();model_ticks=24000000ULL;GINTSTS=0;charge_trace_publish(1);
 assert(live_trace[0]==I9U_TRACE_MAGIC && live_trace[31]==i9u_trace_checksum(live_trace));
 i9u_init(&charge_session,180);i9u_configure(&charge_session,1,model_ticks);model_ticks+=180ULL*24000000ULL;
 usbcdc_poll();assert(usbcdc4210_charge_take_recovery()==I9U_NO_OPEN && !usbcdc4210_charge_take_recovery());
 assert(fault_trace[0]==I9U_TRACE_MAGIC);usbcdc4210_charge_stop_proof(0);
 assert(fault_trace[7]==0x201U && fault_trace[31]==i9u_trace_checksum(fault_trace));
 usbcdc4210_charge_stop_proof(1);assert(fault_trace[7]==0x201U);
 reset();model_ticks=24000000ULL;i9u_init(&charge_session,180);i9u_configure(&charge_session,1,model_ticks);
 model_ticks+=180ULL*24000000ULL;usbcdc_poll();assert(usbcdc4210_charge_take_recovery());
 usbcdc4210_charge_stop_proof(1);assert(fault_trace[7]==0x101U);
 /* A completion can be authoritative without appearing in the global
  * summary snapshot. Test true W1C behavior so a FIFO-write ACK cannot be
  * mistaken for XFRC and release an uncompleted reboot command. */
 reset();char large_backlog[701];memset(large_backlog,'x',700);large_backlog[700]=0;ring_push(large_backlog);
 ep1_kick();assert(ep1_busy && tx_completed_total==0 && !(DIEPINT(1)&DXEPINT_XFERCOMPL));
 unsigned first=ep1_transfer_total;
 GINTSTS=DAINT=0;DIEPINT(1)=DXEPINT_XFERCOMPL;usbcdc_poll();
 assert(tx_completed_total==first && ep1_busy && tx_drained_total>first);
 GINTSTS=DAINT=0;DIEPINT(1)=DXEPINT_XFERCOMPL;usbcdc_poll();
 assert(!ep1_busy && tx_completed_total==tx_written_total);
 reset();received("I9CHC2 00000021 1234567890abcdef fedcba0987654321 download\n");
 GINTSTS=DAINT=0;DIEPINT(1)=DXEPINT_XFERCOMPL|DXEPINT_EPDISBLD;usbcdc_poll();
 assert(!charge_action_ready && !usbcdc4210_charge_take_action() && !charge_control.action);
 reset();received("I9CHC2 00000022 1234567890abcdef fedcba0987654321 download\n");
 GINTSTS=DAINT=0;DIEPINT(1)=DXEPINT_INTKNTXFEMP;
 for(unsigned n=0;n<10;n++)usbcdc_poll();assert(!charge_action_ready && !tx_completed_total);
 DIEPINT(1)=DXEPINT_XFERCOMPL;usbcdc_poll();assert(usbcdc4210_charge_take_action()==2);
 reset();ep0_req=REQ_OUT;ep0_ptr=(void*)1;ep0_plen=7;
 DIEPINT(0)=DXEPINT_XFERCOMPL|DXEPINT_TIMEOUT;charge_ep0_new_setup();
 assert(!DIEPINT(0) && ep0_req==REQ_NONE && !ep0_ptr && !ep0_plen);
 charge_identity=0;DIEPINT(0)=DXEPINT_TIMEOUT;charge_ep0_new_setup();assert(DIEPINT(0)==DXEPINT_TIMEOUT);
 reset();unsigned shortfields[6]={2,0,0,1,3,0xfffffffbU};
 usbcdc4210_charge_liveness_report(shortfields);assert(tx_written_total==62 && ep1_busy);
 assert(!memcmp(txring,"I9LV1 ",6) && txring[59]=='\n');
 reset();unsigned rtcfields[6]={15,0x303,0x02130129,0x202611,1,2};
 usbcdc4210_charge_rtc_report(rtcfields);assert(tx_written_total==62 && ep1_busy);
 assert(!memcmp(txring,"I9RT1 ",6) && txring[59]=='\n');
 reset();console_calls=0;setup(0x21,0x22,1);assert(!console_calls);
 charge_identity=0;setup(0x21,0x22,1);assert(console_calls>0);
 supervisor_calls=charge_delay_quanta=0;
 for(unsigned n=0;n<999;n++)udelay(1);
 assert(!supervisor_calls);udelay(1);assert(supervisor_calls==1);
 udelay(2500);assert(supervisor_calls==3 && charge_delay_quanta==500);
 reset();unsigned passive[8]={7,11,1,50,4000,0,0,0};
 GINTSTS=GINTSTS_USBRST;unsigned before_poll=GINTSTS,console_before=console_calls,service_before=supervisor_calls;
 usbcdc4210_charge_boot_report_passive(passive);
 assert(GINTSTS==before_poll && console_calls==console_before && supervisor_calls==service_before);
 assert(!ep1_busy && tx_written_total==80 && !memcmp(txring,"I9BS1 ",6));
 /* A late opener must drain the queued status and READY over multiple
  * short packets, not lose its second packet after the initial 64 bytes. */
 reset();host_open=charge_session.opened=0;
 struct i9100_charge_report report={.sequence=1,.milliseconds=7900,.valid=1,
  .percent=2,.millivolts=3508,.charging=1,.temperature_deci_c=250,.elapsed_seconds=5};
 usbcdc4210_charge_timed_report(&report);
 unsigned initial_written=tx_written_total;assert(initial_written>64 && !ep1_busy);
 setup_pending(0x21,0x22,1);assert(!host_open && !ep1_busy && !charge_session.ready_pending);
 ep1_kick();assert(!ep1_busy);
 charge_ep0_indone(DXEPINT_XFERCOMPL);charge_open_ready();ep1_kick();
 assert(host_open && tx_written_total==47 && charge_session.discarded_bytes==initial_written);
 unsigned packet_count=0;
 while(tx_completed_total<tx_written_total && packet_count++<10){complete();}
 assert(packet_count>=1 && tx_completed_total==tx_written_total && tx_head==tx_tail && !ep1_busy);
 assert(!charge_action_ready && !usbcdc4210_charge_take_action());
 unsigned diagnostic_at=tx_head,diagnostic_before=tx_written_total;
 usbcdc4210_charge_transport_report();assert(tx_written_total==diagnostic_before+80U);
 assert(!memcmp(txring+diagnostic_at,"I9UT1 ",6));
 assert(txring[(diagnostic_at+77U)&(TXRING-1U)]=='\n');
 unsigned sense[8]={1,7900,0,3000,0x3ff,974,1,0},raw_registers[8]={1,48000,50*256,0x32,0x010e0104,0x100,4,0};
 diagnostic_at=tx_head;diagnostic_before=tx_written_total;
 usbcdc4210_charge_sense_report(sense,raw_registers);
 assert(tx_written_total==diagnostic_before+160U);
 assert(!memcmp(txring+diagnostic_at,"I9CS2 ",6));
 assert(!memcmp(txring+((diagnostic_at+80U)&(TXRING-1U)),"I9RG2 ",6));
 diagnostic_at=tx_head;diagnostic_before=tx_written_total;
 unsigned dirty[8]={2,2688,2688,1,140,1,1,1};usbcdc4210_charge_dirty_report(dirty);
 assert(tx_written_total==diagnostic_before+80U && !memcmp(txring+diagnostic_at,"I9DR1 ",6));
 diagnostic_at=tx_head;diagnostic_before=tx_written_total;
 unsigned policy[8]={1,31,0x2c58c00,0,0x433bc00,0,11,1};usbcdc4210_charge_policy_report(policy);
 assert(tx_written_total==diagnostic_before+80U && !memcmp(txring+diagnostic_at,"I9PS1 ",6));
 diagnostic_at=tx_head;diagnostic_before=tx_written_total;
 unsigned download[8]={1,1,1,0,0,0,1,0xffffffff};usbcdc4210_charge_download_report(download);
 assert(tx_written_total==diagnostic_before+80U && !memcmp(txring+diagnostic_at,"I9DS1 ",6));
 /* A real late opener can find hours of buffered charger messages. Logs
  * must be dropped whole and leave room for the exact READY handshake. */
 reset();host_open=charge_session.opened=0;GINTSTS=0;charge_log_dropped=0;
 char status_line[256];unsigned status_bytes=i9100_charge_format(status_line,sizeof(status_line),&report)+2U;
 unsigned accepted=0,dropped=0;
 for(unsigned n=0;n<512;n++){
  unsigned before=tx_written_total;usbcdc4210_charge_timed_report(&report);
  unsigned delta=tx_written_total-before;assert(!delta || delta==status_bytes);
  if(delta)accepted++;else dropped++;
 }
 unsigned backlog=tx_written_total;
 assert(accepted && dropped && charge_log_dropped==dropped);
 assert(((tx_tail-tx_head-1U)&(TXRING-1U))>=128U);
 setup(0x21,0x22,1);assert(tx_written_total==47U && charge_session.discarded_bytes==backlog);
 char ready_line[64];unsigned ready_bytes=i9100_chg_ready(ready_line,I9100_CONTROL_TAG,I9100_CHARGER_TAG);
 assert(ready_bytes==47);
 for(unsigned n=0;n<ready_bytes;n++)assert(txring[(tx_head-ready_bytes+n)&(TXRING-1U)]==ready_line[n]);
 assert(!charge_action_ready && !usbcdc4210_charge_take_action());
 diagnostic_at=tx_head;diagnostic_before=tx_written_total;
 unsigned available=(tx_tail-tx_head-1U)&(TXRING-1U);
 /* Diagnostic records preserve the same control reserve as background
  * status. Whichever capacity applies, it is never a partial append. */
 usbcdc4210_charge_transport_report();
 assert(tx_written_total-diagnostic_before==(available>=208U?80U:0U));
 if(available<208U)assert(tx_head==diagnostic_at);
 reset();received("I9CHC2 00000001 1234567890abcdef fedcba0987654321 boot\n");assert(charge_control.action==1 && !usbcdc4210_charge_take_action());
 complete();assert(usbcdc4210_charge_take_action()==1 && !usbcdc4210_charge_take_action());
 assert(charge_control.leased && !usbcdc4210_charge_release_action(2));
 assert(usbcdc4210_charge_release_action(1) && !charge_control.action && !charge_control.leased);
 received("I9CHC2 00000001 1234567890abcdef fedcba0987654321 boot\n");assert(!charge_control.action);
 received("I9CHC2 00000002 1234567890abcdee fedcba0987654321 download\n");assert(!charge_control.action);
 received("I9CHC2 00000003 1234567890abcdef fedcba0987654321 flash\n");assert(!charge_control.action);
 received("I9CHC2 00000004 1234567890abcdef fedcba0987654321 download\n");assert(charge_control.action==2);complete();assert(usbcdc4210_charge_take_action()==2);
 assert(usbcdc4210_charge_release_action(2));
 received("I9CHC2 00000005 1234567890abcdef fedcba0987654320 boot\n");assert(!charge_control.action);
 reset();char text[180];memset(text,'x',160);text[160]='\n';text[161]=0;
 for(unsigned n=0;n<161;n++)i9100_chg_parse(&charge_control,text[n],I9100_CONTROL_TAG,I9100_CHARGER_TAG);
 received("I9CHC2 00000005 1234567890abcdef fedcba0987654321 boot\n");assert(charge_control.action==1);
 GINTSTS=GINTSTS_IEPINT;DAINT=2;DIEPINT(1)=DXEPINT_AHBERR;usbcdc_poll();assert(!usbcdc4210_charge_take_action() && !charge_control.action);
 reset();ring_push(large_backlog);ep1_kick();
 received("I9CHC2 00000006 1234567890abcdef fedcba0987654321 download\n");assert(charge_control.action==2 && !charge_action_ready);
 complete();assert(!charge_action_ready);complete();assert(usbcdc4210_charge_take_action()==2);
 reset();DOEPCTL(1)=DXEPCTL_USBACTEP|DXEPCTL_MPS(512);DOEPTSIZ(1)=0;GINTSTS=GINTSTS_OEPINT;DAINT=2U<<16;DOEPINT(1)=1;
 usbcdc_poll();assert(DOEPTSIZ(1)==((1U<<19)|512) && (DOEPCTL(1)&DXEPCTL_EPENA));
 /* DTR0 and config0 cancel half-lines and untransmitted actions. DTR2
  * is RTS without DTR and must not leave a command opener active. */
 reset();received("I9CHC2 00000007 1234567890abcdef fedcba0987654321 ");
 setup(0x21,0x22,0);assert(!host_open && !charge_control.used);
 setup(0x21,0x22,2);assert(!host_open);received("boot\n");assert(!charge_control.action);
 setup(0x21,0x22,1);assert(host_open);
 received("I9CHC2 00000008 1234567890abcdef fedcba0987654321 boot\n");
 setup(0x21,0x22,0);assert(!charge_control.action && charge_control.last==8);
 reset();received("I9CHC2 00000009 1234567890abcdef fedcba0987654321 boot\n");
 setup(0,9,0);assert(!configured && !host_open && !charge_control.action && charge_control.last==9);
 received("I9CHC2 00000010 1234567890abcdef fedcba0987654321 boot\n");assert(!charge_control.action);
 reset();received("I9CHC2 0000000a 1234567890abcdef fedcba0987654321 boot\n");
 complete();assert(charge_action_ready);setup(0x21,0x22,0);assert(usbcdc4210_charge_take_action()==1);
 /* The same accepted nonce cannot be replayed after a bus reset. A
  * completed ACK remains committed even when the host closes immediately. */
 reset();received("I9CHC2 0000000b 1234567890abcdef fedcba0987654321 boot\n");
 dev_soft_init();assert(!charge_control.action && charge_control.last==11 && !configured && !host_open);
 setup(0,9,1);setup(0x21,0x22,1);received("I9CHC2 0000000b 1234567890abcdef fedcba0987654321 boot\n");assert(!charge_control.action);
 reset();received("I9CHC2 0000000c 1234567890abcdef fedcba0987654321 boot\n");complete();
 dev_soft_init();assert(usbcdc4210_charge_take_action()==1);
 reset();usbcdc4210_charge_set_boot_ready(0);
 received("I9CHC2 0000000d 1234567890abcdef fedcba0987654321 boot\n");assert(!charge_control.action);
 char reply[48];i9100_chg_reply(reply,13,1,0);assert(!strcmp(reply,"I9CHC2 0000000d ERR boot-unavailable\n"));
 complete();assert(!usbcdc4210_charge_take_action());
 received("I9CHC2 0000000e 1234567890abcdef fedcba0987654321 download\n");assert(charge_control.action==2);
 complete();assert(usbcdc4210_charge_take_action()==2);
 reset();received("I9CHC2 0000000f 1234567890abcdef fedcba0987654321 boot\n");
 GINTSTS=GINTSTS_IEPINT;DAINT=2;DIEPINT(1)=DXEPINT_XFERCOMPL|DXEPINT_AHBERR;
 usbcdc_poll();assert(!charge_action_ready && !usbcdc4210_charge_take_action());
 reset();received("I9CHC2 00000010 1234567890abcdef fedcba0987654321 boot\n");
 GINTSTS=GINTSTS_IEPINT;DAINT=2;DIEPINT(1)=DXEPINT_XFERCOMPL|DXEPINT_TIMEOUT;
 usbcdc_poll();assert(!charge_action_ready && !usbcdc4210_charge_take_action());
 reset();received("I9CHC1 00000011 1234567890abcdef boot\n");assert(!charge_control.action);
 /* The 500ms main-loop handoff is still one action. A later nonce must
  * not be ACKed and then silently dropped while that action is leased. */
 reset();received("I9CHC2 00000012 1234567890abcdef fedcba0987654321 boot\n");complete();
 assert(usbcdc4210_charge_take_action()==1);
 received("I9CHC2 00000013 1234567890abcdef fedcba0987654321 download\n");
 assert(charge_control.last==0x12 && charge_control.action==1 && !charge_action_ready);
 setup(0x21,0x22,0);assert(charge_control.leased && charge_control.action==1);
 dev_soft_init();assert(charge_control.leased && charge_control.action==1 && !usbcdc4210_charge_take_action());
 assert(!usbcdc4210_charge_release_action(2) && usbcdc4210_charge_release_action(1));
 assert(!charge_control.action && !charge_control.leased && charge_control.last==0x12);
 setup(0,9,1);setup(0x21,0x22,1);
 received("I9CHC2 00000012 1234567890abcdef fedcba0987654321 boot\n");assert(!charge_control.action);
 received("I9CHC2 00000013 1234567890abcdef fedcba0987654321 download\n");
 /* Reconnect queued a fresh READY ahead of this reply. Model every
  * completed FIFO packet; one packet cannot complete both messages. */
 for(unsigned n=0;n<8 && !charge_action_ready;n++)complete();
 assert(usbcdc4210_charge_take_action()==2 && charge_control.leased);
 /* Verify C22 charger serial, unaligned READY/reply formatting, and WKUPINT+RXFLVL resume guard. */
 assert(sizeof(str3_charge)==24 && str3_charge[18]=='C' && str3_charge[20]=='2' && str3_charge[22]=='2');
 {
  char ubuf[72],utag[20],uldr[20];
  for(unsigned off=0;off<4;off++){
   memcpy(utag+off,I9100_CONTROL_TAG,17);memcpy(uldr+off,I9100_CHARGER_TAG,17);
   unsigned rlen=i9100_chg_ready(ubuf+off,utag+off,uldr+off);
   assert(rlen==47U && !strcmp(ubuf+off,"I9CHC2 READY " I9100_CONTROL_TAG " " I9100_CHARGER_TAG "\n"));
   unsigned alen=i9100_chg_reply(ubuf+off,0x1234abcdU,1,1);
   assert(alen==24U && !strcmp(ubuf+off,"I9CHC2 1234abcd OK boot\n"));
  }
 }
 reset();host_open=charge_session.opened=0;PCGCCTL=1;DOEPCTL(0)=0;
 GINTSTS=GINTSTS_WKUPINT;usbcdc_poll();
 assert(PCGCCTL==0 && DOEPCTL(0)==EP0_OUT_ARM);
 PCGCCTL=1;receive_fifo[0]=(0x21U)|(0x22U<<8)|(1U<<16);receive_fifo[1]=0;fifo_index=0;fifo_limit=2U;
 GRXSTSP=(PKTSTS_SETUPRX<<17)|(8U<<4)|0U;
 GINTSTS=GINTSTS_WKUPINT|GINTSTS_RXFLVL;usbcdc_poll();
 assert(PCGCCTL==0 && charge_ep0_state==CE0_SIN && charge_session.pending_dtr==1);
 puts("PASS production charger source/kernel qualification, sized OUT, DTR/config/reset cancellation, committed ACK, boot refusal and no nonce replay");}
'''
(out/'driver.c').write_text((repo/'drivers/samsung/dwc2cdc4210.c').read_text().replace('#include "../../board/samsung/i9100-charge-control.h"','#include "i9100-charge-control.h"'))
(out/'driver.c').write_text((out/'driver.c').read_text().replace('#include "../../board/samsung/i9100-charge-report.h"','#include "i9100-charge-report.h"'))
(out/'driver.c').write_text((out/'driver.c').read_text().replace('#include "../../board/samsung/i9100-charge-usb-session.h"','#include "i9100-charge-usb-session.h"'))
(out/'check.c').write_text(code)
for n,cmd in enumerate((['clang','-O1','-g','-fno-pie','-no-pie','-Wno-int-to-void-pointer-cast','-Wno-pointer-to-int-cast','-fsanitize=address,undefined','-fno-sanitize-recover=all',
    '-I'+str(repo/'include'),'-I'+str(repo/'board/samsung'),str(out/'check.c'),'-o',str(out/'check')],[str(out/'check')])):
    r=subprocess.run(cmd,text=True,capture_output=True);(out/f'command-{n}.log').write_text(r.stdout+r.stderr)
    if r.returncode:print((r.stdout+r.stderr)[-3500:],file=sys.stderr);r.check_returncode()
    if r.stdout:print(r.stdout.strip(),flush=True)
print('EVIDENCE',out,flush=True)
spec=importlib.util.spec_from_file_location('charge_first_packet',repo/'scripts/i9100/summarize-charge-loader.py')
summary=importlib.util.module_from_spec(spec);spec.loader.exec_module(summary)
raw=b'I9LV1 00000002 00000000 00000000 00000001 00000003 fffffffb\n'
decoded=summary.decode_liveness(raw)
assert len(decoded)==1 and decoded[0]['reason']==-5 and decoded[0]['wake_probe']==2
assert not summary.decode_liveness(raw[:-1]) and not decoded[0]['measurement_time_available']
rtc_raw=b'I9RT1 0000000f 00000303 02130129 00202611 00000001 00000002\n'
rtc_decoded=summary.decode_rtc_reads(rtc_raw);assert len(rtc_decoded)==1 and rtc_decoded[0]['controls']==0x303
assert not summary.decode_rtc_reads(rtc_raw[:-1])
try:summary.decode_liveness(raw.replace(b'00000002',b'00000004',1))
except ValueError:pass
else:raise AssertionError('Invalid wake probe accepted')
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,
 source_sha256={name:hashlib.sha256((repo/name).read_bytes()).hexdigest() for name in
 ('drivers/samsung/dwc2cdc4210.c','board/samsung/i9100-charge-control.h','board/samsung/i9100-charge-usb-session.h','include/main/i9100-boot-charge.h','lib/unic/string.h','scripts/i9100/check-charge-control.py','scripts/i9100/summarize-charge-loader.py')},
 first_packet=decoded,limit='Production USB logic; hardware FIFO/W1C effects modeled, no physical transfer or charging proof'),indent=2)+'\n')
string_h=(repo/'lib/unic/string.h').read_text()
assert '#define memcpy __optimized_memcpy' in string_h and '#define memcpy __memcpy_arm' not in string_h
control_h=(repo/'board/samsung/i9100-charge-control.h').read_text()
assert 'memcpy(' not in control_h
