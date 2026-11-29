#!/usr/bin/env python3
"""Validate bounded async charger auxiliary reports and USB/session gates.

All generated C, copied driver source, binaries and logs stay in the explicit
fresh output directory. No device access and no hardware/current inference.
"""
import argparse, hashlib, importlib.util, json, os, re, subprocess, sys
from pathlib import Path

REPO=Path(os.environ.get('I9100_REPO',str(Path(__file__).resolve().parents[2]))).resolve()
PROJECT=REPO.parent
if not (REPO/'board/samsung/i9100-charge-aux.h').is_file():
    raise SystemExit('I9100_REPO does not name the canonical uniloader checkout')

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def run(cmd,cwd,out,name):
    r=subprocess.run(cmd,cwd=cwd,text=True,capture_output=True)
    data=r.stdout+r.stderr
    log=out/(name+'.log');log.write_text(data)
    return dict(argv=[str(x) for x in cmd],cwd=str(cwd),exit_code=r.returncode,
        log=str(log),log_sha256=sha(log),stdout_bytes=len(r.stdout),stderr_bytes=len(r.stderr))

def extract(text,prefix):
    start=text.index(prefix);begin=text.index('{',start);depth=1;at=begin+1
    while depth:
        depth+=(text[at]=='{')-(text[at]=='}');at+=1
    return text[start:at]

HELPER=r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "i9100-charge-control.h"
#include "i9100-charge-usb-session.h"
#include "i9100-charge-aux.h"
static unsigned usb_ok=1,ep1_busy,charge_action_ready;
static struct i9100_charge_usb_session charge_session;
static struct i9100_charge_control charge_control;
static uint64_t model_ns=1000000000ULL;
static unsigned adc_calls,io_calls,fail_io;
static uint64_t now_ns(void *cookie){(void)cookie;return model_ns;}
static uint32_t hw_read(void *cookie,unsigned reg,unsigned off){(void)cookie;(void)reg;(void)off;io_calls++;return 0;}
static void hw_write(void *cookie,unsigned reg,unsigned off,uint32_t value){(void)cookie;(void)reg;(void)off;(void)value;}
static void hw_delay(void *cookie,unsigned us){(void)cookie;(void)us;}
static int fuel_read(void *cookie,unsigned reg,uint16_t *value){(void)cookie;(void)reg;io_calls++;if(fail_io)return 0;*value=51200;return 1;}
static int byte_read(void *cookie,unsigned reg,uint8_t *value){(void)cookie;(void)reg;io_calls++;if(fail_io)return 0;*value=4;return 1;}
int i9100_power_charge_adc_read(void *cookie,unsigned *value){(void)cookie;adc_calls++;io_calls++;if(fail_io)return 0;*value=974;return 1;}
static void qualified_open(void){
 uint64_t ticks=model_ns/1000*24;
 i9u_setup(&charge_session);i9u_dtr(&charge_session,0,ticks);i9u_status_done(&charge_session,ticks);
 i9u_setup(&charge_session);i9u_dtr(&charge_session,1,ticks);i9u_status_done(&charge_session,ticks);
 unsigned target=charge_session.open_epoch*128;
 i9u_ready_queued(&charge_session,target);charge_session.ready_pending=0;
 i9u_in_start(&charge_session,ticks);i9u_in_done(&charge_session);i9u_ready_completed(&charge_session,target);
}
void usbcdc4210_charge_aux_session(struct i9100_charge_aux_session *out)
{
 memset(out,0,sizeof(*out));
 out->usb_ok=usb_ok;out->configured=charge_session.configured;out->opened=charge_session.opened;
 out->state=charge_session.state;out->fault=charge_session.fault;
 out->had_ready=charge_session.had_ready;out->ready_owed=charge_session.ready_owed;
 out->ready_pending=charge_session.ready_pending;out->ready_queued=charge_session.ready_queued;
 out->in_busy=charge_session.in_busy;out->ep1_busy=ep1_busy;
 out->open_epoch=charge_session.open_epoch;out->ready_epoch=charge_session.ready_epoch;
 out->setup_sequence=charge_session.setup_sequence;out->ready_at=charge_session.ready_at;
 out->action_pending=charge_control.action && !charge_action_ready && !charge_control.leased;
 out->action_ready=charge_action_ready;out->leased=charge_control.leased;
}
static unsigned caller_safety(const struct i9100_power_state *b){
 return b->valid && b->present && b->connected && !b->stop_uncertain && !b->thermal_block;
}
static void battery(struct i9100_power_state *b){
 memset(b,0,sizeof(*b));b->ready=b->valid=b->present=b->connected=b->enabled=b->charging=1;
 b->revision=14;b->use_sub=1;b->io.now_ns=now_ns;b->io.fuel_read=fuel_read;b->io.pmic_read=byte_read;b->io.muic_read=byte_read;
}
static void hardware(struct i9100_power_hw *hw){hw->read32=hw_read;hw->write32=hw_write;hw->delay_us=hw_delay;}
static void snapshot(struct i9100_charge_aux_session *q){usbcdc4210_charge_aux_session(q);assert(i9100_charge_aux_session_base(q));}
static void cancel_case(unsigned kind,unsigned final_step,unsigned *completed,unsigned *cancelled){
 struct i9100_power_state b;struct i9100_power_hw hw;struct i9100_charge_aux a={0};
 struct i9100_charge_sense latest;i9100_charge_sense_unknown(&latest);
 battery(&b);hardware(&hw);model_ns=5000000000ULL;
 struct i9100_charge_aux_session q;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2);
 unsigned steps=final_step?9U:0U;
 for(unsigned n=0;n<steps;n++){model_ns+=10000000ULL;(void)i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1);}
 if(final_step)assert(a.finish_pending && !a.groups_completed);
 if(kind==1)b.thermal_block=1;
 if(kind==2)b.connected=0;
 if(kind==3)model_ns=0;
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==0);
 assert(!a.active && !a.finish_pending && !a.groups_completed && !latest.sequence);
 *completed=a.groups_completed;*cancelled=a.cancelled_groups;
}
int main(void){
 struct i9100_power_state b;struct i9100_power_hw hw;battery(&b);hardware(&hw);
 struct i9100_charge_aux a={0};struct i9100_charge_sense latest;i9100_charge_sense_unknown(&latest);
 i9u_init(&charge_session,0);i9u_configure(&charge_session,1,24000000);qualified_open();
 struct i9100_charge_aux_session q;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2);assert(adc_calls==1);
 for(unsigned n=0;n<11;n++){
  model_ns+=1000000ULL;qualified_open();snapshot(&q);
  assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==0);
 }
 assert(adc_calls==1 && a.groups_started==1 && a.rate_attempts==1 && a.next_group_ns>=31000000000ULL);
 model_ns+=31000000000ULL;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2);
 assert(adc_calls==2 && a.groups_started==2 && a.rate_attempts==2);
 unsigned rate_adc=adc_calls,rate_started=a.groups_started,rate_cancelled=a.cancelled_groups,rate_denied=a.denied_rate;

 memset(&a,0,sizeof(a));adc_calls=0;b.valid=0;b.enabled=b.charging=0;b.reason=I9100_POWER_IO;
 unsigned safety=caller_safety(&b);snapshot(&q);
 assert(!safety && i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,safety)==0 && !adc_calls);
 unsigned invalid_adc=adc_calls;

 battery(&b);memset(&a,0,sizeof(a));adc_calls=0;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2);assert(adc_calls==1);
 q.ep0_inflight=1;assert(!i9100_charge_aux_session_qualified(&q) && i9100_charge_aux_session_transient(&q));
 model_ns+=100000000ULL;assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==0);
 assert(adc_calls==1 && a.active && a.waiting && a.groups_started==1);
 q.ep0_inflight=0;model_ns+=10000000ULL;
 for(unsigned n=0;n<12 && !a.groups_completed;n++){model_ns+=10000000ULL;(void)i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1);}
 assert(a.groups_started==1 && a.groups_completed==1 && a.completed_sequence==a.group_sequence && adc_calls==1);
 unsigned ep0_completed=a.groups_completed;
 unsigned thermal_done,thermal_cancel,detach_done,detach_cancel,clock_done,clock_cancel,final_clock_done,final_clock_cancel;
 cancel_case(1,0,&thermal_done,&thermal_cancel);cancel_case(2,0,&detach_done,&detach_cancel);
 cancel_case(3,0,&clock_done,&clock_cancel);cancel_case(3,1,&final_clock_done,&final_clock_cancel);
 memset(&a,0,sizeof(a));i9100_charge_sense_unknown(&latest);adc_calls=io_calls=fail_io=0;model_ns=5000000000ULL;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2 && io_calls==1);
 uint64_t expired_debt=a.next_group_ns;unsigned expired_attempts=a.rate_attempts,before_expired=io_calls;
 model_ns+=14000000000ULL;
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==0);
 assert(io_calls==before_expired && !a.active && !a.groups_completed && a.cancelled_groups==1 &&
  a.rate_attempts==expired_attempts && a.next_group_ns==expired_debt);
 unsigned expired_no_io=io_calls==before_expired && a.cancel_reason==7;

 memset(&a,0,sizeof(a));i9100_charge_sense_unknown(&latest);io_calls=0;model_ns=5000000000ULL;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2 && io_calls==1);
 model_ns+=9999000000ULL;before_expired=io_calls;
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2 && io_calls==before_expired+1 && a.active);
 unsigned boundary_step_io=io_calls==2;

 memset(&a,0,sizeof(a));i9100_charge_sense_unknown(&latest);io_calls=0;model_ns=5000000000ULL;snapshot(&q);
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==2 && io_calls==1);
 before_expired=io_calls;model_ns=4999999999ULL;
 assert(i9100_charge_aux_progress(&a,&latest,&b,&hw,&q,1)==0);
 unsigned rollback_no_io=io_calls==before_expired && a.cancel_reason==7 && !a.active;

 printf("{\"rate_adc\":%u,\"rate_groups_started\":%u,\"rate_cancelled\":%u,\"rate_denied\":%u,\"invalid_sample_safety\":%u,\"invalid_sample_adc\":%u,\"ep0_wait_completed\":%u,\"thermal_completed\":%u,\"thermal_cancelled\":%u,\"detach_completed\":%u,\"detach_cancelled\":%u,\"clock_completed\":%u,\"clock_cancelled\":%u,\"final_clock_completed\":%u,\"final_clock_cancelled\":%u,\"expired_no_io\":%u,\"boundary_step_io\":%u,\"rollback_no_io\":%u}\n",
  rate_adc,rate_started,rate_cancelled,rate_denied,safety,invalid_adc,ep0_completed,
  thermal_done,thermal_cancel,detach_done,detach_cancel,clock_done,clock_cancel,final_clock_done,final_clock_cancel,
  expired_no_io,boundary_step_io,rollback_no_io);
}
'''

CONTROL=r'''
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
static uint32_t registers[8192],phy[1024],clockgate,pmu;
static uint32_t receive_fifo[32];static unsigned fifo_index;
#define DWC2_BASE ((uintptr_t)registers)
#define PHY_BASE ((uintptr_t)phy)
#define PMU_USBPHYCTRL ((uintptr_t)&pmu)
#define CMU_GATE_IP_FSYS clockgate
#define FIFO_RD(n) rxpop(n)
#define USB_DIEPINT_ACK(n,bits) do { DIEPINT(n)&=~(bits); } while(0)
#define I9100_CONTROL_TAG "1234567890abcdef"
#define I9100_CHARGER_TAG "fedcba0987654321"
static uint32_t rxpop(unsigned ep){assert(ep==0 && fifo_index<32);return receive_fifo[fifo_index++];}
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
 charge_action_ready=tx_written_total=tx_drained_total=tx_completed_total=ep1_transfer_total=0;
 charge_boot_available=1;
 i9u_init(&charge_session,0);charge_session.configured=charge_session.opened=charge_session.had_open=1;charge_session.state=I9U_OPEN;
 charge_ep0_state=CE0_WAIT;charge_ep0_inflight=charge_ep0_remaining=charge_ep0_need_zlp=0;
 charge_recovery_used=charge_fault_saved=charge_trace_sequence=0;charge_trace_at=model_ticks=0;
 tx_head=tx_tail=0;bulk_mps=512;DTXFSTS(0)=256;DTXFSTS(1)=512;DIEPCTL(1)=DXEPCTL_USBACTEP|DXEPCTL_MPS(512);}
static void complete(void){GINTSTS=GINTSTS_IEPINT;DAINT=2;DIEPINT(1)=DXEPINT_XFERCOMPL;usbcdc_poll();GINTSTS=0;DIEPINT(1)=0;}
static void setup_pending(unsigned rt,unsigned rq,unsigned value){
 charge_ep0_new_setup();memset(setup_pkt,0,8);setup_pkt[0]=rt;setup_pkt[1]=rq;setup_pkt[2]=value;ep0_setup();}
static void outdone(void){GINTSTS=GINTSTS_RXFLVL;GRXSTSP=(PKTSTS_OUTDONE<<17);usbcdc_poll();GINTSTS=0;}
int main(void){
 reset();host_open=charge_session.opened=charge_session.had_open=0;
 setup_pending(0x21,0x22,1);charge_ep0_indone(DXEPINT_XFERCOMPL);
 charge_open_ready();GINTSTS=0;usbcdc_poll();assert(ep1_busy);complete();
 struct i9100_charge_aux_session q;usbcdc4210_charge_aux_session(&q);
 assert(charge_session.had_ready && i9100_charge_aux_session_qualified(&q));
 charge_ep0_new_setup();memset(setup_pkt,0,8);setup_pkt[0]=0xa1;setup_pkt[1]=0x21;setup_pkt[6]=7;ep0_setup();
 usbcdc4210_charge_aux_session(&q);
 unsigned during=(unsigned)i9100_charge_aux_session_qualified(&q);
 assert(charge_ep0_inflight && q.ep0_state==CE0_DIN && q.ep0_inflight && !during);
 while(charge_ep0_inflight)charge_ep0_indone(DXEPINT_XFERCOMPL);
 usbcdc4210_charge_aux_session(&q);assert(!i9100_charge_aux_session_qualified(&q));
 outdone();usbcdc4210_charge_aux_session(&q);
 unsigned after=(unsigned)i9100_charge_aux_session_qualified(&q);
 printf("{\"ep0_state\":%u,\"ep0_inflight\":%u,\"session_state\":%u,\"aux_qualified_during\":%u,\"aux_qualified_after\":%u}\n",
  charge_ep0_state,charge_ep0_inflight,charge_session.state,during,after);
 assert(after);
}
'''


def word_line(tag,words):
    return (tag+' '+' '.join(f'{x:08x}' for x in words)+'\n').encode()

def valid_wire(report=7,sample_id=3,availability=1,start=1000,duration=100000):
    flags=1|(availability<<8)
    timing=[report,sample_id,start,0,duration,0x3ff,974,flags]
    muic=4|(14<<16)|(1<<24)
    regs=[report,sample_id,(51200<<16)|12800,0,muic,0x100,4,0]
    return word_line('I9CS2',timing)+word_line('I9RG2',regs)


def unknown_wire(report=7,sample_id=0,start=0,duration=0,mask=0,adc=0xffffffff,flags=0,
                 packed=0xffffffff,charger=0xffff,muic=0xffff,gpio=0xffffffff):
    timing=[report,sample_id,start,0,duration,mask,adc,flags]
    regs=[report,sample_id,packed,charger,muic,gpio,gpio,gpio]
    return word_line('I9CS2',timing)+word_line('I9RG2',regs)

def legacy_wire():
    muic=4|(14<<16)|(1<<24)
    return (word_line('I9CS1',[7,1000,0,100000,0x3ff,974,1,0])+
            word_line('I9RG1',[7,51200,12800,0,muic,0x100,4,0]))

def sample_dict(measured=1100):
    return dict(sequence=7,measured_ms=measured,millivolts=4000,soc=50,charging=True)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);args=ap.parse_args()
    out=args.out.resolve()
    if PROJECT not in out.parents or '_relay' not in out.parts or out.exists() or not out.parent.is_dir():
        raise SystemExit('output must be a fresh directory inside the project relay tree')
    round_id=os.environ.get('I9100_RELAY_ROUND')
    if round_id and PROJECT/'_relay'/'rounds'/round_id not in out.parents:
        raise SystemExit('output escaped the active relay round')
    required=[REPO/'scripts/i9100/charge-sense.py',REPO/'drivers/samsung/dwc2cdc4210.c',
              REPO/'board/samsung/i9100-charge-aux.h',REPO/'board/samsung/i9100-charge-sense.h',
              REPO/'board/samsung/charge/i9100_power_bus.c',REPO/'board/samsung/charge/i9100_power.h']
    missing=[str(x) for x in required if not x.is_file()]
    if missing:raise SystemExit('missing canonical source inputs before output creation: '+', '.join(missing))
    out.mkdir()
    spec=importlib.util.spec_from_file_location('charge_sense',REPO/'scripts/i9100/charge-sense.py')
    sense=importlib.util.module_from_spec(spec);spec.loader.exec_module(sense)
    commands=[];checks={}

    (out/'helper.c').write_text(HELPER)
    commands.append(run(['clang','-O1','-g','-fno-pie','-no-pie','-Wno-pointer-to-int-cast','-Wno-int-to-void-pointer-cast','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(REPO/'include'),'-I'+str(REPO/'board/samsung'),str(out/'helper.c'),'-o',str(out/'helper')],REPO,out,'helper-compile'))
    if commands[-1]['exit_code']==0:
        commands.append(run([str(out/'helper')],REPO,out,'helper-run'))
        checks['helper']=json.loads((out/'helper-run.log').read_text()) if commands[-1]['exit_code']==0 else None

    driver_src=REPO/'drivers/samsung/dwc2cdc4210.c'
    (out/'driver.c').write_bytes(driver_src.read_bytes())
    (out/'control.c').write_text(CONTROL)
    commands.append(run(['clang','-O1','-g','-fno-pie','-no-pie','-Wno-pointer-to-int-cast','-Wno-int-to-void-pointer-cast','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(REPO/'include'),'-I'+str(REPO/'board/samsung'),str(out/'control.c'),'-o',str(out/'control')],REPO,out,'control-compile'))
    if commands[-1]['exit_code']==0:
        commands.append(run([str(out/'control')],REPO,out,'control-run'))
        checks['control']=json.loads((out/'control-run.log').read_text()) if commands[-1]['exit_code']==0 else None

    driver=driver_src.read_text()
    formatter='\n'.join(extract(driver,x) for x in (
        'static void charge_words_format','static void charge_words_report','void usbcdc4210_charge_sense_report'))
    fmt_c='''#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include "i9100-charge-sense.h"\n#define KERN_INFO 6\nstatic void probe_usb_write(int level,const char *prefix,const char *line){(void)level;(void)prefix;fputs(line,stdout);}\n#define usbcon_write probe_usb_write\n'''+formatter+r'''
int main(int argc,char **argv){
 struct i9100_charge_sense s={0};unsigned t[8],r[8];
 uint64_t started=1000000000ULL,finished=1100000000ULL;
 if(argc==3){started=strtoull(argv[1],0,0);finished=strtoull(argv[2],0,0);}
 s.sequence=3;s.mask=0x3ff;s.adc=974;s.enabled=1;s.revision=14;s.use_sub=1;
 s.vcell=51200;s.soc=12800;s.muicctrl2=4;s.gpl2con=0x100;s.gpl2dat=4;s.gpl2pud=0;
 s.started_ns=started;s.finished_ns=finished;
 i9100_charge_sense_words_v2(&s,7,I9100_CHARGE_SENSE_V2_CURRENT,t,r);
 usbcdc4210_charge_sense_report(t,r);return 0;
}
'''
    (out/'formatter.c').write_text(fmt_c)
    commands.append(run(['clang','-O1','-g','-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(REPO/'include'),'-I'+str(REPO/'board/samsung'),str(out/'formatter.c'),'-o',str(out/'formatter')],REPO,out,'formatter-compile'))
    wire=b''
    if commands[-1]['exit_code']==0:
        commands.append(run([str(out/'formatter')],REPO,out,'formatter-run'))
        wire=(out/'formatter-run.log').read_bytes()

    chain_c='''#include <assert.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n#include "i9100-charge-aux.h"\n#define KERN_INFO 6\nstatic void probe_usb_write(int level,const char *prefix,const char *line){(void)level;(void)prefix;fputs(line,stdout);}\n#define usbcon_write probe_usb_write\n'''+formatter+r'''
static uint64_t chain_ns=1000000000ULL;
static unsigned transactions;
static uint64_t chain_now(void *cookie){(void)cookie;return chain_ns;}
static uint32_t chain_hw_read(void *cookie,unsigned reg,unsigned off){(void)cookie;(void)reg;(void)off;transactions++;return 0xffffffffU;}
static void chain_hw_write(void *cookie,unsigned reg,unsigned off,uint32_t value){(void)cookie;(void)reg;(void)off;(void)value;}
static void chain_delay(void *cookie,unsigned us){(void)cookie;(void)us;}
static int chain_fuel(void *cookie,unsigned reg,uint16_t *value){(void)cookie;(void)reg;(void)value;transactions++;return 0;}
static int chain_byte(void *cookie,unsigned reg,uint8_t *value){(void)cookie;(void)reg;(void)value;transactions++;return 0;}
int i9100_power_charge_adc_read(void *cookie,unsigned *value){(void)cookie;(void)value;transactions++;return 0;}
int main(void){
 struct i9100_power_state b={0};struct i9100_power_hw hw={0};struct i9100_charge_aux aux={0};
 struct i9100_charge_aux_session q={0};struct i9100_charge_sense latest;
 b.ready=b.valid=b.present=b.connected=b.enabled=b.charging=1;b.revision=14;b.use_sub=1;
 b.io.now_ns=chain_now;b.io.fuel_read=chain_fuel;b.io.pmic_read=chain_byte;b.io.muic_read=chain_byte;
 hw.read32=chain_hw_read;hw.write32=chain_hw_write;hw.delay_us=chain_delay;
 q.usb_ok=q.configured=q.opened=q.had_ready=1;q.state=2;q.open_epoch=q.ready_epoch=1;
 i9100_charge_sense_unknown(&latest);
 for(unsigned n=0;n<12 && !aux.groups_completed;n++){chain_ns+=10000000ULL;(void)i9100_charge_aux_progress(&aux,&latest,&b,&hw,&q,1);}
 assert(aux.groups_completed==1 && latest.sequence && !latest.mask && transactions==10);
 unsigned availability=latest.sequence && latest.mask?I9100_CHARGE_SENSE_V2_CURRENT:I9100_CHARGE_SENSE_V2_UNKNOWN;
 unsigned timing[8],registers[8];i9100_charge_sense_words_v2(&latest,7,availability,timing,registers);
 usbcdc4210_charge_sense_report(timing,registers);
 printf("CHAIN seq=%u mask=%u transactions=%u availability=%u\n",latest.sequence,latest.mask,transactions,availability);
 return 0;
}
'''
    (out/'chain.c').write_text(chain_c)
    commands.append(run(['clang','-O1','-g','-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(REPO/'include'),'-I'+str(REPO/'board/samsung'),str(out/'chain.c'),'-o',str(out/'chain')],REPO,out,'chain-compile'))
    chain_wire=b''
    if commands[-1]['exit_code']==0:
        commands.append(run([str(out/'chain')],REPO,out,'chain-run'))
        chain_wire=(out/'chain-run.log').read_bytes()

    time_cases=[]
    for name,started,finished,measured,expect in (
        ('same-ms-offset0-100us',1000000000,1000100000,1000,True),
        ('same-ms-offset500us-100us',1000500000,1000600000,1000,True),
        ('cross-ms-offset999us-100us',1000999000,1001099000,1001,True),
        ('cross-ms-duration1999us',1000000000,1001999000,1001,True),
        ('exact-integer',1000000000,1100000000,1100,True),
        ('true-future',2000000000,2000100000,1000,False),
        ('true-stale',1000000,1001000,3000,False)):
        if (out/'formatter').exists():
            commands.append(run([str(out/'formatter'),str(started),str(finished)],REPO,out,'time-'+name))
            accepted=False;error=''
            if commands[-1]['exit_code']==0:
                try:
                    decoded_time=sense.decode((out/('time-'+name+'.log')).read_bytes(),sample_dict(measured))
                    accepted=True
                except ValueError as e:error=str(e)
            time_cases.append(dict(name=name,accepted=accepted,expected_accept=expect,error=error,pass__=accepted==expect))

    positive=None
    try:
        positive=sense.decode(wire,sample_dict())
        checks['formatter_positive']=positive['availability']=='current' and positive['sample_sequence']==3 and positive['report_sequence']==7 and positive['current_readback']
    except Exception as e:
        checks['formatter_positive']=False;checks['formatter_error']=str(e)

    cases={}
    def expect_error(name,data,sample=None):
        try:sense.decode(data,sample or sample_dict())
        except ValueError as e:cases[name]=dict(rejected=True,error=str(e))
        else:cases[name]=dict(rejected=False)
    good=valid_wire()
    expect_error('wrong_report',good.replace(b'00000007',b'00000008',1))
    expect_error('missing_register_line',good.split(b'I9RG2')[0])
    expect_error('duplicate_timing_line',good+good.split(b'I9RG2')[0])
    expect_error('future_sample',valid_wire(start=2000),sample_dict(1100))
    expect_error('stale_current',valid_wire(start=1,duration=1000),sample_dict(3000))
    expect_error('bad_mask_bit',good.replace(b'000003ff',b'00000fff',1))
    unknown_good=unknown_wire()
    try:
        unknown_result=sense.decode(unknown_good,sample_dict())
        cases['unknown_valid']=dict(rejected=False,availability=unknown_result['availability'],current=unknown_result['current_readback'])
    except ValueError as e:cases['unknown_valid']=dict(rejected=True,error=str(e))
    expect_error('unknown_fabricated_identity',unknown_wire(sample_id=1,start=1000,duration=100000,mask=0x3ff,adc=0))
    expect_error('unknown_enabled_state',unknown_wire(flags=1))
    expect_error('unknown_register_data',unknown_wire(packed=0))
    expect_error('unknown_native_state',unknown_wire(muic=4|(14<<16)|(1<<24)))
    hist=sense.decode(valid_wire(availability=2),sample_dict())
    try:sense.qualify_route(hist);historical_route=False
    except ValueError:historical_route=True
    cases['historical_not_route']=dict(route_rejected=historical_route,availability=hist['availability'],current=hist['current_readback'])
    legacy_good=legacy_wire()
    try:
        legacy_result=sense.decode(legacy_good,sample_dict())
        cases['legacy_positive']=dict(rejected=False,consistent=legacy_result['readback_consistent'],current=legacy_result['current_readback'])
    except ValueError as e:cases['legacy_positive']=dict(rejected=True,error=str(e))
    legacy_bad=legacy_wire().replace(b'I9RG1 00000007',b'I9RG1 00000008',1)
    expect_error('legacy_identity_still_strict',legacy_bad)
    try:
        chain_result=sense.decode(chain_wire,sample_dict())
        cases['zero_mask_chain']=dict(rejected=False,availability=chain_result['availability'],
            current=chain_result['current_readback'],sample_sequence=chain_result['sample_sequence'],
            mask=chain_result['mask'],started_ms=chain_result['started_ms'],
            registers_empty=all(value is None for value in chain_result['registers'].values()))
    except ValueError as e:cases['zero_mask_chain']=dict(rejected=True,error=str(e))
    checks['decoder_cases']=cases
    checks['decoder_positive']=positive
    checks['time_cases']=time_cases

    ok=all(c['exit_code']==0 for c in commands) and checks.get('formatter_positive') is True
    ok=ok and checks.get('helper',{}).get('rate_adc')==2 and checks.get('helper',{}).get('invalid_sample_adc')==0
    ok=ok and checks.get('control',{}).get('aux_qualified_during')==0 and checks.get('control',{}).get('aux_qualified_after')==1
    ok=ok and all(v.get('rejected') for k,v in cases.items() if k not in ('unknown_valid','historical_not_route','legacy_positive','zero_mask_chain'))
    ok=ok and cases.get('unknown_valid',{}).get('availability')=='unavailable' and cases.get('unknown_valid',{}).get('current') is False
    ok=ok and cases.get('historical_not_route',{}).get('route_rejected') is True and cases.get('historical_not_route',{}).get('current') is False
    ok=ok and cases.get('legacy_positive',{}).get('rejected') is False and cases.get('legacy_positive',{}).get('consistent') is True
    chain_case=cases.get('zero_mask_chain',{})
    ok=ok and chain_case.get('availability')=='unavailable' and chain_case.get('sample_sequence')==0 and chain_case.get('mask')==0 and chain_case.get('started_ms')==0 and chain_case.get('registers_empty') is True
    ok=ok and checks.get('helper',{}).get('expired_no_io')==1 and checks.get('helper',{}).get('boundary_step_io')==1 and checks.get('helper',{}).get('rollback_no_io')==1
    ok=ok and len(time_cases)==7 and all(row['pass__'] for row in time_cases)
    result=dict(result='PASS' if ok else 'FAIL',hardware=False,commands=commands,checks=checks,
        source_sha256={str(p.relative_to(REPO)):sha(p) for p in (REPO/'board/samsung/i9100-charge-aux.h',REPO/'board/samsung/i9100-charge-sense.h',driver_src,REPO/'scripts/i9100/charge-sense.py')},
        limit='Host C/ASan/UBSan and wire-format evidence only; no physical USB/ADC/current/net-charging claim')
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=result['result'],out=str(out))))
    raise SystemExit(0 if ok else 1)

if __name__=='__main__':main()
