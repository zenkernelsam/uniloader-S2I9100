#!/usr/bin/env python3
"""Exercise the real diagnostic deadline before USB configuration exists."""
import os,sys
if os.environ.get('I9100_CPU_CAPPED')!='1':
    os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',
        sys.executable,'-B',__file__],dict(os.environ,I9100_CPU_CAPPED='1'))
from datetime import datetime
import hashlib,json,subprocess,importlib.util,struct
from pathlib import Path
repo=Path(__file__).resolve().parents[2]
out=repo/'out'/('charge-deadline-origin-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
out.mkdir()
driver=repo/'drivers/samsung/dwc2cdc4210.c'
text=driver.read_text()
def function(prefix):
    start=text.index(prefix+'\n{');at=text.index('{',start);depth=1;end=at+1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}');end+=1
    return text[start:end]
actual_functions='\n'.join(function(prefix)for prefix in
    ('static uint32_t charge_source_fingerprint(void)',
     'static void charge_trace_publish(unsigned force)',
     'unsigned usbcdc4210_charge_take_recovery(void)',
     'void usbcdc4210_charge_identity(int enable)'))
driver_fixture=r'''
#include "i9100-charge-control.h"
#ifndef I9100_CHARGE_USB_TIMEOUT_SECONDS
#define I9100_CHARGE_USB_TIMEOUT_SECONDS 180
#endif
#define I9100_CONTROL_TAG "0123456789abcdef"
#define I9100_CHARGER_TAG "fedcba9876543210"
enum {CE0_WAIT,CE0_DIN,CE0_DOUT,CE0_SIN,CE0_SOUT};
static unsigned charge_identity,usb_ok,enumerated,configured,host_open,ep1_busy,in_poll;
static struct i9100_charge_control charge_control;
static struct i9100_charge_usb_session charge_session;
static unsigned charge_action_ready,charge_boot_available,charge_log_dropped;
static unsigned charge_recovery_used,charge_fault_saved,charge_trace_sequence;
static unsigned charge_polls,charge_rx_count,charge_last_rx,charge_last_setup;
static unsigned charge_ep0_state,charge_ep0_inflight,charge_ep0_remaining,charge_ep0_need_zlp;
static uint64_t ticks,charge_trace_at;
static uint32_t charge_fault_words[32],page[1024],dctl,mmio_reads;
#define DCTL dctl
#define DCTL_SFTDISCON 2U
#define I9100_CHARGE_USB_TRACE_LIVE (page+I9U_TRACE_LIVE_OFFSET/4)
#define I9100_CHARGE_USB_TRACE_FAULT (page+I9U_TRACE_FAULT_OFFSET/4)
static uint32_t mmio(unsigned reg){assert(usb_ok);mmio_reads++;return 0x10000000U|reg;}
#define GINTSTS mmio(1)
#define DIEPCTL(n) mmio(10+(n))
#define DIEPTSIZ(n) mmio(20+(n))
#define DIEPINT(n) mmio(30+(n))
#define DOEPCTL(n) mmio(40+(n))
#define DOEPTSIZ(n) mmio(50+(n))
#define DOEPINT(n) mmio(60+(n))
#define DTXFSTS(n) mmio(70+(n))
#define PCGCCTL mmio(80)
static uint64_t i9100_boot_charge_ticks(void){return ticks;}
'''+actual_functions+r'''
static void driver_cases(const char *output){
 /* Keep the real control type/header without globally disabling strict
  * warnings for this recovery/trace fixture. These helpers are not run. */
 (void)&i9100_chg_cancel_incomplete;(void)&i9100_chg_parse;
 (void)&i9100_chg_ready;(void)&i9100_chg_reply;
 for(unsigned n=0;n<1024;n++)page[n]=0xa5a5a5a5;
 ticks=I9U_TICKS_PER_SECOND;usb_ok=charge_identity=0;
 usbcdc4210_charge_identity(1);
 assert(charge_identity && !configured && !mmio_reads);
#if I9100_CHARGE_USB_TIMEOUT_SECONDS
 assert(charge_session.started_at==ticks);
 ticks=180*I9U_TICKS_PER_SECOND;assert(!usbcdc4210_charge_take_recovery());
 ticks=181*I9U_TICKS_PER_SECOND;assert(usbcdc4210_charge_take_recovery()==I9U_NO_OPEN);
 assert(charge_session.fault==I9U_NO_OPEN && charge_fault_saved && !mmio_reads);
 assert(!usbcdc4210_charge_take_recovery());
 const uint32_t *w=I9100_CHARGE_USB_TRACE_FAULT;
 assert(w[0]==I9U_TRACE_MAGIC && w[6]==I9U_FAULT && w[7]==1 && w[27]==I9U_NO_OPEN && w[28]==16);
 assert(w[31]==i9u_trace_checksum(w));
 assert(!w[14]);for(unsigned n=16;n<=26;n++)assert(!w[n]);
 FILE *saved=fopen(output,"wb");assert(saved && fwrite(w,1,128,saved)==128);fclose(saved);
 for(unsigned n=0;n<1024;n++)if(!((n>=0xc0&&n<0xe0)||(n>=0x100&&n<0x120)))assert(page[n]==0xa5a5a5a5);
#else
 assert(!charge_session.started_at && !charge_session.timeout_ticks);
 ticks=1000000ULL*I9U_TICKS_PER_SECOND;
 assert(!usbcdc4210_charge_take_recovery() && !charge_fault_saved && !mmio_reads);
#endif
 usb_ok=1;charge_trace_publish(1);
 assert(mmio_reads==12 && !(I9100_CHARGE_USB_TRACE_LIVE[28]&16));
 assert(I9100_CHARGE_USB_TRACE_LIVE[14]==0x10000001U);
#if !I9100_CHARGE_USB_TIMEOUT_SECONDS
 FILE *saved=fopen(output,"wb");assert(saved && fwrite(I9100_CHARGE_USB_TRACE_LIVE,1,128,saved)==128);fclose(saved);
#endif
 puts("PASS actual identity/recovery/trace functions: start precedes init/config, board deadline ignores USB readiness, no gated MMIO read, normal0 preserved");
}
'''
source=r'''
#include <assert.h>
#include <stdio.h>
#include "i9100-charge-usb-session.h"
'''+driver_fixture+r'''
int main(int argc,char **argv){
 assert(argc==2);
 struct i9100_charge_usb_session s;const uint64_t sec=I9U_TICKS_PER_SECOND;
 assert(i9u_init(&s,180));
 assert(!i9u_poll_deadline(&s,sec)); /* Charger owns time before SET_CONFIG. */
 i9u_setup(&s);i9u_reset_link(&s);i9u_setup(&s);
 assert(!i9u_poll_deadline(&s,180*sec));
 assert(i9u_poll_deadline(&s,181*sec)==I9U_NO_OPEN);
 assert(!s.configured && i9u_take_recovery(&s)==I9U_NO_OPEN && !i9u_take_recovery(&s));
 assert(i9u_init(&s,180));assert(!i9u_poll_deadline(&s,sec));
 for(unsigned n=2;n<180;n++){i9u_reset_link(&s);assert(!i9u_poll_deadline(&s,n*sec));}
 i9u_configure(&s,1,179*sec);
 assert(i9u_poll_deadline(&s,181*sec)==I9U_NO_OPEN); /* Late enumeration cannot buy another 180s. */
 assert(i9u_init(&s,180));assert(!i9u_poll_deadline(&s,sec));
 i9u_configure(&s,1,2*sec);i9u_setup(&s);i9u_dtr(&s,1,3*sec);i9u_status_done(&s,4*sec);
 i9u_ready_queued(&s,47);i9u_in_start(&s,4*sec);i9u_in_done(&s);i9u_ready_completed(&s,47);
 assert(s.opened && !i9u_poll_deadline(&s,1000000*sec));
 assert(i9u_init(&s,0));assert(!i9u_poll_deadline(&s,sec));
 i9u_reset_link(&s);assert(!i9u_poll_deadline(&s,1000000*sec) && !i9u_take_recovery(&s));
 assert(i9u_init(&s,180));assert(!i9u_poll_deadline(&s,sec));
 assert(i9u_poll_deadline(&s,0)==I9U_CLOCK); /* A clock lost after arming is not silence. */
 puts("PASS actual helper: pre-configuration deadline, resets/late enumeration cannot postpone it, healthy opener and normal0 remain unchanged");
 driver_cases(argv[1]);
}
'''
(out/'check.c').write_text(source)
commands=[]
for variant,timeout in [('diagnostic',180),('normal',0)]:
    for index,args in enumerate((['clang','-O1','-g','-Wall','-Wextra','-Werror','-fno-pie','-no-pie',
        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(repo/'board/samsung'),
        '-DI9100_CHARGE_USB_TIMEOUT_SECONDS='+str(timeout),str(out/'check.c'),'-o',str(out/variant)],
        [str(out/variant),str(out/(variant+'-trace.bin'))])):
        result=subprocess.run(args,text=True,capture_output=True)
        log=out/f'{variant}-command-{index}.log';log.write_text(result.stdout+result.stderr)
        commands.append(dict(argv=args,exit_code=result.returncode,log=str(log)))
        if result.returncode:
            (out/'STOP.json').write_text(json.dumps(dict(result='FAIL',hardware=False,commands=commands),indent=2)+'\n')
            print((result.stdout+result.stderr)[-2000:],file=sys.stderr);result.check_returncode()
        if result.stdout:print(variant,result.stdout.strip(),flush=True)
spec=importlib.util.spec_from_file_location('early_deadline_trace_decoder',repo/'scripts/i9100/inspect-charge-usb.py')
decoder=importlib.util.module_from_spec(spec);spec.loader.exec_module(decoder)
for variant in ('diagnostic','normal'):
    raw=(out/(variant+'-trace.bin')).read_bytes();row=decoder.decode(raw)
    assert row['mmio_sampled']==(variant=='normal')
    (out/(variant+'-trace.json')).write_text(json.dumps(row,indent=2)+'\n')
    if variant=='diagnostic':
        values=list(struct.unpack('<32I',raw));values[14]=1
        modified=struct.pack('<32I',*values);values[-1]=decoder.fnv(modified[:-4])
        rejected=False
        try:decoder.decode(struct.pack('<32I',*values))
        except ValueError:rejected=True
        assert rejected,'Unavailable MMIO with fabricated register data was accepted'
print('PASS actual C-published traces decode; no-MMIO quality is enforced')
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,commands=commands,
    source_sha256=hashlib.sha256((repo/'board/samsung/i9100-charge-usb-session.h').read_bytes()).hexdigest(),
    driver_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
    limit='Real helper on modeled ticks and control events; no proof of the current charger CPU/clock/USB state'),indent=2)+'\n')
print('EVIDENCE',out,flush=True)
