#!/usr/bin/env python3
"""Exercise actual charger EP0 completion against unowned/owned IRQ bits."""
import os,sys
if os.environ.get('I9100_CPU_CAPPED')!='1':
    os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',
        sys.executable,'-B',__file__],dict(os.environ,I9100_CPU_CAPPED='1'))
from datetime import datetime
import hashlib,json
from pathlib import Path
import subprocess
repo=Path(__file__).resolve().parents[2]
root=repo.parent
source=repo/'drivers/samsung/dwc2cdc4210.c'
old=root/'_relay/display/charging-ep0-owner-baseline-20261127/dwc2cdc4210.c'
retained=json.loads(old.with_name('source.json').read_text())
assert hashlib.sha256(old.read_bytes()).hexdigest()==retained['sha256']
def function(text):
    start=text.index('static void charge_ep0_indone(uint32_t bits)\n{')
    at=text.index('{',start);depth=1;end=at+1
    while depth:
        if text[end]=='{':depth+=1
        elif text[end]=='}':depth-=1
        end+=1
    return text[start:end]
previous=function(old.read_text()).replace('charge_ep0_indone','old_charge_ep0_indone',1)
current=function(source.read_text())
stamp=datetime.now().strftime('%Y%m%d-%H%M%S-%f')
out=repo/'out'/('charge-ep0-ownership-'+stamp);out.mkdir()
work=root/'_relay/display'/('charge-ep0-ownership-'+stamp);work.mkdir()
fixture=r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "i9100-charge-usb-session.h"
#define DXEPINT_XFERCOMPL 1U
#define DXEPINT_EPDISBLD 2U
#define DXEPINT_AHBERR 4U
#define DXEPINT_TIMEOUT 8U
enum {CE0_WAIT,CE0_DIN,CE0_DOUT,CE0_SIN,CE0_SOUT};
static struct i9100_charge_usb_session charge_session;
static unsigned charge_ep0_state,charge_ep0_inflight,charge_ep0_remaining,charge_ep0_need_zlp;
static unsigned packets,rearms;static int host_open;
static uint64_t i9100_boot_charge_ticks(void){return 4*I9U_TICKS_PER_SECOND;}
static int charge_ep0_packet(void){packets++;return 0;}
static void ep0_out_rearm(void){rearms++;}
''' + previous+'\n'+current+r'''
static void reset(unsigned state,unsigned inflight){
 assert(i9u_init(&charge_session,0));i9u_configure(&charge_session,1,I9U_TICKS_PER_SECOND);
 i9u_setup(&charge_session);i9u_dtr(&charge_session,1,2*I9U_TICKS_PER_SECOND);
 charge_ep0_state=state;charge_ep0_inflight=inflight;
 charge_ep0_remaining=charge_ep0_need_zlp=packets=rearms=0;host_open=0;
}
int main(void){
 const unsigned errors[]={2,4,8,3,5,9};unsigned cases=0;
 /* A closed session has no pending control owner. An old error must not
  * poison a later fully completed first opener. The old function does. */
 reset(CE0_WAIT,0);i9u_setup(&charge_session);old_charge_ep0_indone(8);
 i9u_dtr(&charge_session,1,3*I9U_TICKS_PER_SECOND);
 charge_ep0_state=CE0_SIN;charge_ep0_inflight=1;old_charge_ep0_indone(1);
 assert(charge_session.fault==I9U_IO&&!charge_session.opened&&!charge_session.ready_pending);
 reset(CE0_WAIT,0);i9u_setup(&charge_session);charge_ep0_indone(8);
 assert(!charge_session.fault&&!charge_session.pending_dtr);
 i9u_dtr(&charge_session,1,3*I9U_TICKS_PER_SECOND);
 charge_ep0_state=CE0_SIN;charge_ep0_inflight=1;charge_ep0_indone(1);
 assert(charge_session.opened&&host_open&&charge_session.ready_pending);
 for(unsigned mode=0;mode<=CE0_SOUT;mode++)for(unsigned n=0;n<6;n++){
  reset(mode,0);old_charge_ep0_indone(errors[n]);
  assert(charge_session.fault==I9U_IO&&!host_open&&!charge_session.ready_pending);
  reset(mode,0);charge_ep0_indone(errors[n]);
  assert(!charge_session.fault&&charge_session.state==I9U_STATUS);
  assert(charge_ep0_state==mode&&!charge_ep0_inflight&&!host_open);
  assert(charge_session.pending_dtr==1&&charge_session.pending_sequence==charge_session.setup_sequence);
  assert(!charge_session.ready_pending&&!charge_session.report_pending&&!charge_session.ep0_completions&&!packets&&!rearms);
  cases++;
 }
 for(unsigned mode=CE0_DIN;mode<=CE0_SIN;mode+=CE0_SIN-CE0_DIN)for(unsigned n=0;n<6;n++){
  reset(mode,1);charge_ep0_indone(errors[n]);
  assert(charge_session.fault==I9U_IO&&charge_session.state==I9U_FAULT);
  assert(!host_open&&!charge_ep0_inflight&&charge_ep0_state==CE0_WAIT);
  assert(!charge_session.ready_pending&&!charge_session.report_pending&&!charge_session.ep0_completions);
 }
 reset(CE0_SIN,0);charge_ep0_indone(1);
 assert(!charge_session.opened&&!charge_session.ready_pending&&!charge_session.ep0_completions);
 reset(CE0_SIN,1);charge_ep0_indone(1);
 assert(charge_session.opened&&host_open&&charge_session.ready_pending&&charge_session.report_pending);
 assert(charge_session.ep0_completions==1&&!charge_session.pending_dtr);
 reset(CE0_DIN,1);charge_ep0_indone(1);
 assert(charge_ep0_state==CE0_SOUT&&rearms==1&&charge_session.ep0_completions==1&&!host_open);
 printf("PASS %u unowned IRQ regressions; 12 owned faults still stop before XFRC, inactive XFRC never opens, owned status and data complete\n",cases);
 return 0;
}
'''
file=work/'fixture.c';file.write_text(fixture)
args=['clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fno-pie','-no-pie',
      '-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(repo/'board/samsung'),
      str(file),'-o',str(out/'fixture')]
commands=[]
for index,argv in enumerate((args,[str(out/'fixture')])):
    answer=subprocess.run(argv,capture_output=True,text=True)
    log=out/('command-'+str(index)+'.log');log.write_text(answer.stdout+answer.stderr)
    commands.append(dict(argv=argv,exit_code=answer.returncode,log=str(log)))
    if answer.returncode:
        (out/'STOP.json').write_text(json.dumps(dict(result='FAIL',commands=commands,
            source_sha256=hashlib.sha256(source.read_bytes()).hexdigest()),indent=2)+'\n')
        print((answer.stdout+answer.stderr)[-2500:],file=sys.stderr);answer.check_returncode()
    if answer.stdout:print(answer.stdout.strip(),flush=True)
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,commands=commands,
    old_source_sha256=retained['sha256'],source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    helper_sha256=hashlib.sha256((repo/'board/samsung/i9100-charge-usb-session.h').read_bytes()).hexdigest(),
    fixture=str(file),fixture_sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
    limit='Actual EP0 function and session helper; modeled IRQ ownership. Current hardware zero-byte cause remains unproven.'),indent=2)+'\n')
print('EVIDENCE',out,flush=True)
