#!/usr/bin/env python3
"""Exercise actual READY/FIFO/XFRC/lease routines; USB/MMIO are models only."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

sys.dont_write_bytecode = True
if os.environ.get('I9100_CPU_CAPPED') != '1':
    os.execvpe('taskset', ['taskset', '-c', '0-13', 'nice', '-n10', 'ionice', '-c2', '-n7',
                         sys.executable, '-B', __file__, *sys.argv[1:]],
               dict(os.environ, I9100_CPU_CAPPED='1'))
REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
HEADER = 'board/samsung/i9100-charge-usb-session.h'
CONTROL = 'board/samsung/i9100-charge-control.h'
DRIVER = 'drivers/samsung/dwc2cdc4210.c'
SIGNATURES = ('static void ring_push(const char *s)', 'static void ep1_kick(void)',
              'static void charge_ep1_complete(uint32_t ei)', 'static void charge_open_ready(void)',
              'unsigned usbcdc4210_charge_take_recovery(void)',
              'unsigned usbcdc4210_charge_take_action(void)',
              'unsigned usbcdc4210_charge_release_action(unsigned action)')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def actual_function(text, signature):
    start = text.index(signature + '\n{')
    at, depth, state = text.index('{', start), 0, 'code'
    while at < len(text):
        char, pair = text[at], text[at:at+2]
        if state == 'line':
            if char == '\n': state = 'code'
        elif state == 'comment':
            if pair == '*/': state = 'code'; at += 1
        elif state in ('"', "'"):
            if char == '\\': at += 1
            elif char == state: state = 'code'
        elif pair == '//': state = 'line'; at += 1
        elif pair == '/*': state = 'comment'; at += 1
        elif char in ('"', "'"): state = char
        elif char == '{': depth += 1
        elif char == '}':
            depth -= 1
            if not depth: return text[start:at+1]
        at += 1
    raise ValueError('Unclosed function: ' + signature)


PREFIX = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "i9100-charge-usb-session.h"
#include "i9100-charge-control.h"
#define TXRING 16384
#define I9100_CONTROL_TAG "0123456789abcdef"
#define I9100_CHARGER_TAG "fedcba9876543210"
#define DXEPINT_XFERCOMPL 1U
#define DXEPINT_EPDISBLD 2U
#define DXEPINT_AHBERR 4U
#define DXEPINT_TIMEOUT 8U
#define DXEPINT_INTKNTXFEMP 16U
#define DXEPCTL_EPDIS (1U<<30)
#define DXEPCTL_SNAK (1U<<27)
#define DXEPCTL_STALL (1U<<21)
#define DXEPCTL_EPENA (1U<<31)
#define DXEPCTL_CNAK (1U<<26)
#define KERN_INFO 0
static struct i9100_charge_usb_session charge_session;
static struct i9100_charge_control charge_control;
static unsigned charge_identity,configured,host_open,ep1_busy,bulk_mps;
static unsigned tx_written_total,tx_drained_total,tx_completed_total,ep1_transfer_total;
static unsigned ep1_dbg,charge_action_ready,charge_log_dropped,charge_recovery_used,trace_publications;
static volatile unsigned tx_head,tx_tail;
static char txring[TXRING];
static uint32_t in_ctl[3],in_int[3],in_size[3],tx_space[3],fifo_words[128];
static unsigned fifo_count;
static uint64_t ticks;
#define DIEPCTL(n) in_ctl[n]
#define DIEPINT(n) in_int[n]
#define DIEPTSIZ(n) in_size[n]
#define DTXFSTS(n) tx_space[n]
static uint32_t *fifo_slot(unsigned n){assert(n==1U && fifo_count<128U);return &fifo_words[fifo_count++];}
#define FIFO(n) *fifo_slot(n)
#define USB_DIEPINT_ACK(n,bits) do{in_int[n]&=~(bits);}while(0)
static void usbcdc_printk(int level,const char *format,...){(void)level;(void)format;}
static uint64_t i9100_boot_charge_ticks(void){return ticks;}
static void charge_trace_publish(unsigned force){(void)force;trace_publications++;}
'''


CASES = r'''
static unsigned cases;
static const uint64_t sec=I9U_TICKS_PER_SECOND;
static void event(const char *name){
 printf("{\"case\":\"%s\",\"fault\":%u,\"opened\":%u,\"ep1_busy\":%u,\"queued_bytes\":%u,"
        "\"drained_bytes\":%u,\"completed_bytes\":%u,\"last_transfer_bytes\":%u,\"action_ready\":%u,\"leased\":%u}\n",
        name,charge_session.fault,charge_session.opened,ep1_busy,tx_written_total,tx_drained_total,
        tx_completed_total,in_size[1]&0x7ffffU,charge_action_ready,charge_control.leased);cases++;
}
static void open_status(unsigned seconds){
 ticks=(uint64_t)seconds*sec;i9u_setup(&charge_session);i9u_dtr(&charge_session,1,ticks);
 i9u_status_done(&charge_session,ticks);host_open=charge_session.opened;assert(host_open);
}
static void reset(unsigned timeout){
 memset(&charge_control,0,sizeof(charge_control));memset(txring,0,sizeof(txring));
 memset(in_ctl,0,sizeof(in_ctl));memset(in_int,0,sizeof(in_int));memset(in_size,0,sizeof(in_size));
 memset(tx_space,0,sizeof(tx_space));memset(fifo_words,0,sizeof(fifo_words));fifo_count=0;
 tx_head=tx_tail=tx_written_total=tx_drained_total=tx_completed_total=ep1_transfer_total=0;
 charge_action_ready=charge_log_dropped=trace_publications=ep1_dbg=charge_recovery_used=0;
 charge_identity=configured=1;host_open=ep1_busy=0;bulk_mps=512;ticks=sec;
 assert(i9u_init(&charge_session,timeout));assert(!i9u_poll_deadline(&charge_session,ticks));
 i9u_configure(&charge_session,1,ticks);open_status(3);
}
static void completed(uint32_t bits){
 in_int[1]=bits;charge_ep1_complete(bits);
}
static void queue_and_complete_ready(void){
 tx_space[1]=128;charge_open_ready();fifo_count=0;ep1_kick();assert(ep1_busy);
 completed(DXEPINT_XFERCOMPL);
}
static void close_status(unsigned seconds){
 ticks=(uint64_t)seconds*sec;i9u_setup(&charge_session);i9u_dtr(&charge_session,0,ticks);
 i9u_status_done(&charge_session,ticks);host_open=charge_session.opened;assert(!host_open);
}
static void assert_wire_ready(unsigned length){
 char ready[64];assert(i9100_chg_ready(ready,I9100_CONTROL_TAG,I9100_CHARGER_TAG)==47U);
 assert(length==47U && fifo_count==12U && !memcmp(fifo_words,ready,47U));
}
static void base_cases(void){
 reset(180);charge_open_ready();ep1_kick();ticks=1000ULL*sec;
 assert(tx_written_total==47U && !tx_drained_total && !ep1_busy);
#ifdef EXPECT_FIRST_READY_FIX
 assert(i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);
 assert(usbcdc4210_charge_take_recovery()==I9U_IN_STALL);
 assert(!usbcdc4210_charge_take_recovery());event("fifo_zero_first_ready_expires_once");
#else
 assert(!i9u_poll_deadline(&charge_session,ticks) && !usbcdc4210_charge_take_recovery());
 event("old_fifo_zero_misses_deadline");
#endif
 reset(180);charge_open_ready();char background[1025];memset(background,'x',1024);background[1024]=0;
 ring_push(background);tx_space[1]=128;fifo_count=0;ep1_kick();
#ifdef EXPECT_FIRST_READY_FIX
 assert_wire_ready(in_size[1]&0x7ffffU);assert(tx_drained_total==47U && ep1_transfer_total==47U);
 completed(1);assert(charge_session.had_ready && !charge_session.ready_owed);
 event("hs_ready_is_short_before_background");
#else
 assert((in_size[1]&0x7ffffU)==512U && tx_drained_total==512U);
 event("old_ready_coalesces_full_mps_background");
#endif
}
#ifdef EXPECT_FIRST_READY_FIX
static void fixed_cases(void){
 reset(180);queue_and_complete_ready();ticks=1000ULL*sec;
 assert(charge_session.had_ready && !charge_session.ready_owed && !i9u_poll_deadline(&charge_session,ticks));
 event("complete_ready_allows_idle");
 reset(180);charge_open_ready();tx_space[1]=1;fifo_count=0;ep1_kick();
 assert((in_size[1]&0x7ffffU)==4U);completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed);
 tx_space[1]=0;ticks=183ULL*sec;assert(i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);
 event("partial_ready_does_not_qualify");
 reset(180);charge_open_ready();completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed && !charge_action_ready);
 event("unowned_xfrc_does_not_qualify");
 reset(180);ep1_busy=1;ep1_transfer_total=20;charge_open_ready();
 assert(!charge_session.ready_queued);completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed);
 queue_and_complete_ready();assert(charge_session.had_ready);event("old_in_before_queue_does_not_qualify");
 reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();unsigned old_epoch=charge_session.ready_epoch;
 open_status(5);assert(charge_session.open_epoch!=old_epoch);completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed && charge_session.ready_at==3ULL*sec);
 event("old_opener_completion_keeps_new_debt");
 queue_and_complete_ready();assert(charge_session.had_ready && !charge_session.ready_owed);
 event("new_opener_completion_qualifies");
 reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();close_status(4);completed(1);
 assert(charge_session.had_ready && !charge_session.ready_owed);ticks=1000ULL*sec;
 assert(!i9u_poll_deadline(&charge_session,ticks));event("closed_old_opener_owned_completion_qualifies");
 reset(180);charge_open_ready();close_status(4);ticks=183ULL*sec;
 assert(i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);event("close_cannot_postpone_unfulfilled_ready");
 reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();i9u_reset_link(&charge_session);completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed);
 i9u_configure(&charge_session,1,180ULL*sec);open_status(180);
 assert(charge_session.ready_at==3ULL*sec);ticks=183ULL*sec;
 assert(usbcdc4210_charge_take_recovery()==I9U_IN_STALL && !usbcdc4210_charge_take_recovery());
 event("reset_cancels_target_but_not_deadline");
 reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();i9u_configure(&charge_session,0,4ULL*sec);completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed);ticks=183ULL*sec;
 assert(i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);event("unconfigure_cancels_old_target");
 reset(180);open_status(5);open_status(100);open_status(179);ticks=183ULL*sec;
 assert(charge_session.ready_at==3ULL*sec && i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);
 event("repeated_dtr_cannot_postpone_first_delivery");
 reset(180);queue_and_complete_ready();close_status(4);ticks=1000ULL*sec;
 assert(!i9u_poll_deadline(&charge_session,ticks));open_status(1001);charge_open_ready();tx_space[1]=0;ep1_kick();
 assert(charge_session.had_ready && charge_session.ready_owed && charge_session.ready_at==1001ULL*sec);
 ticks=1181ULL*sec;assert(i9u_poll_deadline(&charge_session,ticks)==I9U_IN_STALL);
 event("readable_then_reopen_has_own_deadline");
 reset(180);bulk_mps=64;charge_control.action=2;charge_control.leased=1;
 tx_written_total=tx_drained_total=tx_completed_total=32;
 const char *prefix="I9LV1 00000000 00000000 00000000 00000000\n";unsigned prefix_length=(unsigned)strlen(prefix);
 ring_push(prefix);charge_open_ready();unsigned target=charge_session.ready_target;
 tx_space[1]=128;fifo_count=0;ep1_kick();unsigned first=in_size[1]&0x7ffffU;
 assert(first==63U && !memcmp(fifo_words,prefix,prefix_length));completed(1);
 assert(!charge_session.had_ready && charge_session.ready_owed && charge_control.leased);
 fifo_count=0;ep1_kick();assert((in_size[1]&0x7ffffU)==target-(32U+63U));completed(1);
 assert(charge_session.had_ready && !charge_session.ready_owed && charge_control.leased);
 event("fs_ready_short_chunks_preserve_leased_prefix");
 reset(180);charge_control.action=2;charge_control.leased=1;
 tx_written_total=tx_drained_total=tx_completed_total=0xffffffe0U;
 charge_open_ready();assert(charge_session.ready_target==15U);tx_space[1]=128;ep1_kick();completed(1);
 assert(charge_session.had_ready && tx_completed_total==15U);event("ready_byte_target_wraps_safely");
 const unsigned errors[]={2,4,8,3,5,9};
 for(unsigned n=0;n<6;n++){
  reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();completed(errors[n]);
  assert(charge_session.fault==I9U_IO && !charge_session.had_ready && charge_session.ready_owed && !charge_action_ready);
  char name[64];snprintf(name,sizeof(name),"owned_error_%u_outranks_completion",errors[n]);event(name);
 }
 reset(180);charge_open_ready();tx_space[1]=128;ep1_kick();completed(16);
 assert(ep1_busy && !charge_session.had_ready);event("fifo_knock_is_not_completion");
 reset(0);charge_open_ready();ep1_kick();ticks=1000ULL*sec;
 assert(charge_session.ready_owed && !i9u_poll_deadline(&charge_session,ticks) && !usbcdc4210_charge_take_recovery());
 event("normal_zero_has_no_added_reset");
 reset(180);charge_session.open_epoch=0xffffffffU;open_status(4);assert(charge_session.open_epoch==1U);
 queue_and_complete_ready();assert(charge_session.had_ready);event("opener_epoch_skips_zero_on_wrap");
 reset(180);queue_and_complete_ready();char wire[96],reply[48];
 snprintf(wire,sizeof(wire),"I9CHC2 00000001 %s %s download\n",I9100_CONTROL_TAG,I9100_CHARGER_TAG);
 unsigned accepted=0;for(unsigned n=0;wire[n];n++)accepted+=(unsigned)i9100_chg_parse(&charge_control,wire[n],I9100_CONTROL_TAG,I9100_CHARGER_TAG);
 assert(accepted==1U && charge_control.action==2U);
 i9100_chg_reply(reply,charge_control.last,charge_control.action,1);ring_push(reply);charge_control.reply_target=tx_written_total;
 ep1_kick();completed(16);assert(!charge_action_ready);completed(1);assert(charge_action_ready);
 assert(usbcdc4210_charge_take_action()==2U && !usbcdc4210_charge_take_action());
 assert(!usbcdc4210_charge_take_recovery() && !usbcdc4210_charge_release_action(1U) && charge_control.leased);
 assert(usbcdc4210_charge_release_action(2U));
 accepted=0;for(unsigned n=0;wire[n];n++)accepted+=(unsigned)i9100_chg_parse(&charge_control,wire[n],I9100_CONTROL_TAG,I9100_CHARGER_TAG);
 assert(!accepted && !charge_control.action);event("command_ack_lease_and_nonce_still_once");
 reset(180);charge_open_ready();charge_session.ready_pending=0;
 i9u_ready_completed(&charge_session,46U);assert(!charge_session.had_ready && charge_session.ready_owed);
 event("completion_before_byte_target_is_rejected");
 reset(180);queue_and_complete_ready();open_status(5);ticks=4ULL*sec;
 assert(i9u_poll_deadline(&charge_session,ticks)==I9U_CLOCK);event("new_open_clock_reversal_faults");
}
#endif
int main(void){base_cases();
#ifdef EXPECT_FIRST_READY_FIX
 fixed_cases();
#endif
 return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-root', type=Path, help='Read-only frozen sources from a prior audit')
    args = parser.parse_args()
    out = ROOT / '_relay/display' / ('charge-first-ready-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f-') + uuid.uuid4().hex[:8])
    out.mkdir()
    report = dict(created=datetime.now(timezone.utc).isoformat(), hardware_tested=False, device_actions=0,
                  commands=[], variants={}, sources={name: sha(REPO / name) for name in (HEADER, CONTROL, DRIVER)},
                  checker_sha256=sha(Path(__file__).resolve()))
    inputs = [('current', REPO)]
    if args.baseline_root:
        baseline = args.baseline_root.resolve()
        assert baseline.is_relative_to(ROOT / '_relay') and baseline.is_dir()
        record = json.loads((baseline.parent / 'audit.json').read_text())
        assert record['result'] == 'AUDIT_WITNESSES_CONFIRMED'
        for name in (HEADER, CONTROL, DRIVER):
            assert sha(baseline / name) == record['source_before'][name], name
        report['baseline_audit_sha256'] = sha(baseline.parent / 'audit.json')
        inputs.insert(0, ('baseline', baseline))
    try:
        for variant, source in inputs:
            folder = out / variant
            folder.mkdir()
            for name in (HEADER, CONTROL): shutil.copyfile(source / name, folder / Path(name).name)
            driver = (source / DRIVER).read_text()
            bodies = [actual_function(driver, signature) for signature in SIGNATURES]
            code = folder / 'actual.c'
            code.write_text(PREFIX + '\n'.join(bodies) + CASES)
            commands = [['clang', '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
                         '-fno-pie', '-no-pie', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                         *(['-DEXPECT_FIRST_READY_FIX=1'] if variant == 'current' else []),
                         '-I' + str(folder), str(code), '-o', str(folder / 'actual')], [str(folder / 'actual')]]
            for number, command in enumerate(commands):
                log = folder / ('command-' + str(number) + '.log')
                with log.open('xb') as stream:
                    child = subprocess.run(command, cwd=folder, stdin=subprocess.DEVNULL,
                                           stdout=stream, stderr=subprocess.STDOUT, check=False)
                report['commands'].append(dict(variant=variant, argv=command, exit_code=child.returncode,
                                               stdout=str(log), stdout_sha256=sha(log)))
                if child.returncode: raise RuntimeError('Check failed; inspect ' + str(log))
            cases = [json.loads(line) for line in (folder / 'command-1.log').read_text().splitlines()]
            names = [row['case'] for row in cases]
            assert len(names) == len(set(names)) and len(cases) >= (28 if variant == 'current' else 2)
            report['variants'][variant] = dict(cases=cases, code_sha256=sha(code), binary_sha256=sha(folder / 'actual'),
                source_sha256={name: sha(source / name) for name in (HEADER, CONTROL, DRIVER)},
                function_sha256={signature: hashlib.sha256(body.encode()).hexdigest() for signature, body in zip(SIGNATURES, bodies)})
        assert report['sources'] == {name: sha(REPO / name) for name in (HEADER, CONTROL, DRIVER)}
        report.update(result='PASS_SOURCE_FIRST_READY', limit='Actual queue/kick/owned XFRC/action lease C with modeled MMIO and ticks; no proof of USB wire, host IRB, real clock, charging or Download recovery')
    except Exception:
        import traceback
        report.update(result='FAIL', failure=traceback.format_exc())
    with (out / 'result.json').open('x', encoding='utf8') as saved:
        json.dump(report, saved, indent=2)
        saved.write('\n')
    print(json.dumps(dict(result=report['result'], evidence=str(out / 'result.json'),
                          cases={key: len(value['cases']) for key, value in report['variants'].items()}, device_actions=0)), flush=True)
    return 0 if report['result'] == 'PASS_SOURCE_FIRST_READY' else 1


if __name__ == '__main__':
    raise SystemExit(main())
