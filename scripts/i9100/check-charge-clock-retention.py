#!/usr/bin/env python3
"""Actual loader retention and kernel boot-copy with bounded host read tests."""
import os,sys
if os.environ.get('I9100_CPU_CAPPED')!='1':
    os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',sys.executable,'-B',__file__],dict(os.environ,I9100_CPU_CAPPED='1'))
from datetime import datetime,timezone
import hashlib,importlib.util,json,struct,subprocess,uuid
from pathlib import Path
REPO=Path(__file__).resolve().parents[2];ROOT=REPO.parent
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
EXTRA=r'''
#include "xnu-S2I9100/pexpert/arm/i9100_previous_charge_clock.h"
static unsigned retention_cases;
static void retention_event(const char *name){printf("{\"retention_case\":\"%s\"}\n",name);retention_cases++;}
static struct I9100ChargeClockRecord record_for(unsigned pair,uint32_t sequence){
 struct I9100ChargeClockRecord r={0};r.magic=I9CR_MAGIC;r.version=1;r.bytes=128;
 r.flags=I9CR_SOURCE|(pair<<I9CR_SLOT_SHIFT);r.sequence=sequence;r.fault=4;
 memcpy(r.kernel_tag,I9100_CONTROL_TAG,16);memcpy(r.charger_tag,I9100_CHARGER_TAG,16);
 r.revision=14;r.boot_mode=1;r.checksum=i9cr_checksum(&r);return r;
}
static struct I9100ChargeClockRecord outcome_for(struct I9100ChargeClockRecord r,unsigned result){
 uint32_t checksum=r.checksum;r.flags|=I9CR_OUTCOME;r.stop_attempted=1;r.stop_result=result;
 r.stop_uncertain=result==2U;r.fault_checksum=checksum;r.checksum=i9cr_checksum(&r);return r;
}
static void snapshot_file(const char *name){
 uint32_t copy[I9100_PREVIOUS_CHARGE_CLOCK_WORDS];uint32_t previous[1024];memcpy(previous,retained_page,sizeof(previous));
 i9100_previous_charge_clock_capture(copy,retained_page);assert(copy[0]==1U && copy[1]==1U && copy[2]==1U);
 assert(!memcmp(previous,retained_page,sizeof(previous)));
 FILE *f=fopen(name,"wb");assert(f && fwrite(copy,1,sizeof(copy),f)==sizeof(copy));fclose(f);
}
static void retention_tests(void){
 struct I9100ChargeClockRecord fault,outcome;unsigned slot;uint32_t sequence,copy[I9100_PREVIOUS_CHARGE_CLOCK_WORDS],saved[1024];
 /* The final original clock scenario fails after confirmed OFF; exercise
  * its actual published producer bytes, not a manually forged boolean. */
 assert(i9cr_load(retained_page,0,0,&fault) && i9cr_load(retained_page,0,1,&outcome));
 assert(i9cr_paired(&fault,&outcome) && outcome.stop_result==1U);snapshot_file("known-off-copy.bin");retention_event("actual_handoff_confirmed_off_retained");
 reset();mode=FROZEN;assert(!lpm_power_delay_checked(&i9100_lpm_hw,5));
 assert(i9cr_load(retained_page,0,0,&fault) && !i9cr_load(retained_page,0,1,&outcome));
 assert(fault.fault==4U && fault.delay_us==5U && !fault.stop_attempted && !fault.stop_result);
 assert(fault.flags&I9CR_SOURCE && !memcmp(fault.kernel_tag,I9100_CONTROL_TAG,16));retention_event("failure_published_before_stop");
 uint32_t first=fault.checksum;assert(!lpm_power_delay_checked(&i9100_lpm_hw,0));
 assert(i9cr_load(retained_page,0,0,&fault) && fault.checksum==first);retention_event("cleanup_does_not_replace_first_fault");
 reset();prime();for(unsigned n=0;n<1024;n++)if(n<I9CR_OFFSET/4U || n>=(I9CR_OFFSET+I9CR_PAIRS*I9CR_STRIDE)/4U)retained_page[n]=0xa5a5a5a5U;
 force_bus=1;mode=FROZEN;i9100_lpm_boot_next=0;i9100_boot_charge_service();
 assert(i9cr_load(retained_page,0,0,&fault) && i9cr_load(retained_page,0,1,&outcome) && i9cr_paired(&fault,&outcome) && outcome.stop_result==2U);
 for(unsigned n=0;n<1024;n++)if(n<I9CR_OFFSET/4U || n>=(I9CR_OFFSET+I9CR_PAIRS*I9CR_STRIDE)/4U)assert(retained_page[n]==0xa5a5a5a5U);
 snapshot_file("unknown-stop-copy.bin");retention_event("actual_unknown_stop_paired_without_panic_epoch_usb_writes");
 memcpy(saved,retained_page,sizeof(saved));i9100_previous_charge_clock_capture(copy,retained_page);
 assert(copy[3]==3U && !memcmp(saved,retained_page,sizeof(saved)));retention_event("kernel_boot_copy_is_passive");
 reset();memcpy(retained_page,saved,sizeof(saved));mode=FROZEN;assert(!lpm_power_delay_checked(&i9100_lpm_hw,5));
 assert(i9cr_load(retained_page,1,0,&outcome) && outcome.sequence==2U);
 assert(i9cr_load(retained_page,0,0,&fault) && fault.sequence==1U);retention_event("warm_runtime_reset_preserves_previous_fault");
 reset();for(unsigned boot=0;boot<6;boot++){
  memcpy(saved,retained_page,sizeof(saved));reset();memcpy(retained_page,saved,sizeof(saved));mode=FROZEN;
  assert(!lpm_power_delay_checked(&i9100_lpm_hw,5));
 }
 unsigned seen=0;for(unsigned n=0;n<4;n++){assert(i9cr_load(retained_page,n,0,&fault));assert(fault.sequence>=3U && fault.sequence<=6U);seen|=1U<<(fault.sequence-3U);}
 assert(seen==15U);retention_event("ring_keeps_latest_four_faults");
 reset();for(unsigned n=0;n<4;n++){fault=record_for(n,0xfffffffcU+n);assert(i9cr_store(retained_page,n,0,&fault));}
 assert(i9cr_select(retained_page,&slot,&sequence) && slot==0U && sequence==1U);
 fault=record_for(slot,sequence);assert(i9cr_store(retained_page,slot,0,&fault));
 assert(i9cr_select(retained_page,&slot,&sequence) && slot==1U && sequence==2U);retention_event("sequence_wrap_evicts_oldest_not_newer_slot");
 reset();fault=record_for(0,1);assert(i9cr_store(retained_page,0,0,&fault));outcome=record_for(1,1);assert(i9cr_store(retained_page,1,0,&outcome));
 memcpy(saved,retained_page,sizeof(saved));assert(!i9cr_select(retained_page,&slot,&sequence) && !memcmp(saved,retained_page,sizeof(saved)));retention_event("duplicate_sequence_is_not_overwritten");
 reset();fault=record_for(0,1);assert(i9cr_store(retained_page,0,0,&fault));outcome=record_for(1,0x80000001U);assert(i9cr_store(retained_page,1,0,&outcome));
 assert(!i9cr_select(retained_page,&slot,&sequence));retention_event("ambiguous_half_range_is_refused");
 reset();fault=record_for(0,1);assert(i9cr_store(retained_page,0,0,&fault));retained_page[i9cr_word_offset(0,0)+20]^=1U;
 assert(!i9cr_load(retained_page,0,0,&fault));i9100_previous_charge_clock_capture(copy,retained_page);assert(!copy[3]);retention_event("bad_checksum_copy_cannot_grant_validity");
 reset();fault=record_for(1,1);assert(!i9cr_store(retained_page,0,0,&fault));retention_event("wrong_physical_slot_store_is_refused");
 fault=record_for(0,1);fault.kernel_tag[0]='z';fault.checksum=i9cr_checksum(&fault);assert(!i9cr_valid(&fault,0));retention_event("qualified_source_requires_complete_hex_tags");
 reset();fault=record_for(0,1);outcome=outcome_for(fault,1);outcome.fault_checksum^=1U;outcome.checksum=i9cr_checksum(&outcome);
 assert(i9cr_valid(&outcome,1) && !i9cr_paired(&fault,&outcome));retention_event("foreign_outcome_reference_is_not_confirmed_off");
 outcome=outcome_for(fault,1);outcome.charger_tag[0]='a';outcome.checksum=i9cr_checksum(&outcome);assert(!i9cr_paired(&fault,&outcome));retention_event("foreign_outcome_source_is_not_paired");
 outcome=outcome_for(fault,1);outcome.clock_reads++;outcome.checksum=i9cr_checksum(&outcome);assert(!i9cr_paired(&fault,&outcome));retention_event("foreign_outcome_context_is_not_paired");
 reset();mode=FROZEN;assert(!lpm_power_delay_checked(&i9100_lpm_hw,5));fault=record_for(0,777U);assert(i9cr_store(retained_page,0,0,&fault));
 i9100_lpm_clock_stop_attempted=1;i9100_lpm_clock_stop_result=1;i9100_lpm_battery.stop_uncertain=0;lpm_clock_retain_stop();
 assert(!i9cr_load(retained_page,0,1,&outcome));retention_event("lost_fault_slot_ownership_prevents_outcome_write");
 fault=record_for(0,1);fault.flags&=~I9CR_SOURCE;memset(fault.kernel_tag,'0',16);memset(fault.charger_tag,'0',16);fault.checksum=i9cr_checksum(&fault);
 assert(i9cr_valid(&fault,0));retention_event("unqualified_tags_remain_explicitly_unknown");
 fault.sequence=0;fault.checksum=i9cr_checksum(&fault);assert(!i9cr_valid(&fault,0));retention_event("unpublished_sequence_zero_is_not_valid");
 i9100_previous_charge_clock_capture(copy,0);assert(copy[0]==1U && copy[1]==1U && !copy[2] && !copy[3]);
 for(unsigned n=4;n<I9100_PREVIOUS_CHARGE_CLOCK_WORDS;n++)assert(!copy[n]);retention_event("missing_mapping_does_not_read_physical_page");
 reset();fault=record_for(0,1);fault.magic=0;fault.checksum=i9cr_checksum(&fault);assert(!i9cr_valid(&fault,0));retention_event("torn_unpublished_magic_is_not_valid");
 printf("RETENTION_SUMMARY cases=%u\n",retention_cases);
}
int main(int argc,char **argv){int result=clock_core_cases(argc,argv);assert(!result);retention_tests();return 0;}
'''
def main():
    core=module('retention_actual_core',REPO/'scripts/i9100/check-charge-clock.py')
    decoder=module('retention_host_decoder',REPO/'scripts/i9100/inspect-charge-clock.py')
    out=ROOT/'_relay/display'/('clock-retention-check-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f-')+uuid.uuid4().hex[:8]);out.mkdir()
    common=REPO/'include/main/i9100-charge-clock-record.h';mirror=ROOT/'xnu-S2I9100/pexpert/arm/i9100_charge_clock_record.h'
    assert common.read_bytes()==mirror.read_bytes()
    bus=(REPO/'board/samsung/charge/i9100_power_bus.c').read_text();start=bus.index('static void rtc_init_reset_state(');at=bus.index('{',start);depth=1;end=at+1
    while depth:depth+=(bus[end]=='{')-(bus[end]=='}');end+=1
    rtc=bus[start:end].replace('rtc_init_reset_state','checked_rtc_initializer',1).replace('transfer(','rtc_transfer_facade(')
    source=core.SOURCE.replace('/* ACTUAL_RTC_INITIALIZER */',rtc).replace('int main(int argc,char **argv)','static int clock_core_cases(int argc,char **argv)',1)+EXTRA
    file=out/'actual.c';file.write_text(source)
    tree_module=module('retention_tree',REPO/'scripts/i9100/prepare-payloads.py');tree=out/'tree.bin';tree.write_bytes(tree_module.device_tree())
    inputs=[common,mirror,ROOT/'xnu-S2I9100/pexpert/arm/i9100_previous_charge_clock.h',REPO/'board/samsung/i9100-lpm.h',REPO/'scripts/i9100/inspect-charge-clock.py',REPO/'scripts/i9100/ui-session.py']
    before={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    report=dict(created=datetime.now(timezone.utc).isoformat(),device_actions=0,hardware_tested=False,sources=before,commands=[])
    try:
        for index,args in enumerate((['clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-pointer-to-int-cast','-fno-pie','-no-pie','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(ROOT),'-I'+str(REPO),'-I'+str(REPO/'include'),str(file),'-o',str(out/'actual')],[str(out/'actual'),str(tree)])):
            log=out/f'command-{index}.log'
            with log.open('xb')as stream:r=subprocess.run(args,cwd=out,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,check=False)
            report['commands'].append(dict(argv=args,exit_code=r.returncode,log=str(log),log_sha256=hashlib.sha256(log.read_bytes()).hexdigest()))
            if r.returncode:raise RuntimeError('Inspect '+str(log))
        report['c_cases']=[json.loads(line) for line in (out/'command-1.log').read_text().splitlines() if line.startswith('{')]
        assert len([x for x in report['c_cases']if 'case'in x])==28 and len([x for x in report['c_cases']if 'retention_case'in x])==21
        expected=('0123456789abcdef','fedcba9876543210');raw=(out/'unknown-stop-copy.bin').read_bytes()
        decoded=decoder.decode_copy(raw,expected);assert decoded['available'] and decoded['stable_mask']==3 and decoded['records'][0]['paired_outcome'] and decoded['records'][0]['stop_result']=='unknown-stop'
        known=decoder.decode_copy((out/'known-off-copy.bin').read_bytes(),expected);assert known['records'][0]['stop_result']=='confirmed-off'
        mismatched=decoder.decode_copy(raw,('1111111111111111','2222222222222222'));assert not mismatched['records'][0]['fault']['source_matches']
        untrusted=bytearray(raw);struct.pack_into('<I',untrusted,12,0);assert not decoder.decode_copy(untrusted)['records'][0]['fault']['valid']
        outcome=bytearray(raw);words=list(struct.unpack('<32I',outcome[144:272]));words[30]^=1;words[31]=decoder.fnv(struct.pack('<32I',*words)[:-4]);outcome[144:272]=struct.pack('<32I',*words)
        assert decoder.decode_copy(outcome)['records'][0]['stop_result']=='not-paired'
        for broken in (raw[:-1],raw+b'\0',struct.pack('<4I',1,1,0,0)+raw[16:]):
            try:decoder.decode_copy(broken)
            except ValueError:pass
            else:raise AssertionError('Malformed copy accepted')
        class Symbols:
            tag='0123456789abcdef'
            def __init__(self,available):self.values={'_i9100_previous_charge_clock_diag':0x81000000} if available else {}
            def __getitem__(self,key):return self.values[key]
        class Kernel:
            def __init__(self,data):self.data=data;self.reads=[]
            def read(self,address,size):assert address==0x81000000 and size==1040;self.reads.append((address,size));return self.data
        k=Kernel(raw);assert decoder.capture(k,Symbols(True),out/'capture',expected)['available'] and len(k.reads)==1
        old=Kernel(raw);assert not decoder.capture(old,Symbols(False),out/'legacy')['available'] and not old.reads
        partial=Kernel(raw[:-1])
        try:decoder.capture(partial,Symbols(True),out/'partial')
        except ValueError:pass
        else:raise AssertionError('Partial capture accepted')
        assert len(partial.reads)==1 and (out/'partial/boot-copy.bin').read_bytes()==raw[:-1]
        owner=module('retention_ui_owner',REPO/'scripts/i9100/ui-session.py')
        assert owner.validate(dict(id='0000',action='charge-clock',frame=False))['action']=='charge-clock'
        try:owner.validate(dict(id='0000',action='charge-clock',source_package='arbitrary-path'))
        except ValueError:pass
        else:raise AssertionError('Unapproved task field accepted')
        assert before=={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
        report.update(result='PASS_RETENTION_AND_READONLY_CAPTURE',host_checks=12,
            limit='Actual loader publish/ring/stop and actual kernel capture C; modeled warm RAM/IO. Host reads only the fixed boot-copy export. No actual reset retention, clock, charge, USB, WDT or current-source/boot attribution proof.')
    except Exception:
        import traceback
        report.update(result='FAIL',failure=traceback.format_exc())
    with(out/'result.json').open('x')as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(result=report['result'],evidence=str(out/'result.json'),c_cases=len(report.get('c_cases',[])),device_actions=0)),flush=True)
    return 0 if report['result']=='PASS_RETENTION_AND_READONLY_CAPTURE' else 1
if __name__=='__main__':raise SystemExit(main())
