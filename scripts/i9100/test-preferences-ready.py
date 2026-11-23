#!/usr/bin/env python3
"""Offline refusal tests for real Settings input readiness; no device imports open ports."""
import copy, importlib.util, subprocess, sys, unittest, uuid
from pathlib import Path
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('preferences_gate',HERE/'inspect-preferences-controller.py')
p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)

READY=dict(pid=42,ivars={'_delegate':4096},flags=dict(calledNonSuspendedLaunchDelegate=1,
    systemIsAnimatingApplicationLifecycleEvent=0,isSuspended=0,isSuspendedUnderLock=0,blockInteractionEvents=0))

class GateTests(unittest.TestCase):
    def exercise(self, snapshots, delay=0):
        clock=[100.]; events=[]; calls=[]
        def capture(*args,**kwargs):
            calls.append(1); clock[0]+=delay
            item=snapshots[min(len(calls)-1,len(snapshots)-1)]
            if isinstance(item,BaseException):raise item
            return copy.deepcopy(item)
        def sleep(seconds):clock[0]+=seconds
        # Preserve evidence in loader out; never delete temporary directories.
        target=HERE.parents[1]/'out'/'preferences-gate-tests'/uuid.uuid4().hex
        target.mkdir(parents=True)
        self.events,self.calls,self.clock=events,calls,clock
        def record(phase,**kw):events.append(dict(phase=phase,**kw))
        with patch.object(p.app,'capture',capture), patch.object(p.time,'monotonic',lambda:clock[0]), patch.object(p.time,'sleep',sleep):
            return p.wait_application_ready(None,None,None,None,target,record)

    def test_cold_and_animating_application_does_not_admit_row(self):
        cold=copy.deepcopy(READY);cold['ivars']['_delegate']=0
        busy=copy.deepcopy(READY);busy['flags']['systemIsAnimatingApplicationLifecycleEvent']=1
        result=self.exercise([cold,busy,READY])
        self.assertEqual(result['pid'],42)
        self.assertEqual([x['ready'] for x in self.events],[False,False,True])
        self.assertEqual(len(self.calls),3)

    def test_each_unready_state_refuses_until_a_new_successful_observation(self):
        cases=[('calledNonSuspendedLaunchDelegate',0),('systemIsAnimatingApplicationLifecycleEvent',1),
               ('isSuspended',1),('isSuspendedUnderLock',1),('blockInteractionEvents',1)]
        for name,value in cases:
            with self.subTest(flag=name):
                bad=copy.deepcopy(READY);bad['flags'][name]=value
                self.exercise([bad,READY]);self.assertEqual([x['ready'] for x in self.events],[False,True])

    def test_completed_absence_is_readiness_but_protocol_failure_is_terminal(self):
        self.exercise([ValueError('UIApplication absent'),READY])
        self.assertEqual([x['ready'] for x in self.events],[False,True])
        with self.assertRaises(p.b.f.ProtocolError):self.exercise([p.b.f.ProtocolError('ERR panic-readonly')])
        self.assertEqual(len(self.calls),1);self.assertEqual(self.events,[])

    def test_unexpected_metadata_failure_is_not_retried(self):
        with self.assertRaisesRegex(ValueError,'Metadata changed'):self.exercise([ValueError('Metadata changed')])
        self.assertEqual(len(self.calls),1)

    def test_success_after_deadline_still_refuses_row(self):
        with self.assertRaisesRegex(ValueError,'deadline expired'):self.exercise([READY],delay=61)
        self.assertEqual(len(self.calls),1);self.assertEqual(self.events,[])

    def test_probe_limit_ends_missing_delegate(self):
        cold=copy.deepcopy(READY);cold['ivars']['_delegate']=0
        with self.assertRaises(TimeoutError):self.exercise([cold])
        self.assertEqual(len(self.calls),16)
        self.assertTrue(all(not e['ready'] for e in self.events))

    def test_unknown_starting_page_refuses_before_loading_kernel_or_device(self):
        result=subprocess.run([sys.executable,'-B',str(HERE/'inspect-preferences-controller.py'),
            '--kernel','absent-kernel','--output','absent-output','--open-settings'],
            capture_output=True,text=True)
        self.assertEqual(result.returncode,2)
        self.assertIn('Verify current page',result.stderr)
        self.assertNotIn('OPEN_OK',result.stdout)

    def test_conflicting_routes_refuse_before_device_access(self):
        result=subprocess.run([sys.executable,'-B',str(HERE/'inspect-preferences-controller.py'),
            '--kernel','absent-kernel','--output','absent-output','--open-settings',
            '--from-home','--home-first'],capture_output=True,text=True)
        self.assertEqual(result.returncode,2)
        self.assertIn('not allowed with argument',result.stderr)
        self.assertNotIn('OPEN_OK',result.stdout)

if __name__=='__main__':unittest.main()

