#!/usr/bin/env python3
"""Existing reader remains serviced during telemetry gaps; errors stop it."""
import importlib.util
import io
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('observe_boot',Path(__file__).with_name('capture-boot-snapshot.py'))
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
class Clock:
    now=0
    def __call__(self):return self.now
class Transport:
    def __init__(self,clock,error=None):self.clock=clock;self.error=error;self.reads=0;self.writes=0
    def read(self):
        self.reads+=1;self.clock.now+=.25
        if self.error:raise self.error
        return b'console log\n'
    def write(self,data):self.writes+=1;raise AssertionError('No writes during observation')
class Tests(unittest.TestCase):
    def make(self,error=None):
        clock=Clock();transport=Transport(clock,error);capture=io.BytesIO()
        session=b.SnapshotSession(transport,'1234567890abcdef',lambda *a,**k:None,capture,
                                  clock=clock,sleep=lambda _:None,budget_seconds=120)
        return session,transport,capture
    def test_drain_gap_preserves_bytes_no_commands(self):
        session,transport,capture=self.make()
        session.observe_for(45)
        self.assertEqual(transport.reads,180)
        self.assertEqual(capture.getvalue(),b'console log\n'*180)
        self.assertEqual((transport.writes,session.command_count),(0,0))
    def test_read_error_propagates_once(self):
        error=OSError(995,'Aborted');session,transport,capture=self.make(error)
        with self.assertRaises(OSError) as result:session.observe_for(45)
        self.assertIs(result.exception,error)
        self.assertEqual(transport.reads,1);self.assertEqual(transport.writes,0)
    def test_gap_admission_before_read(self):
        for seconds in (-1,61,'45'):
            session,transport,capture=self.make()
            with self.assertRaises(ValueError):session.observe_for(seconds)
            self.assertEqual(transport.reads,0)
        session,transport,capture=self.make();session.deadline=40
        with self.assertRaises(TimeoutError):session.observe_for(45)
        self.assertEqual(transport.reads,0)
if __name__=='__main__':unittest.main()
