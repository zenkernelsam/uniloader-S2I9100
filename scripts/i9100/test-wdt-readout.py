#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import struct
import unittest
spec=importlib.util.spec_from_file_location('wdt_readout',Path(__file__).with_name('inspect-wdt-reset.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class ResetMarkers(unittest.TestCase):
    def record(self,valid,inform6,inform7):
        return struct.pack('<16I',0x42503949,1,64,valid,inform6,inform7,*([0]*10))
    def test_success_marker_is_not_physical_proof(self):
        row=module.previous(self.record(1,0x77660d71,0x57445400))
        self.assertEqual(row['route'],'watchdog-armed-qualified');self.assertFalse(row['hardware_reset_verified'])
    def test_fallbacks_do_not_count_as_watchdog_reset(self):
        for reason in (0x57445481,0x57445482,0x57445483):
            row=module.previous(self.record(1,0x77660d73,reason))
            self.assertEqual(row['route'],'software-fallback-after-arm')
            self.assertFalse(row['hardware_reset_verified'])
        self.assertEqual(module.previous(self.record(1,0x77660d72,0x57445406))['route'],'software-fallback-arm-rejected')
    def test_missing_pmu_and_wrong_reason(self):
        for valid,reason in ((0,0x57445400),(2,0x57445400),(1,0x57445401)):
            self.assertEqual(module.previous(self.record(valid,0x77660d71,reason))['route'],'unrelated-or-unavailable')
    def test_truncated_and_invalid_publication(self):
        for raw in (b'\0'*64,b'\0'*63,self.record(8,0x77660d71,0x57445400)):
            with self.assertRaises(ValueError):module.previous(raw)
    def test_preflight_and_stale_result(self):
        row=module.current(struct.pack('<8I',1,1,1,0,0,0,0,0));self.assertEqual(row['attempted'],0)
        with self.assertRaises(ValueError):module.current(struct.pack('<8I',1,1,1,0,0,6400,6399,1))
if __name__=='__main__':unittest.main()
