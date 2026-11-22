#!/usr/bin/env python3
"""Exercise the production wake command with modeled device observations."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('wake_ui', Path(__file__).with_name('ui-session.py'))
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)


class WakeSwipeTests(unittest.TestCase):
    task = dict(id='0000', action='wake-swipe', xy=[95, 730, 350, 730], ms=600)
    blank = dict(blanked=1, display_result=0, display_sequence=5, gs=10)
    lit = dict(blanked=0, display_result=0, display_sequence=6, gs=12)

    def run_wake(self, states, expected_actions, error=None):
        with patch.object(ui, 'wake_status', side_effect=states), patch.object(ui, 'input_task') as input_task:
            if error:
                with self.assertRaisesRegex(ValueError, error):
                    ui.wake_swipe(None, None, None, self.task, Mock())
            else:
                result = ui.wake_swipe(None, None, None, self.task, Mock())
                self.assertEqual(result['after'], states[-1])
            self.assertEqual([call.args[-1]['action'] for call in input_task.call_args_list], expected_actions)
            if 'swipe' in expected_actions:
                self.assertEqual(input_task.call_args.args[-1],
                                 dict(action='swipe', xy=self.task['xy'], ms=self.task['ms']))

    def test_continues_after_confirmed_wake(self):
        ui.validate(self.task)
        self.run_wake([self.blank, self.lit, dict(self.lit, gs=33)], ['power', 'swipe'])

    def test_already_awake_sends_no_power(self):
        self.run_wake([self.lit], [], 'requires a blank display')

    def test_refuses_swipe_when_power_did_not_wake(self):
        self.run_wake([self.blank, self.blank], ['power'], 'wake was not observed')

    def test_reports_swipe_lost_to_blanking(self):
        self.run_wake([self.blank, self.lit, dict(self.blank, display_sequence=7, gs=12)],
                      ['power', 'swipe'], 'did not handle the swipe while awake')


if __name__ == '__main__':
    unittest.main()
