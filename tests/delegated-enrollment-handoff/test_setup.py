"""Read-only simulation tests for safety preflights. No Docker daemon is contacted."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location('handoff_setup', Path(__file__).with_name('setup.py'))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class FreshSetupSafety(unittest.TestCase):
    def test_stopped_container_blocks_reuse(self):
        with patch.object(setup.subprocess, 'check_output', return_value='stopped-id\n') as command:
            with self.assertRaisesRegex(ValueError, 'already has'):
                setup.refuse_existing_project('uat-review', 19070)
            self.assertIn('--all', command.call_args.args[0])

    def test_network_or_volume_without_containers_blocks_reuse(self):
        for output in (['', 'network-id\n'], ['', '', 'volume-id\n']):
            with self.subTest(output=output), patch.object(setup.subprocess, 'check_output', side_effect=output):
                with self.assertRaisesRegex(ValueError, 'already has'):
                    setup.refuse_existing_project('uat-review', 19070)

    def test_unlabelled_name_collision_blocks_reuse(self):
        with patch.object(setup.subprocess, 'check_output', side_effect=['', '', '', 'uat-review-server-1\n']):
            with self.assertRaisesRegex(ValueError, 'name would collide'):
                setup.refuse_existing_project('uat-review', 19070)

    def test_listening_port_blocks_setup(self):
        with patch.object(setup.subprocess, 'check_output', return_value=''), patch.object(setup.socket, 'socket') as factory:
            factory.return_value.__enter__.return_value.connect_ex.return_value = 0
            with self.assertRaisesRegex(ValueError, 'already accepting'):
                setup.refuse_existing_project('uat-review', 19070)

    def test_clean_project_uses_only_read_operations(self):
        with patch.object(setup.subprocess, 'check_output', return_value='') as command, patch.object(setup.socket, 'socket') as factory:
            factory.return_value.__enter__.return_value.connect_ex.return_value = 111
            setup.refuse_existing_project('uat-review', 19070)
            self.assertEqual(command.call_count, 6)
            for invocation in command.call_args_list:
                self.assertEqual(invocation.args[0][2], 'ls')
            factory.return_value.__enter__.return_value.connect_ex.assert_called_once_with(('127.0.0.1', 19070))


class LicenseSafety(unittest.TestCase):
    def test_install_script_has_valid_syntax_without_executing_it(self):
        spec = importlib.util.spec_from_file_location('handoff_license_syntax', Path(__file__).with_name('license.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        compile(module.installation_code('synthetic-test-value'), '<license-install>', 'exec')

    def test_changed_target_stops_before_reading_license(self):
        spec = importlib.util.spec_from_file_location('handoff_license', Path(__file__).with_name('license.py'))
        license_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(license_module)
        result = MagicMock(returncode=1)
        with patch('sys.argv', ['license.py', '--file', '/private/example-license']), patch.object(Path, 'read_text', return_value='{"server":"example"}') as read, patch.object(license_module.subprocess, 'run', return_value=result) as run:
            with self.assertRaisesRegex(SystemExit, 'no license file was read'):
                license_module.main()
            self.assertEqual(read.call_count, 1)  # Only the non-secret target config.
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][0], 'node')


if __name__ == '__main__':
    unittest.main()
