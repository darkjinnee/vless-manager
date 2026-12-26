import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import manager as m

URL = ('vless://00000000-0000-4000-8000-000000000001@edge.example:443'
       '?security=tls&type=ws&path=%2Fa&fp=firefox&alpn=http%2F1.1')
SERVICE = 'service/example'
CONTAINER = 'container/standalone'
MAC = '02:00:00:00:00:01'
IP = '172.18.0.9'
GATEWAY = '172.18.0.1'
BRIDGE = 'br-test'


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.rows = {
            SERVICE: [[IP, MAC]],
            CONTAINER: [['172.18.0.18', '02:00:00:00:00:02']],
        }
        self.cfg = dict(assignments={SERVICE: 'a'}, profiles={'a': m.parse(URL)},
                        bypass=['local.example'])

    def test_inventory(self):
        results = [
            'a b',
            '123 /example.1.test "example"',
            '[{"prefsrc":"172.18.0.9","gateway":"172.18.0.1","dev":"eth1"}]',
            '[{"address":"02:00:00:00:00:01"}]',
            '124 /standalone ""',
            '[{"prefsrc":"172.18.0.18","gateway":"172.18.0.1","dev":"eth1"}]',
            '[{"address":"02:00:00:00:00:02"}]',
        ]
        with patch.object(m, 'run', side_effect=results):
            self.assertEqual(m.discover(GATEWAY), self.rows)

    def test_disable_only_selected_service(self):
        self.cfg['assignments'][CONTAINER] = 'a'
        self.rows[SERVICE].append(['172.18.0.20', '02:00:00:00:00:03'])
        with (
            patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
            patch.object(m, 'discover', return_value=self.rows),
            patch('builtins.print'),
            patch('builtins.input', side_effect=['2', '0']),
        ):
            m.assign(self.cfg)
        self.assertEqual(self.cfg['assignments'], {CONTAINER: 'a'})
        self.assertIn('a', self.cfg['profiles'])
        rules = m.nft(m.snapshot(self.cfg, self.rows), BRIDGE)
        self.assertNotIn(IP, rules)
        self.assertNotIn('172.18.0.20', rules)
        self.assertIn('172.18.0.18', rules)

    def test_last_assignment_requires_confirmation_before_stop(self):
        previous = m.snapshot(self.cfg, self.rows)
        self.cfg['assignments'].clear()
        with (
            patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
            patch.object(m, 'discover', return_value=self.rows),
            patch.object(m, 'active', return_value=True),
            patch.object(m, 'table_exists', return_value=True),
            patch.object(m, 'load', side_effect=[previous, previous, self.cfg]),
            patch.object(m, 'confirm', side_effect=[False, True]),
            patch.object(m, 'stop') as stop,
            patch('builtins.print'),
        ):
            m.apply(self.cfg, start=False)
            stop.assert_not_called()
            m.apply(self.cfg, start=False)
            stop.assert_called_once_with()

    def test_display_distinguishes_pending_changes(self):
        previous = m.snapshot(self.cfg, self.rows)
        self.cfg['assignments'].clear()
        with patch('builtins.print') as output:
            m.display(self.cfg, self.rows, previous)
        line = next(c.args[0] for c in output.call_args_list if SERVICE in c.args[0])
        self.assertEqual(line.split()[2:4], ['DIRECT', 'a'])

    def test_scope(self):
        rules = m.nft(m.snapshot(self.cfg, self.rows), BRIDGE)
        self.assertIn(f'ip saddr {IP} ether saddr {MAC}', rules)
        self.assertNotIn('172.18.0.18', rules)
        self.assertIn('ct direction reply return', rules)
        self.assertIn('tcp dport 53 return', rules)
        self.assertNotIn('flush', rules)
        self.assertNotIn('output', rules)
        self.assertIn(BRIDGE, rules)
        self.assertIn(f'meta l4proto tcp counter redirect to :{m.PORT}', rules)
        self.assertNotIn('redirect to', m.nft({}, BRIDGE))
        self.assertNotIn('tproxy', rules)

    def test_alternate_network(self):
        results = [
            '[{"Driver":"bridge","IPAM":{"Config":[{"Gateway":"fd00::1"},{"Gateway":"10.90.3.1"}]}}]',
            '[{"ifname":"br-other","addr_info":[{"local":"10.90.3.1"}]}]',
        ]
        with patch.object(m, 'run', side_effect=results):
            gateway, bridge = m.network()
        self.assertEqual((gateway, bridge), ('10.90.3.1', 'br-other'))
        inbound = m.generate(self.cfg, {}, gateway)['inbounds'][0]
        self.assertEqual(inbound['type'], 'redirect')
        self.assertEqual(inbound['listen'], gateway)

    def test_multiple_profiles(self):
        self.cfg['assignments'][CONTAINER] = 'b'
        self.cfg['profiles']['b'] = m.parse(URL.replace('edge.example', 'other.example'))
        self.rows[SERVICE].append(['172.18.0.20', '02:00:00:00:00:03'])
        mapping = m.snapshot(self.cfg, self.rows)
        rules = m.generate(self.cfg, mapping, GATEWAY)['route']['rules']
        self.assertEqual([r.get('outbound') for r in rules], [None, 'direct', 'vpn-a', 'vpn-b'])
        self.assertEqual(rules[2]['source_ip_cidr'], [IP + '/32', '172.18.0.20/32'])
        self.assertEqual(rules[3]['source_ip_cidr'], ['172.18.0.18/32'])

    def test_only_active_profiles_and_required_rules(self):
        self.cfg['bypass'] = []
        self.cfg['profiles']['unused'] = m.parse(URL)
        mapping = m.snapshot(self.cfg, self.rows)
        config = m.generate(self.cfg, mapping, GATEWAY)
        self.assertEqual([o['tag'] for o in config['outbounds']], ['direct', 'vpn-a'])
        self.assertEqual([r['action'] for r in config['route']['rules']], ['route'])

    def test_replacement(self):
        self.rows[SERVICE] = [['172.18.0.24', MAC]]
        rules = m.nft(m.snapshot(self.cfg, self.rows), BRIDGE)
        self.assertNotIn(IP, rules)
        self.assertIn('172.18.0.24', rules)

    def test_inputs(self):
        self.assertEqual(m.parse(URL)['transport']['path'], '/a')
        self.assertEqual(m.hosts('Foo.example,foo.example'), ['foo.example'])
        with self.assertRaises(ValueError):
            m.parse(URL.replace('tls', 'reality'))
        with self.assertRaises(ValueError):
            m.hosts('https://foo.example')

    def test_post_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, 'LIVE', Path(tmp)):
            mapping = m.snapshot(self.cfg, self.rows)
            m.save(m.LIVE / 'network.json', [GATEWAY, BRIDGE])
            m.save(m.LIVE / 'mapping.json', mapping)
            m.save(m.LIVE / 'sing-box.json', m.generate(self.cfg, mapping, GATEWAY))
            read = m.load
            with (
                patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
                patch.object(m, 'discover', return_value=self.rows),
                patch.object(m, 'load', side_effect=lambda path=None: read(path) if path else self.cfg),
                patch.object(m, 'run', return_value=f'{GATEWAY}:{m.PORT}') as run,
            ):
                m.post()
                run.assert_called_with('nft', '-f', '-', data=m.nft(mapping, BRIDGE))
                self.assertEqual(run.call_count, 2)
            with patch.object(m, 'run', return_value=f'table ip {m.TABLE}') as run:
                m.cleanup()
                run.assert_called_with('nft', 'delete', 'table', 'ip', m.TABLE)
                self.assertEqual(run.call_count, 2)
                run.reset_mock()
                m.cleanup()
                run.assert_not_called()

    def test_start_race(self):
        with (
            patch.object(m, 'load', side_effect=[self.cfg, [GATEWAY, BRIDGE], {}]),
            patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
            patch.object(m, 'discover', return_value=self.rows),
            patch.object(m, 'run', return_value=f'{GATEWAY}:{m.PORT}') as run,
        ):
            with self.assertRaisesRegex(ValueError, 'changed during startup'):
                m.post()
            self.assertEqual(run.call_count, 1)


class BootTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {'assignments': {'service/test': 'profile'}}
        self.rows = {'service/test': [['10.0.0.2', '02:00:00:00:00:01']]}
        for obj, attr, result in [
            (m, 'network', ('10.0.0.1', 'bridge')),
            (m.time, 'sleep', None),
        ]:
            mock = patch.object(obj, attr, return_value=result)
            mock.start()
            self.addCleanup(mock.stop)

    def test_wait_for_task_and_stable_address(self):
        old = {'service/test': [['10.0.0.2', '02:00:00:00:00:02']]}
        with patch.object(m, 'discover', side_effect=[{}, {}, old, self.rows, self.rows]):
            _, _, mapping = m.ready_snapshot(self.cfg)
        self.assertEqual(mapping, m.snapshot(self.cfg, self.rows))

    def test_no_empty_success_on_timeout(self):
        with patch.object(m, 'discover', return_value={}), patch.object(
            m.time, 'monotonic', side_effect=[0, 0, 41]
        ):
            with self.assertRaisesRegex(ValueError, 'No assigned'):
                m.ready_snapshot(self.cfg)

    def test_keep_online_tasks_if_another_is_offline(self):
        self.cfg['assignments']['service/offline'] = 'profile'
        with patch.object(m, 'discover', return_value=self.rows), patch.object(
            m.time, 'monotonic', side_effect=[0, 0, 41]
        ):
            _, _, mapping = m.ready_snapshot(self.cfg)
        self.assertEqual(list(mapping), ['service/test'])


class EditTests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(profiles={'a': m.parse(URL), 'b': m.parse(URL)},
                        assignments={SERVICE: 'a', 'container/offline': 'a', CONTAINER: 'b'},
                        bypass=['one.test', 'two.test', 'three.test'])

    def test_delete_assigned_profile(self):
        with patch('builtins.input', side_effect=['2', '1', 'y']), patch('builtins.print'):
            m.profiles(self.cfg)
        self.assertEqual(self.cfg['assignments'], {CONTAINER: 'b'})
        self.assertEqual(list(self.cfg['profiles']), ['b'])

    def test_cancel_profile_delete(self):
        before = m.deepcopy(self.cfg)
        with patch('builtins.input', side_effect=['2', '1', 'n']), patch('builtins.print'):
            m.profiles(self.cfg)
        self.assertEqual(self.cfg, before)

    def test_delete_selected_hosts(self):
        with patch('builtins.input', side_effect=['2', '3, 1, 3', 'y']), patch('builtins.print'):
            m.bypass(self.cfg)
        self.assertEqual(self.cfg['bypass'], ['two.test'])

    def test_clear_hosts(self):
        with patch('builtins.input', side_effect=['3', 'y']), patch('builtins.print'):
            m.bypass(self.cfg)
        self.assertEqual(self.cfg['bypass'], [])

    def test_bad_host_number_preserves_all(self):
        with patch('builtins.input', side_effect=['2', '1,4']), patch('builtins.print'):
            with self.assertRaises(ValueError):
                m.bypass(self.cfg)
        self.assertEqual(len(self.cfg['bypass']), 3)

    def test_restart_stopped_service(self):
        with (patch.object(m, 'active', return_value=False),
              patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
              patch.object(m, 'discover', return_value={}),
              patch.object(m.subprocess, 'run') as command):
            with self.assertRaisesRegex(ValueError, 'stopped'):
                m.apply(self.cfg, start=False, restart=True)
            command.assert_not_called()

    def test_cancel_live_delete_before_save(self):
        original = m.deepcopy(self.cfg)
        self.cfg['assignments'].clear()
        del self.cfg['profiles']['a']
        with (patch.object(m, 'active', return_value=True),
              patch.object(m, 'network', return_value=(GATEWAY, BRIDGE)),
              patch.object(m, 'discover', return_value={}),
              patch.object(m, 'table_exists', return_value=True),
              patch.object(m, 'load', return_value={SERVICE: {'profile': 'a', 'endpoints': []}}),
              patch.object(m, 'confirm', return_value=False),
              patch.object(m, 'commit') as commit, patch.object(m, 'run') as command,
              patch('builtins.print')):
            m.apply(self.cfg, start=False, pending=original)
            commit.assert_not_called()
            command.assert_not_called()
