"""Callback table history is driven by namespace ancestry and original storage changes."""
from hashlib import sha256
import unittest
from unittest.mock import patch

from management_library import load


R = load('normal-lambda-coupled-replay')


class CallbackHistory(unittest.TestCase):
    def setUp(self):
        self.store = {}
        self.models = dict(UFST=dict(root_cells=19), UAIP={})
        self.views = []
        last = namespace = None
        for i in range(5):
            namespace = self.put(f'ns{i}', dict(runtime_rows=80+i, old_namespace=namespace))
            delta = self.put(f'tail{i}', i)
            source = self.put(f'member{i}', dict(verified=True, namespace=namespace, MHVR_delta=delta))
            unit = dict(role='unsafe-allocate-instance-readonly-pool-index', complete_COFF_equal=True,
                        object=dict(path=f'obj{i}'), projected_sha256=sha256(f'row{i}'.encode()).hexdigest())
            view = dict(verified=True, namespace=namespace, previous=last, static_cells=19,
                        added_static_cells=0 if i else 3, selection=self.put(f'selection{i}', [i]),
                        dispatch=dict(path=f'dispatch{i}', digest=dict(sha256=str(i))),
                        units=[unit, dict(role='unchanged')], source=source)
            self.views.append(view)
            last = self.put(f'view{i}', view)
        self.last = last
        self.namespace = namespace

    def put(self, name, value):
        self.store[name] = value
        return dict(path=name)

    def read(self, ref):
        return self.store[ref['path']]

    def history(self):
        return R.history(self.last, self.namespace, self.read)

    def replay(self, base, changes):
        def extend(previous, current, rows, delta, selected, digest):
            self.assertEqual((rows, delta, selected, digest), (79+delta, delta, [delta], str(delta)))
            self.assertEqual(current['runtime_rows'], rows + 1)
            return dict(previous, UAIP=dict(last=delta))
        with patch.object(R.TABLES, 'project_callbacks', side_effect=extend), \
                patch.object(R.TABLES, 'render', side_effect=lambda _, m: 'row' + str(m['last'])):
            return R.replay(self.models, base, changes, self.read)

    def test_history_stops_at_last_static_change(self):
        self.views[2]['added_static_cells'] = 2
        ref, base, changes = self.history()
        self.assertEqual(ref, dict(path='view2'))
        self.assertEqual([r['path'] for r, _ in changes], ['view3', 'view4'])
        models, ns, inputs = self.replay(base, changes)
        self.assertEqual((models['UAIP']['last'], ns['runtime_rows']), (4, 84))
        self.assertIn(dict(path='obj3'), inputs)
        self.assertIn(dict(path='tail4'), inputs)

    def test_no_callback_suffix(self):
        self.views[-1]['added_static_cells'] = 1
        _, base, changes = self.history()
        self.assertEqual(self.replay(base, changes), (self.models, self.read(self.namespace), []))

    def test_cycle_and_namespace_discontinuity(self):
        self.views[-1]['previous'] = self.last
        self.assertRaisesRegex(ValueError, 'Cyclic', self.history)
        self.views[-1]['previous'] = dict(path='view1')
        self.assertRaisesRegex(ValueError, 'namespace', self.history)

    def test_replay_rejects_missing_intermediate_rows(self):
        _, base, changes = self.history()
        self.assertRaisesRegex(ValueError, 'skipped', self.replay, base, changes[1:])

    def test_changed_storage_or_wrong_source(self):
        _, base, changes = self.history()
        self.views[1]['static_cells'] += 1
        self.assertRaisesRegex(ValueError, 'static storage', self.replay, base, changes)
        self.views[1]['static_cells'] -= 1
        self.store['member3']['namespace'] = self.namespace
        self.assertRaisesRegex(ValueError, 'member source', self.replay, base, changes)

    def test_cannot_skip_intermediate_allocation_check(self):
        _, base, changes = self.history()
        self.views[2]['units'][0]['projected_sha256'] = '0' * 64
        self.assertRaisesRegex(ValueError, 'allocation', self.replay, base, changes)
