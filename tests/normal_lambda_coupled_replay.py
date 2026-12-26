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

    def replay(self, base, changes, **options):
        def extend(previous, current, rows, delta, selected, digest):
            self.assertEqual((rows, delta, selected, digest), (79+delta, delta, [delta], str(delta)))
            self.assertEqual(current['runtime_rows'], rows + 1)
            return dict(previous, UAIP=dict(last=delta))
        with patch.object(R.TABLES, 'project_callbacks', side_effect=extend), \
                patch.object(R.TABLES, 'render', side_effect=lambda _, m: 'row' + str(m['last'])):
            return R.replay(self.models, base, changes, self.read, **options)

    def delta_step(self):
        old = self.store['ns3']
        old.update(schema=R.NAMESPACE.BASE_SCHEMA, new_normal_additions=[],
                   new_ordinary_classes=0, new_ordinary_methods=0,
                   type_capacity=10, method_capacity=13, field_capacity=20,
                   old_type_capacity=9, old_method_capacity=12, old_field_capacity=19,
                   old_runtime_rows=82)
        for key in R.NAMESPACE.LEDGERS:
            old[key] = []
        parent = self.views[3]['namespace']
        parent.update(digest=R.NAMESPACE.digest(old))
        methods = [dict(id=x) for x in range(13, 16)]
        row = dict(type_id=10, methods=methods, layout=dict(fields=[]))
        current = dict(old, old_namespace=parent, new_normal_additions=[row],
                       new_ordinary_classes=1, new_ordinary_methods=3,
                       old_type_capacity=10, old_method_capacity=13, old_field_capacity=20,
                       type_capacity=11, method_capacity=16, old_runtime_rows=83, runtime_rows=84)
        for key in R.NAMESPACE.LEDGERS:
            current[key] = [row]
        self.store['ns4'] = current
        self.namespace.update(digest=R.NAMESPACE.digest(current))
        delta = self.put('append', R.NAMESPACE.encode(parent, old, current))
        self.views[4]['namespace_delta'] = delta
        self.store['member4'].pop('namespace')
        self.store['member4']['namespace_delta'] = delta
        _, base, changes = self.history()
        return base, changes

    def test_delta_after_full_namespace(self):
        base, changes = self.delta_step()
        models, namespace, inputs = self.replay(base, changes)
        self.assertEqual(models['UAIP']['last'], 4)
        self.assertEqual(namespace, self.store['ns4'])
        self.assertIn(dict(path='append'), inputs)

    def test_delta_wrong_source(self):
        base, changes = self.delta_step()
        self.store['member4']['namespace_delta'] = dict(path='other')
        self.assertRaisesRegex(ValueError, 'source delta', self.replay, base, changes)

    def test_delta_wrong_parent(self):
        base, changes = self.delta_step()
        self.store['append']['base'] = self.views[2]['namespace']
        self.assertRaisesRegex(ValueError, 'delta parent', self.replay, base, changes)

    def test_delta_changed_linked_snapshot(self):
        base, changes = self.delta_step()
        self.store['ns4']['type_capacity'] += 1
        self.assertRaisesRegex(ValueError, 'linked namespace', self.replay, base, changes)

    def test_delta_changed_linked_digest(self):
        base, changes = self.delta_step()
        self.namespace['digest'] = dict(size=1, sha256='0' * 64)
        self.assertRaisesRegex(ValueError, 'linked namespace', self.replay, base, changes)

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

    def test_streamed_dispatch_is_resolved_at_its_history_step(self):
        _, base, changes = self.history()
        requested = []
        for i in (1, 4):
            self.views[i]['dispatch'] = dict(size=i, sha256=str(i))

        def resolve(ref, digest):
            requested.append(ref['path'])
            return dict(path='checked-' + ref['path'], digest=digest)

        _, _, inputs = self.replay(base, changes, resolve_dispatch=resolve)
        self.assertEqual(requested, ['view1', 'view4'])
        self.assertEqual([r['path'] for r in inputs if r['path'].startswith('checked-')],
                         ['checked-view1', 'checked-view4'])

    def test_streamed_dispatch_requires_materialization(self):
        _, base, changes = self.history()
        self.views[2]['dispatch'] = dict(size=123, sha256='2')
        self.assertRaisesRegex(ValueError, 'Missing assembly', self.replay, base, changes)

    def test_invalid_materialized_dispatch_is_rejected(self):
        _, base, changes = self.history()
        self.views[2]['dispatch'] = dict(size=123, sha256='2')
        for candidate in (None, dict(path='wrong', digest=dict(size=122, sha256='2')),
                          dict(path='wrong', digest=dict(size=123, sha256='1')),
                          dict(digest=dict(size=123, sha256='2'))):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, 'Different assembly'):
                self.replay(base, changes, resolve_dispatch=lambda *_: candidate)
