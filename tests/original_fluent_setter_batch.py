"""Regression coverage for batching setters without changing the observed stop or dispatch."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / ('original-' + name + '.py')
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('fluent-setter-batch')
AUTO = load('entry-auto-batch')


class FluentSetters(unittest.TestCase):
    def setUp(self):
        self.name = 'p/Options'
        self.access = 1
        self.fields = [dict(name=name, descriptor=desc, access=0)
                       for name, desc in [('enabled', 'Z'), ('amount', 'F'), ('id', 'Lp/Id;')]]
        self.methods = [
            self.method('amount', 'F', '2a23b500022ab0'),
            self.method('enable', '', '2a04b500012ab0'),
            self.method('id', 'Lp/Id;', '2a2bb500032ab0'),
            self.method('defaultId', '', '2ab20004b500032ab0'),
            self.method('disable', '', '2a03b500012a03b500012ab0'),
        ]
        owner = dict(id=1, name=self.name, access=1, method_ids=[8, 9, 10, 11, 12],
                     origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.sources = SimpleNamespace(raw=lambda cls: self, classes=[None, owner])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={},
                              selected_dispatch_sites={}, selected_dispatch_tables={},
                              unprovided_diagnostic_symbols=[])
        for slot, uid in enumerate(owner['method_ids']):
            self.selection['unprovided_diagnostic_symbols'].append(f'boom_m{uid}')
            label = f'boom_batch_call_7_{uid}_182'
            self.selection['selected_dispatch_sites'][label] = dict(
                label=label, opcode=182, diagnostic=None, caller_class=7, caller_methods=[70], constant=uid,
                class_sha256='b' * 64, descriptor=self.methods[slot]['descriptor'], table=uid, resolved_method=uid,
                dispatch=dict(interface=False, symbolic_owner=1, resolved_owner=1,
                              resolved_index=slot, receiver_constraint=1))
            self.selection['selected_dispatch_tables'][str(uid)] = dict(
                id=uid, resolved_method=uid, diagnostic=None, interface=False,
                rows=[dict(receiver=1, target=uid, error=0)])
        target = B.CALLS._method(self.sources, owner, 1, {})[0]
        common = dict(verified=True, actual_PE='pe', actual_build='native')
        self.stop = dict(common, next_is_original_Java_Code_gap=True, actual_observation='run', target=target,
                         diagnostic=dict(canonical_symbol='boom_m9'), original_Context=dict(UID=70, PC=13),
                         context_location=dict(original=dict(UID=70, ClassID=7, origin=dict(sha256='b' * 64),
                                                             name='setup'),
                                               operation=dict(pc=13, opcode=182, operand=dict(Constant=9)),
                                               member=dict(owner=self.name, name='enable',
                                                           descriptor='()Lp/Options;', interface=False)))
        self.seed = dict(common, original_method_roots=[dict(target, owner=self.name, loader='vanilla-application')],
                         direct_method_ids=[9], source_only=True, dispatch_rows_pruned=False,
                         compiled=False, linked=False, executed=False, execution_inferred=False,
                         actual_graph_installed=False, entry='run', calls=[], deferred_UIDs=[],
                         additional_virtual_ids=[], pending_interface_targets=[])
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def method(self, name, arg, body):
        return dict(name=name, descriptor=f'({arg})L{self.name};', access=1,
                    code=dict(bytes=bytes.fromhex(body), handlers=[], max_stack=2, max_locals=1 + bool(arg)))

    def member(self, index):
        if index == 4:
            return dict(owner='p/Id', name='DEFAULT', descriptor='Lp/Id;')
        field = self.fields[index - 1]
        return dict(owner=self.name, name=field['name'], descriptor=field['descriptor'])

    def code(self, method):
        return method['code']

    def group(self, limit=512):
        seed = dict(kind='bytecode', stop=self.stop, request=self.seed)
        return AUTO._group_methods(self.sources, self.selection, seed, None, limit)

    def test_priority_and_identity(self):
        before = deepcopy((self.seed, self.selection, self.stop))
        result = self.group()
        self.assertEqual(result['expansion'], 'fluent-setters')
        batch = result['request']
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [9, 8, 10, 11, 12])
        self.assertEqual(batch['compiler_requests'][:1], self.seed['compiler_requests'])
        self.assertEqual([s['value_opcode'] for m in batch['setter_sources'] for s in m['writes']],
                         [4, 35, 43, 178, 3, 3])
        self.assertFalse(batch['execution_inferred'] or batch['linked'])
        self.assertEqual(before, (self.seed, self.selection, self.stop))

    def test_bounded(self):
        self.assertIs(self.group(1)['request'], self.seed)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [9, 8])

    def test_skip_ready_missing_and_polymorphic(self):
        self.selection['selected_methods']['10'] = {}
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m11')
        self.selection['selected_dispatch_tables']['8']['rows'].append(dict(receiver=2, target=44, error=0))
        self.assertEqual(self.group()['request']['direct_method_ids'], [9, 12])

    def test_different_observed_member(self):
        self.stop['context_location']['member']['name'] = 'disable'
        with self.assertRaises(ValueError):
            self.group()

    def test_different_code_digest(self):
        self.stop['target']['Code_SHA256'] = 'c' * 64
        with self.assertRaises(ValueError):
            self.group()

    def test_different_table(self):
        self.selection['selected_dispatch_tables']['10']['resolved_method'] = 11
        with self.assertRaises(ValueError):
            self.group()

    def test_unrecognized_bodies(self):
        for arg, code in [('', '2a04b500012bb0'), ('F', '2a23b500012ab0'),
                          ('Lp/Id;', '2a2bb500022ab0'), ('', '2ab20004b500012ab0'),
                          ('', '2a04b600012ab0'), ('', '2a04b500012a04b500022ab0')]:
            with self.subTest(body=code):
                self.assertIsNone(B.writes(self, self.method('bad', arg, code)))

    def test_field_flags_and_handlers(self):
        for flag in (8, 16, 64):
            self.fields[0]['access'] = flag
            self.assertIsNone(B.writes(self, self.methods[1]))
        self.fields[0]['access'] = 0
        self.methods[1]['code']['handlers'] = [dict(start=0, end=5, target=5)]
        self.assertIsNone(B.writes(self, self.methods[1]))

    def test_ambiguous_declaration(self):
        self.fields.append(self.fields[0].copy())
        self.assertIs(self.group()['request'], self.seed)

    def test_transformed_owner(self):
        self.stop['target']['origin']['transformed'] = True
        self.assertIs(self.group()['request'], self.seed)
