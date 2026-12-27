"""Exercise automatic grouping across real and inherited virtual receiver rows."""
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


B = load('dispatch-readers')
AUTO = load('entry-auto-batch')


class DispatchReaders(unittest.TestCase):
    def setUp(self):
        self.classes = [None]
        self.raw = {}
        for cid, uid in [(1, 30), (2, 20), (3, 10)]:
            name = 'p/Base' if cid == 1 else f'p/Sub{cid}'
            origin = dict(source_id='app.jar', loader='vanilla-application', sha256=str(cid) * 64)
            self.classes.append(dict(id=cid, name=name, access=1, origin=origin, method_ids=[uid]))
            method = dict(name='size', descriptor='()I', access=4,
                          code=dict(bytes=bytes.fromhex('2ab40002beac' if cid == 2 else '04ac'),
                                    handlers=[], max_stack=1, max_locals=1))
            field = dict(owner=name, name='items', descriptor='[I')
            self.raw[cid] = SimpleNamespace(name=name, access=1, methods=[method], code=lambda m: m['code'],
                                            fields=[dict(field, access=0)], member=lambda cp, f=field: {2: f}[cp])
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda cls: self.raw[cls['id']])
        self.label = 'boom_batch_call_6_12_182'
        self.site = dict(label=self.label, caller_class=6, constant=12, caller_methods=[77], table=8,
                         class_sha256='f' * 64, diagnostic=None, descriptor='()I', opcode=182,
                         resolved_method=30, dispatch=dict(symbolic_owner=1, receiver_constraint=1,
                                                           resolved_owner=1, resolved_index=0, interface=False))
        self.table = dict(id=8, resolved_method=30, diagnostic=None, interface=False,
                          rows=[dict(receiver=i, target=t, error=0)
                                for i, t in [(1, 30), (2, 20), (3, 10), (4, 30), (5, 20)]])
        self.selection = dict(selected_methods={'77': dict(class_id=6, source_sha256='f' * 64,
                                                           code_sha256='c' * 64)}, dispatch_rows_pruned=False,
                              selected_classes=[dict(class_id=c, source_sha256=str(c) * 64, diagnostic=None) for c in (3, 1, 2)],
                              selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_tables={'8': self.table},
                              unprovided_diagnostic_symbols=['boom_m10', 'boom_m20'])
        self.target = B.CALLS._method(self.sources, self.classes[2], 0, {})[0]
        common = dict(verified=True, actual_PE='image', actual_build='build')
        location = dict(original=dict(UID=77, ClassID=6, already_selected_Code=True,
                                      Code_SHA256='c' * 64, origin=dict(sha256='f' * 64)),
                        operation=dict(pc=22, next=25, opcode=182, operand=dict(Constant=12)),
                        member=dict(owner='p/Base', name='size', descriptor='()I', interface=False))
        self.stop = dict(common, next_is_original_Java_Code_gap=True, actual_observation='entry',
                         direct_caller_inferred=False, diagnostic=dict(canonical_symbol='boom_m20'), target=self.target,
                         original_Context=dict(UID=77, PC=22), context_location=location)
        self.seed = dict(common, entry='entry', direct_method_ids=[20], source_only=True, compiled=False,
                         linked=False, executed=False, actual_graph_installed=False, execution_inferred=False,
                         dispatch_rows_pruned=False, calls=[], additional_virtual_ids=[], deferred_UIDs=[],
                         pending_interface_targets=[], original_method_roots=[
                             dict(self.target, owner='p/Sub2', loader='vanilla-application')])
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def group(self, limit=512):
        data = dict(kind='bytecode', request=self.seed, stop=self.stop)
        return AUTO._group_methods(self.sources, self.selection, data, None, limit)

    def test_observed_reader_first_including_inherited_receivers(self):
        before = deepcopy((self.seed, self.stop, self.selection))
        result = self.group()
        self.assertEqual(result['expansion'], 'dispatch-readers')
        batch = result['request']
        self.assertEqual(batch['direct_method_ids'], [20, 10])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [20, 10])
        self.assertEqual(batch['array_field'], self.raw[2].member(2))
        self.assertEqual([r['dispatch'][0]['receivers'] for r in batch['reader_dispatch']], [[2, 5], [3]])
        self.assertFalse(batch['execution_inferred'])
        self.assertEqual(before, (self.seed, self.stop, self.selection))

    def test_bound_and_multiple_call_sites(self):
        other = 'boom_batch_call_6_14_182'
        self.selection['selected_dispatch_sites'][other] = dict(self.site, label=other, constant=14)
        self.assertIs(self.group(1)['request'], self.seed)
        batch = self.group(2)['request']
        self.assertEqual(batch['direct_method_ids'], [20, 10])
        self.assertEqual(batch['reader_dispatch'][0]['dispatch'][0]['sites'], [self.label, other])

    def test_invokeinterface_uses_five_bytes(self):
        label = 'boom_batch_call_6_12_185'
        self.selection['selected_dispatch_sites'] = {label: self.site}
        self.site.update(label=label, opcode=185)
        self.site['dispatch']['interface'] = self.table['interface'] = True
        location = self.stop['context_location']
        location['member']['interface'] = True
        location['operation'].update(opcode=185, operand=dict(Interface=dict(constant=12)))
        with self.assertRaisesRegex(ValueError, 'invocation'):
            self.group()
        location['operation']['next'] = 27
        self.assertEqual(self.group()['request']['additional_leaf_ids'], [10])

    def test_ineligible_origins_and_unavailable_classes(self):
        cls = self.classes[3]
        origin = cls['origin']
        for update in [dict(source_id='other.jar'), dict(loader='mod'), dict(transformed=True),
                       dict(generated=True)]:
            with self.subTest(update=update):
                cls['origin'] = dict(origin, **update)
                self.assertIs(self.group()['request'], self.seed)
        cls['origin'] = origin
        self.selection['selected_classes'][0]['diagnostic'] = 1
        self.assertIs(self.group()['request'], self.seed)
        self.selection['selected_classes'][0]['diagnostic'] = None
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m10')
        self.assertIs(self.group()['request'], self.seed)

    def test_requires_original_caller_and_position(self):
        self.stop['original_Context']['PC'] = 23
        with self.assertRaisesRegex(ValueError, 'invocation'):
            self.group()
        self.stop['original_Context']['PC'] = 22
        self.selection['selected_methods']['77']['code_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'invocation'):
            self.group()

    def test_reject_partial_tables_and_duplicate_receivers(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.group()
        self.selection['dispatch_rows_pruned'] = False
        self.table['rows'][-1]['receiver'] = 2
        with self.assertRaisesRegex(ValueError, 'Repeated reader receiver'):
            self.group()

    def test_missing_or_erroneous_receiver_keeps_seed(self):
        self.table['rows'][2]['error'] = 1
        self.assertIs(self.group()['request'], self.seed)
        self.table['rows'][2]['error'] = 0
        self.table['rows'] = [r for r in self.table['rows'] if r['target'] != 20]
        self.assertIs(self.group()['request'], self.seed)

    def test_array_field_must_be_declared_nonvolatile_and_instance(self):
        raw = self.raw[2]
        field = raw.fields[0]
        for access in [8, 64]:
            field['access'] = access
            self.assertIs(self.group()['request'], self.seed)
        field['access'] = 0
        raw.member(2)['descriptor'] = field['descriptor'] = 'I'
        self.assertIs(self.group()['request'], self.seed)
        raw.member(2)['descriptor'] = field['descriptor'] = '[I'
        raw.member(2)['owner'] = 'p/Base'
        self.assertIs(self.group()['request'], self.seed)

    def test_calls_writes_and_handlers_are_excluded(self):
        code = self.raw[3].methods[0]['code']
        for body in ['2ab60002ac', '2a04b5000204ac', 'b20002ac', '2ac204ac', '1201ac', '04b0']:
            with self.subTest(body=body):
                code['bytes'] = bytes.fromhex(body)
                self.assertIs(self.group()['request'], self.seed)
        code.update(bytes=bytes.fromhex('04ac'), handlers=[dict(start=0, end=1)])
        self.assertIs(self.group()['request'], self.seed)

    def test_changed_class_or_descriptor_rejected(self):
        self.selection['selected_classes'][0]['source_sha256'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'reader owner'):
            self.group()
        self.selection['selected_classes'][0]['source_sha256'] = '3' * 64
        self.raw[3].methods[0]['descriptor'] = '()Z'
        with self.assertRaisesRegex(ValueError, 'descriptor'):
            self.group()

    def field_readers(self, descriptor='F', opcode=174, slots=1):
        # Both instructions use the first class's constant pool. Only the
        # declaration of the second field belongs to the intermediate class.
        raw = self.raw[2]
        first = dict(owner=raw.name, name='properties', descriptor='Lp/Base;')
        last = dict(owner='p/Base', name='value', descriptor=descriptor)
        raw.member = lambda cp: {2: first, 3: last}[cp]
        raw.fields = [dict(first, access=2)]
        self.raw[1].fields = [dict(last, access=0)]
        self.sources.lookup = lambda loader, name: self.classes[1] if name == 'p/Base' else None
        for cid, body in [(2, '2ab40002b40003'), (3, '2ab40002')]:
            method = self.raw[cid].methods[0]
            method.update(access=1, descriptor='()' + descriptor)
            method['code'].update(bytes=bytes.fromhex(body) + bytes([opcode]), max_stack=slots)
        self.raw[3].fields[0]['descriptor'] = self.raw[3].member(2)['descriptor'] = descriptor
        self.site['descriptor'] = self.stop['context_location']['member']['descriptor'] = '()' + descriptor
        self.target = self.stop['target'] = B.CALLS._method(self.sources, self.classes[2], 0, {})[0]
        self.seed['original_method_roots'] = [dict(self.target, owner=raw.name, loader='vanilla-application')]
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def test_field_path_observed_before_peers_with_original_pool(self):
        self.field_readers()
        before = deepcopy((self.seed, self.selection))
        result = self.group()
        self.assertEqual(result['expansion'], 'field-path-readers')
        batch = result['request']
        self.assertEqual(batch['direct_method_ids'], [20, 10])
        self.assertEqual(batch['compiler_requests'][:1], self.seed['compiler_requests'])
        self.assertEqual([f['name'] for f in batch['reader_dispatch'][0]['fields']], ['properties', 'value'])
        self.assertEqual(batch['reader_dispatch'][0]['dispatch'][0]['receivers'], [2, 5])
        self.assertEqual(batch['reader_dispatch'][1]['fields'], [self.raw[3].member(2)])
        self.assertIs(self.group(1)['request'], self.seed)
        self.assertFalse(batch['execution_inferred'])
        self.assertEqual(before, (self.seed, self.selection))

    def test_field_path_return_opcodes_and_widths(self):
        for desc, op, slots in [('Z', 172, 1), ('I', 172, 1), ('J', 173, 2), ('D', 175, 2),
                                ('[F', 176, 1), ('Lp/Base;', 176, 1)]:
            with self.subTest(desc=desc):
                self.field_readers(desc, op, slots)
                self.assertEqual(self.group()['request']['additional_leaf_ids'], [10])
                self.raw[3].methods[0]['code']['max_stack'] = 3 - slots
                self.assertIs(self.group()['request'], self.seed)

    def test_field_path_reject_non_readers_and_inexact_types(self):
        self.field_readers()
        for body in ('2ab40002ac', '2ab50002ae', '2ab40002b50002ae', '2ab40002b40002ae'):
            self.raw[3].methods[0]['code']['bytes'] = bytes.fromhex(body)
            self.assertIs(self.group()['request'], self.seed)
        self.field_readers()
        self.raw[3].member(2)['descriptor'] = self.raw[3].fields[0]['descriptor'] = 'I'
        self.assertIs(self.group()['request'], self.seed)

    def test_field_path_checks_both_declarations_and_visibility(self):
        self.field_readers()
        for cid, access in ((2, 8), (2, 64), (1, 8), (1, 64), (1, 2)):
            field = self.raw[cid].fields[0]
            original = field['access']
            field['access'] = access
            self.assertIs(self.group()['request'], self.seed)
            field['access'] = original
        self.raw[1].fields.clear()
        self.assertIs(self.group()['request'], self.seed)

    def test_field_path_requires_selected_original_intermediate_class(self):
        self.field_readers()
        origin = self.classes[1]['origin']
        for update in [dict(source_id='other.jar'), dict(loader='mod'), dict(transformed=True)]:
            self.classes[1]['origin'] = dict(origin, **update)
            self.assertIs(self.group()['request'], self.seed)
        self.classes[1]['origin'] = origin
        self.selection['selected_classes'][1]['diagnostic'] = 42
        self.assertIs(self.group()['request'], self.seed)
        self.selection['selected_classes'][1].update(diagnostic=None, source_sha256='b' * 64)
        with self.assertRaisesRegex(ValueError, 'field path class'):
            self.group()

    def test_field_path_excludes_unwitnessed_peers(self):
        self.field_readers()
        extra = 'boom_batch_call_6_15_182'
        self.selection['selected_dispatch_sites'][extra] = dict(self.site, label=extra, constant=15,
                                                               table=9, caller_methods=[42])
        self.selection['selected_dispatch_tables']['9'] = dict(self.table, id=9, rows=[self.table['rows'].pop(2)])
        self.assertIs(self.group()['request'], self.seed)
        self.selection['selected_dispatch_sites'][extra]['caller_methods'].append(77)
        self.assertEqual(self.group()['request']['additional_leaf_ids'], [10])
        self.raw[3].methods[0]['access'] |= 32
        self.assertIs(self.group()['request'], self.seed)
