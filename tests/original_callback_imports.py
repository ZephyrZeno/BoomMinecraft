"""Validate speculative callback scheduling and its x64 call edges without linking an image."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


def load(name):
    spec = spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('original-callback-imports')
C = load('original-callback-import-coff')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unit(uid, *imports):
    return dict(UID=uid, complete_COFF_equal=True, exports=[f'boom_m{uid}', f'boom_m{uid}_body'],
                imports=list(imports))


LABEL = 'boom_batch_call_5_16_185'
SITE = dict(label=LABEL, caller_class=5, constant=16, opcode=185, diagnostic=None, caller_methods=[1, 2], table=7)


class Schedule(unittest.TestCase):
    def setUp(self):
        self.table = dict(id=7, diagnostic=None, rows=[dict(target=3, error=0), dict(target=None, error=2)],
                          array_target=4, array_error=0)
        self.previous = dict(selected_methods={}, dispatch_rows_pruned=False, unprovided_diagnostic_symbols=['boom_m3'],
                             selected_dispatch_tables={}, selected_dispatch_sites={})
        self.cache = SimpleNamespace(site=Mock(return_value=SITE), table=Mock(return_value=self.table))
        self.units = {1: unit(1, LABEL, 'boom_m2', 'boom_m9'), 2: unit(2, 'boom_m1', LABEL, 'boom_class5'),
                      3: unit(3), 4: unit(4)}
        self.known = {'boom_m9'}
        self.diagnostics = {'boom_m3'}

    def walk(self, roots=(1,)):
        return B._walk(require, roots, self.units, self.known, self.diagnostics, self.previous, self.cache)

    def test_callback_imports_preserve_array_error_and_pending_rows_once_per_table(self):
        result = self.walk()
        self.assertEqual(set(result['method_ids']), {1, 2, 4})
        self.assertEqual(result['virtual'], {LABEL: [1, 2]})
        self.assertEqual(result['new_tables'], {'7': [3]})
        self.assertEqual(result['other'], {'boom_class5': [2]})
        self.assertFalse(result['replacements'] or result['receiver_pruning'])
        self.cache.table.assert_called_once_with(7)

    def test_callback_imports_direct_use_must_replace_an_existing_receiver_diagnostic(self):
        self.units[2]['imports'].append('boom_m3')
        self.assertEqual(self.walk()['replacements'], ['boom_m3'])
        del self.units[3]
        result = self.walk()
        self.assertEqual(result['missing_ids'], [3])
        self.assertEqual(result['direct']['3'], [2])

    def test_callback_imports_require_the_exact_previous_table_and_physical_providers(self):
        self.previous['selected_dispatch_tables']['7'] = dict(self.table)
        with self.assertRaises(ValueError):
            self.walk()
        self.known.add('boom_m4')
        self.assertEqual(self.walk()['retained_tables'], {'7': [3]})
        self.table['array_target'] = 9
        with self.assertRaises(ValueError):
            self.walk()
        self.table['array_target'] = 4
        self.diagnostics.clear()
        with self.assertRaises(ValueError):
            self.walk()

    def test_callback_imports_reject_duplicate_unpaired_or_previously_installed_code(self):
        for roots in ((), (1, 1), (8,)):
            with self.subTest(roots=roots), self.assertRaises(ValueError):
                self.walk(roots)
        self.units[2]['complete_COFF_equal'] = False
        with self.assertRaises(ValueError):
            self.walk()
        self.units[2] = unit(2)
        self.previous['selected_methods']['2'] = {}
        with self.assertRaises(ValueError):
            self.walk()

    def test_callback_imports_reject_unknown_callers_pruning_and_conflicting_outcomes(self):
        self.cache.site.return_value = dict(SITE, caller_methods=[1])
        with self.assertRaises(ValueError):
            self.walk()
        self.cache.site.return_value = SITE
        self.previous['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.walk()
        self.previous['dispatch_rows_pruned'] = False
        for target, error in [(None, 0), (2, 1), (False, 0), (-1, 0)]:
            self.table.update(array_target=target, array_error=error)
            with self.subTest(target=target, error=error), self.assertRaises(ValueError):
                self.walk()

    def initialize(self, paired, *, stale=False, repeated=False):
        def originals(entry, sources, previous, methods, units, ordered):
            return [dict(UID=i) for i in ordered], {str(i): dict(uid=i) for i in ordered}

        def collect(requests, batch, *, replay):
            self.expanded.append([m['UID'] for m in batch])
            if self.expanded[-1] == [1]:
                return [dict(UID=2), dict(UID=3)]
            if 2 in self.expanded[-1]:
                return [dict(UID=2 if repeated else 4)]
            return []

        self.expanded = []
        entry = SimpleNamespace(require=require, _requests=lambda ms: [dict(method_id=m['UID']) for m in ms])
        replay = SimpleNamespace(requests={i: dict(method_id=i) for i in paired})
        if stale:
            replay.requests[2]['method_id'] = 100
        classes = SimpleNamespace(collect=collect, added={})
        units = {i: unit(i) for i in paired}
        units[2] = unit(2, 'boom_m5')
        with patch.object(B, '_originals', side_effect=originals):
            return B._expand(entry, None, self.previous, {1: dict(UID=1)}, {}, units, set(), set(),
                             self.cache, replay, classes)

    def test_callback_imports_scan_only_new_code_and_keep_unpaired_initializers(self):
        result = self.initialize([1, 2, 4, 5])
        self.assertEqual(self.expanded, [[1], [2, 5], [4]])
        self.assertEqual(result['missing_initializers'], [dict(method_id=3)])
        self.assertEqual(result['walk']['direct'], {'5': [2]})
        result = self.initialize([1, 2, 3, 4, 5])
        self.assertEqual(self.expanded, [[1], [2, 3, 5], [4]])
        self.assertFalse(result['missing_initializers'])
        self.assertEqual([r['reused'] for r in result['levels']], [[2, 3], [4], []])

    def test_callback_imports_reject_stale_or_recurring_initializer_requests(self):
        for opts in (dict(stale=True), dict(repeated=True)):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                self.initialize([1, 2, 3, 4, 5], **opts)

    def declarations(self, objects, missing, *, transformed=False, access=0x109):
        cls = dict(id=3, method_ids=[7, 8], origin=dict(transformed=transformed, sha256='a' * 64))
        sources = SimpleNamespace(classes=[cls])

        def method(src, owner, slot, selected):
            target = dict(UID=owner['method_ids'][slot], already_selected_Code=False, name='f' + str(slot),
                          descriptor='()V', Code_SHA256=None if slot else 'b' * 64, access=access if slot else 9)
            return target, None, None if slot else dict(bytes=b'\xb1')

        calls = SimpleNamespace(require=require, _method=method)
        return B.direct_requests(calls, sources, self.previous, objects, missing)

    def test_callback_imports_distinguish_java_bodies_and_native_or_abstract_declarations(self):
        names = ['boom_m7', 'boom_m8', 'boom_m08', 'boom_m7_body', 'boom_m5x', 'boom_s4_10']
        for access in (0x109, 0x401):
            result = self.declarations([unit(4, *names), unit(2, 'boom_m7')], names, access=access)
            self.assertEqual(result['callers'], {'7': [2, 4], '8': [4]})
            self.assertEqual([r['method_id'] for r in result['compiler_requests']], [7])
            self.assertEqual([r['method_id'] for r in result['declarations']], [8])
            self.assertFalse(result['linked'] or result['executed'] or result['runtime_admission_complete'])

    def pending(self):
        cls = dict(id=5, method_ids=[3, 4], origin=dict(sha256='abc'))
        sources = SimpleNamespace(classes=[cls])

        def method(src, owner, slot, selected):
            uid = owner['method_ids'][slot]
            return (dict(UID=uid, name='f', descriptor='()V', access=1,
                         already_selected_Code=False, Code_SHA256=str(uid)), None, dict(bytes=b'\xb1'))

        calls = SimpleNamespace(require=require, _method=method)
        return lambda result: B.missing_requests(calls, sources, self.previous, list(self.units.values()),
                                                 result, self.cache)

    def test_callback_imports_queue_receiver_only_and_direct_targets_together(self):
        self.diagnostics.clear()
        self.units = {1: unit(1, LABEL, 'boom_m3')}
        result = self.pending()(self.walk())
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [3, 4])
        self.assertEqual(result['direct']['callers'], {'3': [1]})
        self.assertEqual(result['receiver_tables'], {'3': [7], '4': [7]})
        self.assertFalse(result['runtime_admission_complete'] or result['linked'])

    def test_callback_imports_cannot_invent_a_receiver_without_a_matching_table(self):
        self.units = {1: unit(1, LABEL)}
        result = self.walk()
        self.table['array_target'] = 9
        with self.assertRaises(ValueError):
            self.pending()(result)
        self.table['array_target'] = 4
        result['virtual'].clear()
        with self.assertRaises(ValueError):
            self.pending()(result)

    def test_callback_imports_refuse_unverified_missing_targets(self):
        obj = unit(1, 'boom_m8')
        for objects in ([obj, obj], [dict(obj, complete_COFF_equal=False)], [unit(1)], [unit(8, 'boom_m8')]):
            with self.subTest(objects=objects), self.assertRaises(ValueError):
                self.declarations(objects, ['boom_m8'])
        for options in (dict(transformed=True), dict(access=9)):
            with self.assertRaises(ValueError):
                self.declarations([obj], ['boom_m8'], **options)


class Object:
    """Small COFF view with the same section and relocation fields as the evidence reader."""
    def __init__(self, code, symbols, relocations):
        self.code = code
        self.sections = {1: dict(name='.text$mn', id=1, size=len(code), flags=0x60000020)}
        self.public = {label: (label, offset, 1, 32, 2) for label, offset in symbols.items()}
        self.records = [(at, 4, 4, (label, 0, 0, 0, 2)) for at, label in relocations]

    def bytes(self, section, at, size):
        return self.code[at:at + size]

    def relocations(self, section):
        return iter(self.records)


class Calls(unittest.TestCase):
    def test_callback_imports_inspect_exact_registers_constraints_and_runtime_jump(self):
        code = b'\x4c\x8d\x05' + bytes(4) + b'\x4c\x8d\x0d' + bytes(4) + b'\xe9' + bytes(4)
        rows = [(3, 'boom_batch_vtable7'), (10, 'boom_batch_vconstraints_' + LABEL),
                (15, 'boom_batch_virtual_invoke')]
        obj = Object(code, {LABEL: 0}, rows)
        self.assertEqual(C.adapters(obj, {LABEL: SITE})['relocations'], 3)
        for at in (2, 4, 9, 14):
            obj.code = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
            with self.subTest(at=at), self.assertRaises(ValueError):
                C.adapters(obj, {LABEL: SITE})
        obj.code = code
        with self.assertRaises(ValueError):
            C.adapters(obj, {LABEL: dict(SITE, table=8)})
        obj.records.pop()
        with self.assertRaises(ValueError):
            C.adapters(obj, {LABEL: SITE})

    def test_callback_imports_match_every_call_to_its_method_and_bytecode_order(self):
        other = 'boom_batch_call_5_17_182'
        sites = {LABEL: SITE, other: dict(SITE, label=other, constant=17, opcode=182)}
        obj = Object(b'\xe8\0\0\0\0' * 2, {'boom_m1_body': 0}, [(6, other), (1, LABEL)])
        rows = [dict(caller=1, PC=6, end_PC=9, label=other, opcode=182),
                dict(caller=1, PC=0, end_PC=5, label=LABEL, opcode=185)]
        self.assertEqual(C.callers(obj, rows, sites), dict(callers=1, calls=2, sites=2))
        for change in (dict(PC=11, end_PC=16), dict(end_PC=3), dict(caller=2)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                C.callers(obj, [rows[0], dict(rows[1], **change)], sites)
        obj.public['boom_m2_body'] = ('boom_m2_body', 3, 1, 32, 2)
        with self.assertRaises(ValueError):
            C.callers(obj, rows, sites)

    def test_callback_imports_bind_generated_body_to_installed_original_pair(self):
        records = [dict(contract=dict(implementation_member=dict(method=1), binding_label='factory', sam_name='run'),
                        methods=[{}, {}, dict(name='run', id=9)])]
        methods = Object(b'\xc3\xc3', {'boom_m1': 0, 'boom_m1_body': 1}, [])
        fac = Object(b'\xc3\xe8\0\0\0\0', {'factory': 0, 'boom_m9_body': 1}, [(2, 'boom_m1')])
        self.assertEqual(C.forwarders(fac, records, methods)['forwarders'], 1)
        with self.assertRaises(ValueError):
            C.forwarders(fac, records * 2, methods)
        fac.code = b'\xc3\xe9\0\0\0\0'
        with self.assertRaises(ValueError):
            C.forwarders(fac, records, methods)
        fac.code = b'\xc3\xe8\0\0\0\0'
        del methods.public['boom_m1_body']
        with self.assertRaises(ValueError):
            C.forwarders(fac, records, methods)


class Dynamic(unittest.TestCase):
    def setUp(self):
        self.host = dict(id=0, method_ids=[1, 7], name='app/F', access=1,
                         origin=dict(loader='app', sha256='class'))
        self.impl = dict(owner='app/F', name='f', descriptor='()V', reference_kind=6, interface=False)
        self.bootstrap = dict(owner='B', name='metafactory', descriptor='desc', reference_kind=6, interface=False)
        self.raw = SimpleNamespace(cp=[None, (18, (0, 1)), (16,), (15,), (16,), (15,)],
                                   bootstraps=[(5, [2, 3, 4])],
                                   methods=[dict(name='caller', descriptor='()V'), self.impl])
        self.constants = SimpleNamespace(BOOTSTRAP='B', DESCRIPTOR='desc',
                                         handle=lambda raw, i: {5: self.bootstrap, 3: self.impl}[i])
        self.src = SimpleNamespace(lookup=lambda loader, name: self.host, classes=[self.host], raw=lambda cls: self.raw)
        self.bytes = b'\xba\0\x01\0\0' * 2
        self.target_flags = 9

        def method(src, host, slot, selected):
            uid = host['method_ids'][slot]
            flags = self.target_flags if slot else 9
            target = dict(self.raw.methods[slot], UID=uid, Code_SHA256='code', access=flags,
                          already_selected_Code=str(uid) in selected)
            return target, self.raw, None if flags & 0x500 else dict(bytes=self.bytes)

        ir = SimpleNamespace(stream=lambda code: [dict(pc=i, next=i+5, opcode=186, operand=dict(Constant=1))
                                                  for i in (0, 5)])
        self.entry = SimpleNamespace(STATIC=SimpleNamespace(C=self.constants),
                                     D=SimpleNamespace(CODE=SimpleNamespace(_method=method, IR=ir)),
                                     _requests=lambda ms: [dict(method_id=m['UID']) for m in ms],
                                     _load=lambda name: SimpleNamespace(OWNER='S', BOOTSTRAPS={'concat': 'desc'}))
        fact = dict(class_id=0, source_sha256='class', code_sha256='code', name='caller', descriptor='()V')
        self.label = 'boom_batch_call_0_1_186'
        self.projection = dict(verified=True, linked=False, executed=False, missing_initializers=[],
                               methods={'1': fact}, unresolved_imports=[self.label, 'boom_class3'],
                               walk=dict(missing_ids=[], other={self.label: [1]}))
        self.objects = [Object(b'\xe8\0\0\0\0' * 2, {'boom_m1_body': 0},
                               [(1, self.label), (6, self.label)]) for _ in range(2)]

    def plan(self, available=None, selected=None):
        return C.dynamic_requests(self.entry, self.src, dict(selected_methods=selected or {}),
                                  self.projection, self.objects, available=available or {})

    def test_callback_imports_dynamic_prefetch_deduplicates_code_but_preserves_both_calls(self):
        result = self.plan()
        self.assertEqual(result['compiler_requests'], [dict(method_id=7)])
        self.assertEqual(result['sites'][self.label]['positions'], [dict(caller=1, PC=0), dict(caller=1, PC=5)])
        self.assertFalse(result['runtime_admission_complete'] or result['linked'] or result['executed'])
        self.assertFalse(self.plan({7: dict(method_id=7)})['compiler_requests'])
        self.assertFalse(self.plan(selected={'7': {}})['compiler_requests'])
        with self.assertRaises(ValueError):
            self.plan({7: dict(method_id=8)})

    def test_callback_imports_dynamic_prefetch_private_lookup_target_only(self):
        self.impl['reference_kind'] = 7
        self.target_flags = 0x1002
        self.assertEqual(self.plan()['compiler_requests'], [dict(method_id=7)])
        for flags in (1, 0x102, 0x402, 4):
            self.target_flags = flags
            self.assertFalse(self.plan()['compiler_requests'])
        self.target_flags = 0x1002
        self.impl.update(owner='app/Base')
        self.assertEqual(self.plan()['sites'][self.label]['deferred'], 'requires-special-resolution')
        self.impl.update(owner='app/F', interface=True)
        self.assertFalse(self.plan()['compiler_requests'])
        self.impl.update(interface=False, name='<init>')
        self.assertFalse(self.plan()['compiler_requests'])

    def test_callback_imports_dynamic_refuse_wrong_pc_handle_or_secondary_object(self):
        self.impl['reference_kind'] = 5
        with self.assertRaises(ValueError):
            self.plan()
        self.target_flags = 1
        self.assertEqual(len(self.plan()['compiler_requests']), 1)
        saved = self.bytes
        self.bytes = self.bytes[:-1] + b'\1'
        with self.assertRaises(ValueError):
            self.plan()
        self.bytes = saved
        self.objects[1].records.pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_callback_imports_dynamic_do_not_compile_native_unknown_or_concat_bootstraps(self):
        self.target_flags = 0x109
        self.assertEqual(self.plan()['sites'][self.label]['deferred'], 'no-original-code')
        self.bootstrap.update(owner='S', name='concat')
        self.assertTrue(self.plan()['sites'][self.label]['string_concat'])
        self.bootstrap['descriptor'] = 'other'
        result = self.plan()
        self.assertEqual(result['sites'][self.label]['deferred'], 'unsupported-bootstrap')
        self.assertFalse(result['compiler_requests'] or result['full_game_ready'])
