"""Original selector, constructor, callback and complete receiver queue tests."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import tempfile
from zipfile import ZipFile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'compiler_queue', Path(__file__).resolve().parents[1] / 'scripts/original-compiler-queue.py')
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


class CompilerQueue(unittest.TestCase):
    def setUp(self):
        raw = SimpleNamespace(name='example/Owner', methods=[], code=lambda m: m['code'])
        cls = dict(id=0, name=raw.name, origin=dict(sha256='a' * 64), method_ids=[])
        self.sources = SimpleNamespace(classes=[cls], raw=lambda c: raw)
        self.methods = raw.methods
        self.jobs = {}
        for uid in range(1, 8):
            name = '<init>' if uid == 2 else 'f' + str(uid)
            method = dict(name=name, descriptor='()V', access=1, code=dict(bytes=b'\xb1'))
            raw.methods.append(method)
            cls['method_ids'].append(uid)
            self.jobs[uid] = dict(class_id=0, method_id=uid, name=name, descriptor='()V',
                                  class_sha256='a' * 64, code_sha256=sha256(b'\xb1').hexdigest())
        self.selected = {'1': {}}
        self.cohort = dict(requests=[self.jobs[3]], requires_replay=[self.jobs[2]], deferred={})
        self.callbacks = dict(requests=[self.jobs[4], self.jobs[3]])
        self.dispatch = dict(
            linked=False, executed=False, receiver_pruning=False, actual_graph_installed=False,
            tables={}, records={}, ready=[], retained=[2], missing={}, requests=[self.jobs[5]], native={})
        for i, targets in [(1, [1, 5, 5]), (2, [3, 5, 6, 7])]:
            rows = [dict(receiver=j, target=uid, error=0) for j, uid in enumerate(targets)]
            self.dispatch['tables'][str(i)] = dict(id=i, diagnostic=None, array_target=None, array_error=13,
                                                   interface=True, resolved_method=1, rows=rows)
            self.dispatch['missing'][str(i)] = sorted(set(targets) - {1})
            self.dispatch['records'][str(i)] = dict(table=i)

    def prepare(self):
        return Q.prepare(self.sources, self.selected, self.cohort, self.callbacks, self.dispatch)

    def _adapters(self, *, array=6, regular=5, number=0, diagnostic=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'index.zip'
        rows = [dict(receiver=11, target=regular, error=0), dict(receiver=12, target=1, error=0)]
        table = dict(id=number, diagnostic=diagnostic, rows=rows, array_target=array, array_error=0)
        with ZipFile(path, 'w') as archive:
            sites = [dict(label=label, table=0, diagnostic=None) for label in ('first', 'second')]
            archive.writestr('sites.jsonl', '\n'.join(map(json.dumps, sites)))
            archive.writestr('tables.jsonl', json.dumps(table))
        self.sources.summary = dict(dispatch=dict(index=Q.DISPATCH.T.A.artifact(path)))
        return dict(linked=False, executed=False, procedures={},
                    deferred_whole_sites={name: dict(table=0, absent=[5, 6]) for name in ('first', 'second')},
                    unselected_for_deferred=[5, 6])

    def _combined(self, **kwargs):
        return Q.prepare(self.sources, self.selected, self.cohort, self.callbacks, self.dispatch, **kwargs)

    def test_shared_cached_implementations_and_array_receiver(self):
        result = self._combined(adapters=self._adapters())
        self.assertEqual(result['retained_only'], [7])
        self.assertEqual(result['origins'][5], ['virtual', 'cached_virtual'])
        self.assertEqual(result['origins'][6], ['virtual', 'cached_virtual'])
        self.assertEqual([r['method_id'] for part in result['batches'] for r in part], list(range(2, 8)))

    def test_cached_native_receiver_is_never_a_bytecode_request(self):
        self.methods[5].update(access=0x101, code=None)
        result = self._combined(adapters=self._adapters())
        self.assertEqual(set(result['native']), {6})
        self.assertNotIn(6, result['origins'])

    def test_cached_sites_must_keep_complete_targets(self):
        for changes in ({'array': 4}, {'regular': 6}, {'number': 1}, {'diagnostic': 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self._combined(adapters=self._adapters(**changes))
        for mutate in (lambda a: a['unselected_for_deferred'].pop(),
                       lambda a: a['deferred_whole_sites']['first']['absent'].pop(),
                       lambda a: a['procedures'].update(second='partial'),
                       lambda a: a.update(linked=True)):
            adapters = self._adapters()
            mutate(adapters)
            self.assertRaises(ValueError, self._combined, adapters=adapters)

    def test_shared_array_clone_caller_is_compiled_only_once(self):
        origins = {label: dict(callers=[1, 4, 7], missing=[4, 7]) for label in ('a', 'b')}
        clones = dict(origins=origins, requests=[self.jobs[4], self.jobs[7]])
        with patch.object(Q.DISPATCH.A, '_replay_clone_site', return_value=dict(caller_methods=[1, 4, 7])):
            result = self._combined(clones=clones)
        self.assertEqual(result['origins'][4], ['callback', 'array_clone'])
        self.assertEqual(result['origins'][7], ['array_clone', 'virtual'])
        self.assertEqual(result['retained_only'], [6])
        self.assertEqual(sum(len(b) for b in result['batches']), 6)

    def test_array_clone_plan_cannot_lose_or_change_an_original_caller(self):
        clones = dict(origins={'a': dict(callers=[1, 4], missing=[4])}, requests=[self.jobs[4]])
        with patch.object(Q.DISPATCH.A, '_replay_clone_site', return_value=dict(caller_methods=[1, 4])):
            for mutate in (lambda c: c['origins']['a']['callers'].pop(),
                           lambda c: c['origins']['a']['missing'].clear(),
                           lambda c: c['requests'].clear(),
                           lambda c: c['requests'][0].update(name='other')):
                changed = deepcopy(clones)
                mutate(changed)
                self.assertRaises(ValueError, self._combined, clones=changed)

    def test_existing_tables_do_not_hide_targets_or_repeat_shared_implementations(self):
        before = deepcopy((self.selected, self.cohort, self.callbacks, self.dispatch))
        result = self.prepare()
        self.assertEqual([[r['method_id'] for r in part] for part in result['batches']], [[2, 3, 4, 5], [6, 7]])
        self.assertEqual(result['origins'][3], ['method', 'callback', 'virtual'])
        self.assertEqual(result['retained_only'], [6, 7])
        self.assertEqual(before, (self.selected, self.cohort, self.callbacks, self.dispatch))
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])

    def test_replay_only_constructor_is_compiled_once_even_when_also_requested_by_a_site(self):
        self.cohort['requests'].append(self.jobs[2])
        plan = self.prepare()
        self.assertEqual(plan['origins'][2], ['method', 'constructor'])
        self.assertEqual(sum(r['method_id'] == 2 for g in plan['batches'] for r in g), 1)
        self.cohort['requires_replay'] = [self.jobs[4]]
        self.assertRaisesRegex(ValueError, 'original constructor', self.prepare)

    def test_native_target_of_retained_table_never_enters_bytecode_queue(self):
        self.methods[-1].update(access=0x101, code=None)
        plan = self.prepare()
        self.assertEqual(plan['retained_only'], [6])
        self.assertNotIn(7, plan['origins'])
        self.assertEqual(plan['native'][7], dict(class_id=0, name='f7', descriptor='()V'))

    def test_duplicate_code_conflicts_and_unavailable_declarations_are_rejected(self):
        for bad in (dict(self.jobs[3], code_sha256='b' * 64), self.jobs[4], self.jobs[1],
                    dict(self.jobs[4], method_id=30)):
            self.callbacks['requests'] = [self.jobs[4], bad]
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.prepare()

    def test_unknown_or_changed_code_cannot_be_requested(self):
        self.methods[3]['code'] = dict(bytes=b'\x00\xb1')
        self.assertRaisesRegex(ValueError, 'Class or Code', self.prepare)
        self.methods[3].update(access=0x401, code=None)
        self.assertRaisesRegex(ValueError, 'Java implementation', self.prepare)

    def test_reject_lost_tables_changed_targets_and_premature_ready_sites(self):
        for key, value in [('records', {}), ('requests', []), ('ready', ['1']), ('receiver_pruning', True),
                           ('retained', [2, 2]), ('missing', {'1': [5], '2': [3, 5]})]:
            original = self.dispatch[key]
            self.dispatch[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
            self.dispatch[key] = original
        self.dispatch['tables']['2']['rows'].reverse()
        self.assertRaisesRegex(ValueError, 'reordered receiver', self.prepare)

    def test_partitioning_respects_count_and_encoded_size(self):
        with patch.object(Q.REPLAY, 'MAX_REQUESTS', 2):
            self.assertEqual([len(part) for part in self.prepare()['batches']], [2, 2, 2])
        budget = max(len(Q.REPLAY._encoded([r])) for r in self.jobs.values())
        with patch.object(Q.REPLAY, 'MAX_REQUEST_BYTES', budget):
            self.assertEqual([len(part) for part in self.prepare()['batches']], [1] * 6)


    def compile(self, index, rows):
        methods, units = [], []
        for r in reversed(rows):
            uid = r['method_id']
            digest = sha256(str(uid).encode()).hexdigest()
            methods.append(dict(UID=uid, Class=0, declared_slot=uid - 1, access=1, name=r['name'],
                                descriptor=r['descriptor'], Class_SHA256=r['class_sha256'],
                                Code_hex='b1', Code_SHA256=r['code_sha256'], assembly_SHA256=digest))
            units.append(dict(UID=uid, exports=[f'boom_m{uid}', f'boom_m{uid}_body'], complete_COFF_equal=True,
                              assembly=dict(digest=dict(sha256=digest)), canonical_assembly=dict(digest=dict(sha256=digest)),
                              object=dict(path=f'{uid}.obj'), canonical_object=dict(path=f'{uid}-check.obj')))
        pending = dict(verified=True, linked=False, executed=False, actual_graph_installed=False)
        replay = dict(pending, Source_only=True, nominal_ids_unchanged=True, original_methods=methods, failed_methods=[])
        machine = dict(pending, complete_COFF_equal=True, assembly_emitted=len(rows), units=units)
        return replay, machine

    def test_replay_mixed_partitions_in_queue_order(self):
        plan = self.prepare()
        before = deepcopy(plan)
        result = Q.replay_batches(self.sources, plan, self.compile)
        self.assertEqual(result['batch_sizes'], [4, 2])
        self.assertEqual(result['added'], [2, 3, 4, 5, 6, 7])
        for key in ('original_methods', 'units'):
            self.assertEqual([m['UID'] for m in result[key]], result['added'])
        self.assertEqual(result['origins'][3], ['method', 'callback', 'virtual'])
        self.assertEqual(plan, before)
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])

    def test_late_failure_prevents_partial_candidate(self):
        plan = self.prepare()
        calls = []

        def fail_last(index, requests):
            calls.append(index)
            r, m = self.compile(index, requests)
            if index:
                r['failed_methods'].append(r['original_methods'].pop())
            return r, m

        self.assertRaises(ValueError, Q.replay_batches, self.sources, plan, fail_last)
        self.assertEqual(calls, [0, 1])
        self.assertEqual(plan, self.prepare())

    def test_no_unknown_or_repeated_method_before_compiling(self):
        for key in ('origins', 'deferred', 'native', 'batches'):
            plan = self.prepare()
            if key == 'batches':
                plan[key][0].append(self.jobs[4])
            elif key == 'origins':
                del plan[key][4]
            else:
                plan[key][4] = {}
            with self.subTest(key=key), self.assertRaises(ValueError):
                Q.replay_batches(self.sources, plan, lambda *_: self.fail('unqualified partition'))

    def test_replay_reopens_class_slot_and_code(self):
        for field, value in [('access', 9), ('Class', 1), ('declared_slot', 0), ('Code_hex', '00b1'),
                             ('Code_SHA256', '4' * 64), ('Class_SHA256', '6' * 64)]:
            def corrupt(index, requests):
                replay, machine = self.compile(index, requests)
                replay['original_methods'][0][field] = value
                return replay, machine

            with self.subTest(field=field), self.assertRaises(ValueError):
                Q.replay_batches(self.sources, self.prepare(), corrupt)

    def test_replay_checks_both_objects_and_assembly(self):
        for field, value in [('UID', 2), ('complete_COFF_equal', False), ('exports', ['boom_m5']),
                             ('canonical_assembly', dict(digest=dict(sha256='a' * 64))),
                             ('canonical_object', dict(path='5.obj'))]:
            def corrupt(index, requests):
                replay, machine = self.compile(index, requests)
                machine['units'][0][field] = value
                return replay, machine

            with self.subTest(field=field), self.assertRaises(ValueError):
                Q.replay_batches(self.sources, self.prepare(), corrupt)


class NativeRepresentatives(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='bootstrap', sha256='a' * 64)
        owner = dict(id=0, name='p/Owner', origin=origin, access=0x31, method_ids=[12])
        caller = dict(id=1, name='p/Caller', origin=dict(origin, sha256='b' * 64), method_ids=[17, 19])
        self.native = dict(name='nativeCall', descriptor='()V', access=0x101)
        self.member = dict(owner=owner['name'], name='nativeCall', descriptor='()V', interface=False)
        self.cls = owner
        self.codes = [bytes.fromhex('2ab60001b1'), bytes.fromhex('2ab600022ab60002b1')]
        self.cp = [None, (10, ()), (10, ())]
        raws = [SimpleNamespace(name=owner['name'], methods=[self.native], code=lambda m: None),
                SimpleNamespace(name=caller['name'], methods=[dict(access=1, slot=i) for i in (0, 1)],
                                member=lambda cp: self.member, cp=self.cp,
                                code=lambda m: dict(bytes=self.codes[m['slot']]))]
        self.sources = SimpleNamespace(classes=[owner, caller], raw=lambda c: raws[c['id']],
                                       lookup=lambda loader, name: owner)
        target = dict(id=12, name='nativeCall', descriptor='()V', stage='declaration',
                      code_sha256=None, assembly_emitted=False, assembly_unit=None)
        binding = dict(label='boom_m12', kind='native_declaration', caller_class=1, caller_method=17,
                       constant=1, opcode=182, descriptor='()V', implemented=False, resolved_method=12)
        self.first = dict(kind='method', class_id=0, method=target, source_sha256=origin['sha256'],
                          binding=binding, symbol=binding['label'])
        self.last = dict(self.first, binding=dict(binding, caller_method=19, constant=2))

    def check(self):
        return Q.check_frontiers(self.sources, [self.first], [self.last], [19])

    def test_new_representative_checks_every_occurrence(self):
        before = deepcopy((self.first, self.last))
        change, = self.check()
        self.assertEqual((change['before']['PCs'], change['after']['PCs']), ([1], [1, 5]))
        self.assertEqual(change['after']['code_sha256'], sha256(self.codes[1]).hexdigest())
        self.assertEqual(before, (self.first, self.last))

    def test_static_native_still_needs_a_matching_original_invokestatic(self):
        self.native['access'] |= 8
        for row in (self.first, self.last):
            row['binding']['opcode'] = 184
        self.assertRaises(ValueError, self.check)
        self.codes = [bytes.fromhex('b80001b1'), bytes.fromhex('b80002b1')]
        self.assertEqual(self.check()[0]['after']['PCs'], [0])

    def test_no_overridable_native_or_new_static_target(self):
        self.cls['access'] &= ~0x10
        self.assertRaises(ValueError, self.check)
        self.native['access'] |= 0x10
        self.assertEqual(self.check()[0]['symbol'], 'boom_m12')
        self.last['binding']['opcode'] = 184
        self.assertRaises(ValueError, self.check)

    def test_reject_different_loader_or_symbolic_owner(self):
        self.member['owner'] = 'p/Other'
        self.assertRaises(ValueError, self.check)
        self.member['owner'] = self.cls['name']
        self.sources.lookup = lambda loader, name: dict(self.cls, id=2)
        self.assertRaises(ValueError, self.check)

    def test_changed_native_binding_or_declaration(self):
        for name, value in [('implemented', True), ('constant', 1), ('descriptor', '(I)V'),
                            ('resolved_method', 99), ('caller_method', 5)]:
            changed = dict(self.last, binding=dict(self.last['binding'], **{name: value}))
            with self.subTest(name=name), self.assertRaises(ValueError):
                Q.check_frontiers(self.sources, [self.first], [changed], [])
        self.native['access'] = 1
        self.assertRaises(ValueError, self.check)

    def test_unchanged_sites_keep_multiplicity_and_native_declarations(self):
        site = dict(kind='invokedynamic', symbol='separate')
        check = Q.check_frontiers
        self.assertEqual(check(self.sources, [site], [site, self.first], []), [])
        self.assertRaises(ValueError, check, self.sources, [site, site], [site], [])
        self.assertRaises(ValueError, check, self.sources, [self.first], [], [12])
        self.assertRaises(ValueError, check, self.sources, [self.first], [self.last, self.last], [])
        code = dict(kind='method', symbol='boom_m17',
                    method=dict(id=17, stage='operand_verification', code_sha256='a' * 64))
        self.assertEqual(check(self.sources, [code], [], [17]), [])
        self.assertRaises(ValueError, check, self.sources, [code], [code], [17])

    def inherited_static(self):
        self.native['access'] = 0x10c
        self.cls['access'] = 0x21
        self.cls['origin']['source_id'] = 'jdk:java.desktop'
        host = self.sources.classes[1]
        host['origin']['source_id'] = self.cls['origin']['source_id']
        host.update(access=0x21, name='q/Sub', superclass='p/Middle')
        middle = dict(id=2, name='p/Middle', origin=dict(self.cls['origin'], sha256='c' * 64),
                      access=0x21, superclass=self.cls['name'], method_ids=[23])
        self.sources.classes.append(middle)
        self.member['owner'] = host['name']
        parent_raw, caller_raw = self.sources.raw(self.cls), self.sources.raw(host)
        parent_raw.access = self.cls['access']
        caller_raw.name, caller_raw.parent, caller_raw.access = host['name'], middle['name'], host['access']
        for method in caller_raw.methods:
            method.update(name='caller' + str(method['slot']), descriptor='()V')
        middle_raw = SimpleNamespace(name=middle['name'], access=middle['access'], parent=self.cls['name'],
                                     methods=[dict(name='nativeCall', descriptor='(I)V')])
        self.sources.raw = lambda c: [parent_raw, caller_raw, middle_raw][c['id']]
        self.sources.lookup = lambda loader, name: next((c for c in self.sources.classes
                                                         if c['name'] == name), None)
        for row in (self.first, self.last):
            row['binding']['opcode'] = 184
        self.codes = [bytes.fromhex('b80001b1'), bytes.fromhex('b80002b80002b1')]
        return host, middle, caller_raw, middle_raw

    def test_inherited_static_checks_full_superclass_chain(self):
        host, middle, raw, parent = self.inherited_static()
        change, = self.check()
        self.assertEqual(change['after']['PCs'], [0, 3])
        raw.parent = host['superclass'] = self.cls['name']
        self.assertEqual(self.check(), [change])

    def test_hidden_static_declaration_at_any_depth(self):
        host, middle, raw, parent = self.inherited_static()
        parent.methods[0]['descriptor'] = '()V'
        self.assertRaises(ValueError, self.check)
        parent.methods[0]['descriptor'] = '(I)V'
        raw.methods[0]['name'] = 'nativeCall'
        self.assertRaises(ValueError, self.check)

    def test_protected_reference_requires_own_symbolic_class(self):
        host, middle, raw, parent = self.inherited_static()
        for name in (self.cls['name'], middle['name'], 'q/Other'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.member['owner'] = name
                self.check()

    def test_mismatched_superclass_and_cyclic_hierarchy(self):
        host, middle, raw, parent = self.inherited_static()
        for name in ('no/Parent', host['name'], middle['name']):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parent.parent = middle['superclass'] = name
                self.check()
        parent.parent = self.cls['name']
        self.assertRaises(ValueError, self.check)

    def test_inherited_static_rejects_changed_loader_and_generated_owner(self):
        host, middle, raw, parent = self.inherited_static()
        for key, value in [('loader', 'other'), ('source_id', 'other'), ('generated', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                middle['origin'] = dict(host['origin'], **{key: value})
                self.check()

    def test_no_interface_or_final_superclass_substitution(self):
        host, middle, raw, parent = self.inherited_static()
        for access in (0x201, 0x31):
            with self.subTest(access=access), self.assertRaises(ValueError):
                parent.access = middle['access'] = access
                self.check()
        parent.access = middle['access'] = 0x21
        self.sources.raw(self.cls).access = self.cls['access'] = 0x31
        self.assertRaises(ValueError, self.check)
