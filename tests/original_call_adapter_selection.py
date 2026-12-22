"""Exercise selection of call adapters across multiple original Java methods."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-call-adapter-selection.py'
spec = importlib.util.spec_from_file_location('call_adapter_selection', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
READY = M._load('original-ready-batch')


def method(uid, cid, sites):
    body, bindings, pcs = bytearray(), [], []
    for cp, opcode in sites:
        pcs.append(len(body))
        body.extend([opcode, cp >> 8, cp & 255])
        if opcode in (185, 186):
            body.extend([1 if opcode == 185 else 0, 0])
        bindings.append(dict(label=f'boom_batch_call_{cid}_{cp}_{opcode}', caller_method=uid,
                             caller_class=cid, constant=cp, descriptor='()V', opcode=opcode,
                             dispatch={'interface': opcode == 185}, resolved_method=90,
                             kind='invokedynamic' if opcode == 186 else 'virtual_dispatch'))
    pcs.append(len(body))
    body.append(177)
    return dict(UID=uid, Class=cid, Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest(),
                Class_SHA256='class-' + str(cid), bindings=bindings, emitted_PCs=pcs)


class AdapterCalls(unittest.TestCase):
    def failed_resolution(self, opcode=185):
        code = bytes.fromhex('2ab40001') + (bytes.fromhex('b900090100') if opcode == 185
                                             else bytes.fromhex('b20009')) + bytes.fromhex('b6000ab1')
        row = method(7, 30, [(9, opcode)])
        row.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                   original_handlers=[], emitted_PCs=[0, 1, 4])
        row['bindings'][0].update(kind='missing_class_resolution', implemented=False,
                                  label=f'boom_batch_missing_class_30_9_{opcode}')
        return row

    def test_terminal_resolution_keeps_unreachable_calls_out_of_adapter_inventory(self):
        ordinary = method(8, 30, [(10, 182)])
        for opcode in (178, 185):
            _, positions = M.requests([self.failed_resolution(opcode), ordinary], ['boom_batch_call_30_10_182'])
            self.assertEqual([p['caller'] for p in positions], [8])

    def test_incomplete_caller_cannot_hide_a_branch_handler_or_missing_pc(self):
        base = self.failed_resolution()
        branch = bytes.fromhex('2aa70003b900090100b6000ab1')
        for change in (dict(original_handlers=[dict(target=9)]), dict(emitted_PCs=[0, 4]),
                       dict(Code_hex=branch.hex(), Code_SHA256=sha256(branch).hexdigest())):
            self.assertRaisesRegex(ValueError, 'Incomplete caller', M.requests,
                                   [dict(base, **change)], ['boom_batch_call_30_10_182'])

    def test_terminal_binding_must_be_owned_by_original_caller_and_pc(self):
        for change in (dict(caller_method=8), dict(implemented=True), dict(constant=8), dict(label='wrong')):
            row = self.failed_resolution()
            row['bindings'][0].update(change)
            self.assertRaisesRegex(ValueError, 'terminal resolution', M.requests,
                                   [row], ['boom_batch_call_30_10_182'])

    def test_index_one_scan_per_method_including_unselected_callers(self):
        a = method(7, 30, [(9, 182), (9, 185), (9, 182)])
        b = method(8, 30, [(9, 182)])
        raw = SimpleNamespace(methods=[a, b, None],
                              code=lambda m: dict(bytes=bytes.fromhex(m['Code_hex'])) if m else None)
        host = dict(method_ids=[7, 8, 9])
        wanted = {(182, 9), (185, 9), (182, 10)}
        with patch.object(M.T.C.I, 'stream', wraps=M.T.C.I.stream) as scan:
            hits = M.T._callers(host, raw, wanted)
        self.assertEqual(scan.call_count, 2)
        self.assertEqual(hits[182, 9], [(7, a, [0, 8], a['Code_SHA256']), (8, b, [0], b['Code_SHA256'])])
        self.assertEqual(hits[185, 9], [(7, a, [3], a['Code_SHA256'])])
        self.assertEqual(hits[182, 10], [])
        host['method_ids'].pop()
        self.assertRaises(ValueError, M.T._callers, host, raw, wanted)

    def setUp(self):
        self.a = method(7, 30, [(9, 182), (9, 182), (11, 185), (27, 186)])
        self.b = method(8, 30, [(9, 182)])
        self.labels = sorted({b['label'] for b in self.a['bindings']})

    def test_shared_symbol_keeps_all_original_positions(self):
        rows, positions = M.requests([self.a, self.b], self.labels)
        self.assertEqual(rows['boom_batch_call_30_9_182']['callers'], {7, 8})
        self.assertEqual([(p['caller'], p['PC'], p['end_PC']) for p in positions],
                         [(7, 0, 3), (7, 3, 6), (7, 6, 11), (7, 11, 16), (8, 0, 3)])

    def test_ignore_already_linked_sites(self):
        rows, positions = M.requests([self.a], ['boom_batch_call_30_27_186'])
        self.assertEqual(len(rows), 1)
        self.assertEqual([(p['PC'], p['opcode']) for p in positions], [(11, 186)])

    def test_missing_duplicate_or_unrelated_requests(self):
        for names in ([], self.labels * 2, [*self.labels, 'boom_m41']):
            with self.subTest(names=names):
                self.assertRaises(ValueError, M.requests, [self.a], names)
        self.assertRaises(ValueError, M.requests, [self.a, self.a], self.labels)

    def test_binding_multiplicity(self):
        for count in (0, 1, 3):
            caller = deepcopy(self.a)
            caller['bindings'][:2] = [caller['bindings'][0]] * count
            with self.subTest(count=count):
                self.assertRaises(ValueError, M.requests, [caller], self.labels)

    def test_reject_moved_or_conflicting_binding(self):
        for key, value in [('constant', 12), ('caller_class', 8), ('caller_method', 7), ('opcode', 185),
                           ('kind', 'invokedynamic'), ('descriptor', '()I'), ('resolved_method', 91),
                           ('dispatch', {'interface': True})]:
            with self.subTest(key=key), patch.dict(self.b['bindings'][0], {key: value}):
                self.assertRaises(ValueError, M.requests, [self.a, self.b], self.labels)

    def test_class_code_and_position_identity(self):
        for key, value in [('Class_SHA256', 'other'), ('Code_hex', 'b1'), ('emitted_PCs', [0])]:
            with self.subTest(key=key), patch.dict(self.b, {key: value}):
                self.assertRaises(ValueError, M.requests, [self.a, self.b], self.labels)

    def test_concat_index_requires_one_record_per_requested_site(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(M.T.A, 'checked', side_effect=Path):
            archive = Path(tmp) / 'index.zip'
            for names in (['unused'], ['name', 'name'], ['unused', 'name']):
                with ZipFile(archive, 'w') as f:
                    f.writestr('sites.jsonl', ''.join(json.dumps(dict(label=n)) + '\n' for n in names))
                if names.count('name') == 1:
                    self.assertEqual(M._concat_sites({'index': archive}, {'name'}), {'name': dict(label='name')})
                else:
                    self.assertRaises(ValueError, M._concat_sites, {'index': archive}, {'name'})


class ArrayClones(unittest.TestCase):
    def setUp(self):
        self.method = method(7, 30, [(9, 182), (9, 182)])
        for b in self.method['bindings']:
            b.pop('dispatch')
            b.update(kind='array_clone', resolved_method=None, descriptor=M.CLONE_DESC, array_type=81)
        self.label = self.method['bindings'][0]['label']
        self.site = dict(label=self.label, caller_class=30, class_sha256='class-30', opcode=182,
                         caller_methods=[7], descriptor=M.CLONE_DESC, array_type=81, constant=9, assembly_unit=0)
        self.units = [dict(UID=7, imports=[self.label]), dict(UID=8, imports=[])]
        self.member = dict(owner='[J', interface=False, name='clone', descriptor=M.CLONE_DESC)
        self.raw = SimpleNamespace(cp=[None] * 9 + [(10, 0)], member=lambda _: self.member,
                                   methods=[dict(name='copy', descriptor='()V', access=1)],
                                   code=lambda _: dict(bytes=bytes.fromhex(self.method['Code_hex'])))
        host = dict(id=30, method_ids=[7], origin=dict(loader='test-loader', sha256='class-30'))
        self.sources = SimpleNamespace(classes={30: host}, raw=lambda _: self.raw,
                                       ty=lambda loader, name: dict(id=81) if (loader, name) == ('test-loader', '[J') else None,
                                       summary=dict(string_concat={}, dispatch={}, array_clone=dict(units=[dict(assembly='asm')])))
        self.previous = dict(dispatch_rows_pruned=False, **{key: {} for key in M.MAPS})
        self.previous['selected_methods'] = {'7': dict(class_id=30, name='copy', descriptor='()V',
            code_sha256=self.method['Code_SHA256'], source_sha256='class-30')}
        self.rows, self.positions = M.requests([self.method], [self.label])

    def test_request_every_unselected_clone_caller_once(self):
        digest = sha256(b'original test class').hexdigest()
        self.sources.classes[30]['origin']['sha256'] = self.site['class_sha256'] = digest
        self.previous['selected_methods']['7']['source_sha256'] = self.method['Class_SHA256'] = digest
        self.sources.classes[30]['method_ids'].append(8)
        self.raw.methods.append(dict(name='anotherCopy', descriptor='()V', access=1))
        self.site['caller_methods'].append(8)
        def collect():
            return READY.clone_requests(self.sources, self.previous, [self.method], [self.label])
        with patch.object(READY.ADAPTERS, '_clone_sites', return_value={self.label: self.site}):
            result = collect()
            self.assertEqual(result['origins'][self.label], dict(callers=[7, 8], missing=[8]))
            self.assertEqual(result['requests'], [dict(method_id=8, class_id=30, name='anotherCopy',
                descriptor='()V', class_sha256=digest, code_sha256=self.method['Code_SHA256'])])
            self.site['caller_methods'].pop()
            self.assertRaises(ValueError, collect)
            self.site['caller_methods'].append(8)
            self.previous['selected_methods']['7']['code_sha256'] = 'changed'
            self.assertRaises(ValueError, collect)

    def select(self, array_type=81):
        cache = SimpleNamespace(function=lambda path, name: M._clone_body(name, array_type))
        def difference(old, new):
            return dict(source_map_additions={k: {n: v for n, v in new[k].items() if n not in old[k]}
                                              for k in M.MAPS})
        with (patch.object(M, '_clone_sites', return_value={self.label: self.site}),
              patch.object(M.T.B, 'Sources', return_value=cache),
              patch.object(M.T.D, 'Dispatch', return_value=None),
              patch.object(M.T.A, 'checked', side_effect=lambda ref: ref),
              patch.object(M.T.A, 'source_difference', side_effect=difference)):
            return M.select(self.sources, self.previous, [self.method], [self.label])

    def test_repeated_calls_share_only_the_typed_clone_entry(self):
        old = deepcopy(self.previous)
        result = self.select()
        self.assertEqual(old, self.previous)
        self.assertEqual([r['PC'] for r in result['positions']], [0, 3])
        self.assertEqual(result['procedures'], {self.label: M._clone_body(self.label, 81)})
        self.assertEqual(set(result['additions']), {'selected_array_clone_contracts', 'selected_function_sha256'})
        self.assertIsNone(result['dispatch_data'])
        self.assertIsNone(result['concat_data'])
        self.assertEqual(M.clone_imports(result['additions']['selected_array_clone_contracts'],
                                        [self.method], self.units),
                         {'boom_batch_array_clone_pool', 'boom_t81', 'boom_array_clone'})

    def test_object_clone_and_wrong_component_are_rejected(self):
        for key, value in [('owner', 'java/lang/Object'), ('owner', '[I'), ('interface', True),
                           ('name', 'copy'), ('descriptor', '()[J')]:
            with self.subTest(key=key), patch.dict(self.member, {key: value}), self.assertRaises(ValueError):
                self.select()
        self.raw.cp[9] = (11, 0)
        self.assertRaises(ValueError, self.select)

    def test_real_selected_caller_and_cached_procedure_required(self):
        self.assertRaises(ValueError, self.select, 82)
        with patch.dict(self.previous['selected_methods']['7'], code_sha256='other'):
            self.assertRaises(ValueError, self.select)
        with patch.dict(self.site, caller_methods=[7, 8]):
            self.assertRaises(ValueError, self.select)
        with patch.dict(self.previous['selected_array_clone_contracts'], {self.label: self.site}):
            self.assertRaises(ValueError, self.select)

    def test_untyped_or_conflicting_binding_is_rejected(self):
        for key, value in [('array_type', None), ('array_type', True), ('array_type', -1), ('array_type', 82),
                           ('descriptor', '()V'), ('resolved_method', 8), ('opcode', 185)]:
            with self.subTest(key=key), patch.dict(self.method['bindings'][1], {key: value}), self.assertRaises(ValueError):
                M.requests([self.method], [self.label])

    def test_missing_and_unexpected_machine_caller(self):
        for unit, imports in [(0, []), (1, [self.label])]:
            with self.subTest(unit=unit), patch.dict(self.units[unit], imports=imports), self.assertRaises(ValueError):
                M.clone_imports({self.label: self.site}, [self.method], self.units)

    def replay_input(self):
        digest = sha256(b'caller class').hexdigest()
        self.raw.name = 'example/Copy'
        self.sources.classes[30].update(name=self.raw.name)
        self.sources.classes[30]['origin']['sha256'] = digest
        self.previous['selected_methods']['7']['source_sha256'] = self.method['Class_SHA256'] = digest
        self.previous['selected_array_clone_pool_sha256'] = M._digest(M.CLONE_POOL)
        native = path.parents[1] / 'native/runtime/array_clone.asm'
        contract = dict(pool_abi=1, heap_abi=1, runtime_map_abi=2, pool_unit=0,
                        kernel_sha256=sha256(native.read_bytes()).hexdigest())
        self.sources.summary['array_clone'].update(abi=1, context_bytes=32, contract=contract, index='index')

    def test_missing_clone_recovers_original_callers_and_array_type(self):
        self.replay_input()
        self.sources.classes[30]['method_ids'].append(8)
        self.raw.methods.append(dict(name='anotherCopy', descriptor='()V', access=1))
        site = M._replay_clone_site(self.sources, self.label)
        self.assertEqual(site['caller_methods'], [7, 8])
        self.assertEqual(site['array_type'], 81)
        self.assertTrue(site['from_original_code'])
        self.assertIsNone(site['assembly_unit'])
        self.assertRaises(ValueError, M._verify_clone, self.sources, self.previous, site,
                          self.rows[self.label])

    def test_unindexed_clone_uses_the_original_pool_and_typed_assembly(self):
        self.replay_input()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            pool = base / 'pool.asm'
            pool.write_text(M.CLONE_POOL, encoding='ascii')
            index = base / 'index.zip'
            with ZipFile(index, 'w') as archive:
                archive.writestr('sites.jsonl', '')
            with (patch.object(M.T.A, 'checked', side_effect={'index': index, 'asm': pool}.__getitem__),
                  patch.object(M.T.B, 'Sources', return_value=None),
                  patch.object(M.T.D, 'Dispatch', return_value=None),
                  patch.object(M.T.A, 'source_difference',
                               side_effect=lambda old, new: dict(source_map_additions={k: new[k] for k in M.MAPS}))):
                result = M.select(self.sources, self.previous, [self.method], [self.label])
                self.assertEqual(result['procedures'], {self.label: M._clone_body(self.label, 81)})
                self.assertEqual(result['inputs'], ['asm', 'index'])
                self.assertEqual([p['PC'] for p in result['positions']], [0, 3])
                self.assertNotIn(self.label, self.previous['selected_array_clone_contracts'])
                pool.write_text('invalid pool', encoding='ascii')
                self.assertRaisesRegex(ValueError, 'pool differs', M.select, self.sources, self.previous,
                                       [self.method], [self.label])

    def test_unindexed_clone_requires_original_class_member_and_invocation(self):
        self.replay_input()
        for label in ('boom_batch_call_030_9_182', 'boom_batch_call_30_9_185', 'boom_batch_call_31_9_182',
                      'boom_batch_call_30_8_182', 'boom_batch_call_30_65536_182'):
            with self.subTest(label=label):
                self.assertRaises(ValueError, M._replay_clone_site, self.sources, label)
        for key, value in [('owner', 'java/lang/Object'), ('owner', '[I'), ('interface', True),
                           ('name', 'copy'), ('descriptor', '()[J')]:
            with self.subTest(key=key), patch.dict(self.member, {key: value}), self.assertRaises(ValueError):
                M._replay_clone_site(self.sources, self.label)
        with patch.dict(self.sources.classes[30]['origin'], generated=True):
            self.assertRaises(ValueError, M._replay_clone_site, self.sources, self.label)
        self.raw.code = lambda _: dict(bytes=b'\xb1')
        self.assertRaisesRegex(ValueError, 'No original invocation', M._replay_clone_site, self.sources, self.label)

    def test_cached_clone_cannot_be_relabelled_as_replayed(self):
        self.replay_input()
        for change in (dict(assembly_unit=None), dict(assembly_unit=True), dict(assembly_unit=-1),
                       dict(assembly_unit=4), dict(from_original_code=True)):
            pool = SimpleNamespace(read_text=lambda _: M.CLONE_POOL)
            with (self.subTest(change=change), patch.object(M.T.A, 'checked', return_value=pool),
                  patch.object(M, '_indexed_sites', return_value={self.label: dict(self.site, **change)})):
                self.assertRaises(ValueError, M._clone_sites, self.sources, self.previous, {self.label}, [])

    def test_pool_hash_and_kernel_abi_are_required(self):
        native = path.parents[1] / 'native/runtime/array_clone.asm'
        spec = dict(pool_abi=1, heap_abi=1, runtime_map_abi=2, kernel_sha256=sha256(native.read_bytes()).hexdigest(),
                    pool_unit=0)
        self.sources.summary['array_clone'].update(contract=spec, abi=1, context_bytes=32, index='index')
        self.assertRaises(ValueError, M._clone_sites, self.sources, self.previous, {self.label}, [])
        self.previous['selected_array_clone_pool_sha256'] = M._digest(M.CLONE_POOL)
        for key, value in [('heap_abi', 0), ('runtime_map_abi', 1), ('kernel_sha256', 'stale')]:
            with self.subTest(key=key), patch.dict(spec, {key: value}), self.assertRaises(ValueError):
                M._clone_sites(self.sources, self.previous, {self.label}, [])


class ReceiverTables(unittest.TestCase):
    def setUp(self):
        self.previous = dict(dispatch_rows_pruned=False, **{k: {} for k in M.MAPS})
        self.methods = [method(12, 4, [(5, 182)]), method(13, 6, [(7, 182)])]
        self.sites = {}
        for caller in self.methods:
            binding = caller['bindings'][0]
            self.sites[binding['label']] = dict(binding, class_sha256=caller['Class_SHA256'], table=2,
                                                assembly_unit=0, diagnostic=None, caller_methods=[caller['UID']])
        self.table = dict(id=2, rows=[dict(receiver=10, target=90, error=0), dict(receiver=11, target=91, error=0)],
                          array_target=None, array_error=13)
        sources = dict(index='index', units=[dict(assembly='asm')])
        self.sources = SimpleNamespace(summary=dict(dispatch=sources, string_concat={}))
        self.reader = SimpleNamespace(site=self.sites.__getitem__, table=lambda _: self.table)

    def select(self, body=M._dispatch_body, checked=lambda ref: ref):
        cache = SimpleNamespace(function=lambda _, label: body(label, '2'))

        def delta(old, new):
            return dict(source_map_additions={k: {n: v for n, v in new[k].items() if n not in old[k]}
                                              for k in M.MAPS})

        with (patch.object(M.T.B, 'Sources', return_value=cache), patch.object(M.T.D, 'Dispatch', return_value=self.reader),
              patch.object(M.T.D, 'constraint_source', return_value='constraint'),
              patch.object(M.T.D, 'table_source', return_value='complete table'),
              patch.object(M.T.A, 'checked', side_effect=checked),
              patch.object(M.T.A, 'source_difference', side_effect=delta),
              patch.object(M.T, 'project', return_value=dict(inputs=[], tables=['2'])),
              patch.object(M.DISPATCH, '_constraints', return_value=dict(inputs=[], tables=[]))):
            return M.select(self.sources, self.previous, self.methods, list(self.sites))

    def test_shared_assembly_rechecked_after_all_bodies(self):
        visits = []
        def check(ref):
            visits.append(ref)
            return ref
        self.select(checked=check)
        self.assertEqual(visits.count('asm'), 2)
        visits.clear()
        def changed(ref):
            check(ref)
            return 'changed' if visits.count('asm') == 2 else ref
        self.assertRaises(ValueError, self.select, checked=changed)

    def proposal(self, missing):
        positions = M.requests(self.methods, list(self.sites))[1]
        data = dict(complete_cached_data_replay=True, receiver_pruning=False, tables=['2'],
                    sites=sorted(self.sites), unselected_target_UIDs=missing)
        additions = dict(selected_dispatch_tables={'2': self.table}, selected_dispatch_sites=self.sites)
        return dict(dispatch_data=data, additions=additions, positions=positions, inputs=['original'])

    def test_unselected_array_or_receiver_target_defers_every_site(self):
        selected = {'90': {}}
        self.assertEqual(READY._pending_dispatch(self.proposal([91]), selected),
                         {label: dict(table=2, absent=[91]) for label in self.sites})
        selected['91'] = {}
        self.assertEqual(READY._pending_dispatch(self.proposal([]), selected), {})
        self.table.update(array_target=92, array_error=0)
        self.assertEqual(READY._pending_dispatch(self.proposal([92]), selected),
                         {label: dict(table=2, absent=[92]) for label in self.sites})
        self.assertRaises(ValueError, READY._pending_dispatch, self.proposal([]), selected)
        self.table['array_error'] = 13
        self.assertRaises(ValueError, READY._pending_dispatch, self.proposal([92]), selected)

    def test_deferred_calls_keep_positions_and_check_caller_objects(self):
        proposed = self.proposal([90, 91])
        self.previous['selected_methods'] = {}
        units = []
        for m in self.methods:
            m['assembly_SHA256'] = 'asm-' + str(m['UID'])
            units.append(dict(UID=m['UID'], imports=[m['bindings'][0]['label']], complete_COFF_equal=True,
                              assembly=dict(digest=dict(sha256=m['assembly_SHA256']))))
        def prepare():
            return READY.prepare_adapters(self.sources, self.previous, self.methods, units, list(self.sites))
        with patch.object(READY.ADAPTERS, 'select', return_value=proposed):
            result = prepare()
            self.assertIsNone(result['ready'])
            self.assertIsNone(result['unit'])
            self.assertEqual(result['deferred_positions'], proposed['positions'])
            self.assertEqual(result['unselected_for_deferred'], [90, 91])
            self.assertEqual(result['inputs'], ['original'])
            proposed['dispatch_data']['receiver_pruning'] = True
            self.assertRaises(ValueError, prepare)
            proposed['dispatch_data']['receiver_pruning'] = False
            units[0]['imports'].clear()
            self.assertRaises(ValueError, prepare)
            units[0]['imports'].append(self.methods[0]['bindings'][0]['label'])
            units[1]['complete_COFF_equal'] = False
            self.assertRaises(ValueError, prepare)

    def test_new_table_emitted_once_for_two_callers(self):
        before = deepcopy(self.previous)
        result = self.select()
        self.assertEqual(self.previous, before)
        self.assertEqual(result['additions']['selected_dispatch_tables'], {'2': self.table})
        self.assertEqual(len(result['additions']['selected_dispatch_data_sha256']), 3)
        self.assertEqual(result['retained_tables'], [])
        self.assertFalse(result['linked'] or result['executed'])

    def test_retain_complete_table_and_reject_pruning(self):
        self.previous['selected_dispatch_tables']['2'] = deepcopy(self.table)
        result = self.select()
        self.assertEqual(result['retained_tables'], ['2'])
        self.assertNotIn('selected_dispatch_tables', result['additions'])
        self.assertEqual(len(result['additions']['selected_dispatch_data_sha256']), 2)
        self.previous['selected_dispatch_tables']['2']['rows'].pop()
        self.assertRaises(ValueError, self.select)

    def test_wrong_assembly_or_missing_caller_rejected(self):
        self.assertRaises(ValueError, self.select, lambda name, key: M._dispatch_body(name, '3'))
        next(iter(self.sites.values()))['caller_methods'] = []
        self.assertRaises(ValueError, self.select)

    def test_preexisting_symbol_and_pruned_selection_rejected(self):
        self.previous['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.select)
        self.previous['dispatch_rows_pruned'] = False
        self.previous['selected_function_sha256'][next(iter(self.sites))] = 'stale'
        self.assertRaises(ValueError, self.select)
