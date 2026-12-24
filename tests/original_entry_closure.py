"""Dependency expansion must cover virtual methods and newly visible constructors."""
import copy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'entry_closure', Path(__file__).resolve().parents[1] / 'scripts/original-entry-closure.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)


def step(ids, lazy=()):
    methods = {uid: dict(class_id=7, name='<init>' if uid == 5 else 'call', descriptor='()V',
                         source_sha256='a' * 64, code_sha256=f'{uid:064x}') for uid in ids}
    selected = dict(selected_classes=[dict(class_id=7, source_sha256='a' * 64)],
                    selected_methods={str(i): row.copy() for i, row in methods.items()})
    row = dict(owner=7, method=5, descriptor='()V', available=True, target_emitted=True,
               source_sha256='a' * 64, code_sha256=f'{5:064x}')
    ready = 5 in methods
    projection = dict(verified=True, original_constructor_rows=1, changed_indices=[0],
                      added_ready_indices=[0] if ready else [], pending_method_UIDs=[] if ready else [5])
    entry = ' QWORD OFFSET provider_cinvoke_site0,0' if ready else ' QWORD 0,OFFSET boom_m5'
    assembly = 'boom_provider_constructor_selected_sites LABEL QWORD\n' + entry + '\nEND\n'
    constructors = dict(model=dict(records=[row]), projection=projection,
                        selection=selected, assembly=assembly)
    return dict(methods=methods, lazy_targets=list(lazy), frontiers=[],
                new_native_selections={'other': []}, constructors=constructors)


class CohortRequests(unittest.TestCase):
    def setUp(self):
        self.cls = dict(id=4, name='game/Work', method_ids=[1, 2, 3, 4, 5], origin=dict(sha256='c' * 64))
        self.raw = SimpleNamespace(name=self.cls['name'], code=lambda method: method['code'], methods=[
            dict(name='work' + str(uid), descriptor='()V', access=257 if uid == 5 else 1,
                 code=None if uid == 5 else dict(bytes=b'\xb1')) for uid in range(1, 6)])
        self.sources = SimpleNamespace(classes=[self.cls], raw=lambda cls: self.raw)
        digest = sha256(b'\xb1').hexdigest()
        self.methods = [dict(UID=1, Class=4, name='work1', descriptor='()V', Class_SHA256='c' * 64,
                             Code_SHA256=digest, assembly_SHA256='e' * 64)]
        self.units = [dict(UID=1, assembly=dict(digest=dict(sha256='e' * 64)), complete_COFF_equal=True,
                           exports=['boom_m1', 'boom_m1_body'])]
        self.previous = dict(selected_methods={'7': {}})
        selected = {str(uid): dict(class_id=4, name='work' + str(uid), descriptor='()V',
                                   source_sha256='c' * 64, code_sha256=digest) for uid in (1, 2, 3)}
        self.cohort = dict(methods=selected, requested=[1], lazy=['boom_m5', 'boom_m3', 'boom_m4'],
                           differences=[], native={'other': []})

    def collect(self):
        return X.cohort_requests(self.sources, self.previous, self.methods, self.units, self.cohort)

    def batch(self):
        self.cohort['frontiers'] = [dict(kind='invokedynamic', symbol='pending')]
        return self.compile_batch(self.collect())

    def compile_batch(self, plan):
        methods, units = [], []
        for req in plan['requests']:
            uid, digest = req['method_id'], f'{req["method_id"]:064x}'
            methods.append(dict(UID=uid, Class=req['class_id'], name=req['name'], descriptor=req['descriptor'],
                                Class_SHA256=req['class_sha256'], Code_SHA256=req['code_sha256'],
                                access=1, declared_slot=uid - 1, assembly_SHA256=digest))
            units.append(dict(UID=uid, complete_COFF_equal=True, assembly=dict(digest=dict(sha256=digest)),
                              exports=[f'boom_m{uid}', f'boom_m{uid}_body']))
        replay = dict(verified=True, Source_only=True, failed_methods=[], original_methods=methods[::-1],
                      actual_graph_installed=False)
        machine = dict(verified=True, units=units, assembly_emitted=len(units), complete_COFF_equal=True,
                       linked=False, executed=False, actual_graph_installed=False)
        return replay, machine

    def advance(self, replay, machine):
        return X.advance_cohort(self.sources, self.previous, self.methods, self.units, self.cohort, replay, machine)

    def run_cohorts(self, compile_batch, select):
        return X.replay_cohorts(self.sources, self.previous, self.methods, self.units,
                                self.cohort, compile_batch, select)

    def select(self, roots):
        result = copy.deepcopy(self.cohort)
        result.update(requested=list(roots), lazy=['boom_m5'])
        if 4 in roots:
            result['methods']['4'] = dict(result['methods']['3'], name='work4')
        else:
            result['lazy'].append('boom_m4')
        return result

    def test_reselects_until_the_java_queue_is_empty(self):
        self.cohort['frontiers'] = [dict(kind='invokedynamic', symbol='pending')]
        self.cohort['lazy'].remove('boom_m4')
        before = copy.deepcopy((self.cohort, self.methods, self.units))
        calls = []

        def compile_batch(plan):
            calls.append([row['method_id'] for row in plan['requests']])
            plan['deferred'].clear()
            return self.compile_batch(plan)

        result = self.run_cohorts(compile_batch, self.select)
        self.assertEqual(calls, [[2, 3], [4]])
        self.assertEqual(result['requested'], [1, 2, 3, 4])
        self.assertEqual(result['rounds'], [dict(added=[2, 3], total=3, remaining=1),
                                            dict(added=[4], total=4, remaining=0)])
        self.assertEqual(result['deferred'], self.collect()['deferred'])
        self.assertEqual(result['frontiers'], self.cohort['frontiers'])
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])
        self.assertEqual(before, (self.cohort, self.methods, self.units))

    def test_native_only_selection_does_not_start_a_compiler(self):
        self.cohort.update(methods={'1': self.cohort['methods']['1']}, lazy=['boom_m5'], frontiers=[])
        result = self.run_cohorts(self.fail, self.fail)
        self.assertEqual(result['rounds'], [])
        self.assertEqual(set(result['deferred']), {5})
        self.assertFalse(result['selection_complete'])

    def directory_case(self):
        self.previous['selected_classes'] = []
        self.raw.methods[1]['name'] = '<init>'
        self.cohort['methods']['2']['name'] = '<init>'
        owner = dict(class_id=4, source_sha256='c' * 64)
        record = dict(owner=4, method=2, descriptor='()V', available=True, target_emitted=True,
                      source_sha256=owner['source_sha256'], code_sha256=sha256(b'\xb1').hexdigest())

        def select(roots):
            lazy = ['boom_m5']
            if 2 in roots and 3 not in roots:
                lazy.append('boom_m3')
            return dict(self.cohort, requested=list(roots), lazy=lazy, classes=[owner], frontiers=[],
                        methods={str(i): self.cohort['methods'][str(i)] for i in roots})

        def project(selection):
            ready = 2 in selection['requested']
            entry = ' QWORD OFFSET provider_cinvoke_site0,0' if ready else ' QWORD 0,OFFSET boom_m2'
            return dict(model=dict(records=[record]),
                        assembly='boom_provider_constructor_selected_sites LABEL QWORD\n' + entry + '\nEND\n',
                        projection=dict(verified=True, original_constructor_rows=1, changed_indices=[0],
                                        added_ready_indices=[0] if ready else [], pending_method_UIDs=[] if ready else [2]))

        return select, project

    def test_native_target_does_not_block_constructor_or_its_virtual_dependency(self):
        select, project = self.directory_case()
        projections, batches = [], []

        def checked_view(selection):
            projections.append(selection['requested'])
            return project(selection)

        def compile_batch(plan):
            batches.append(plan)
            return self.compile_batch(plan)

        result = X.replay_cohorts(self.sources, self.previous, self.methods, self.units, select((1,)),
                                  compile_batch, select, project_constructors=checked_view)
        self.assertEqual(projections, [[1], [1, 2], [1, 2, 3]])
        self.assertEqual([step['added'] for step in result['rounds']], [[2], [3]])
        self.assertTrue(batches[0]['origins'][2]['constructor'])
        self.assertTrue(batches[1]['origins'][3]['virtual'])
        self.assertEqual(set(result['deferred']), {5})
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])

    def test_constructor_and_virtual_target_share_one_compiler_invocation(self):
        select, project = self.directory_case()
        initial = select((1,))
        initial['lazy'].append('boom_m3')
        batches = []

        def compile_batch(plan):
            batches.append(plan)
            return self.compile_batch(plan)

        result = X.replay_cohorts(self.sources, self.previous, self.methods, self.units,
                                  initial, compile_batch, select, project_constructors=project)
        self.assertEqual([step['added'] for step in result['rounds']], [[2, 3]])
        self.assertEqual(len(batches), 1)
        self.assertTrue(batches[0]['origins'][2]['constructor'])
        self.assertTrue(batches[0]['origins'][3]['virtual'])
        self.assertEqual(set(result['deferred']), {5})

    def frontier(self, uid):
        method = self.raw.methods[uid - 1]
        code = method['code']
        return dict(kind='method', class_id=4, symbol=f'boom_m{uid}', source_sha256='c' * 64,
                    method=dict(id=uid, name=method['name'], descriptor=method['descriptor'],
                                stage='operand_verification' if code else 'declaration',
                                code_sha256=sha256(code['bytes']).hexdigest() if code else None,
                                assembly_emitted=False, assembly_unit=None))

    def test_frontier_only_code_requested_and_consumed_once(self):
        self.cohort.update(methods={'1': self.cohort['methods']['1']}, lazy=['boom_m5'],
                           frontiers=[self.frontier(4), self.frontier(5)])
        self.assertEqual([r['method_id'] for r in self.collect()['requests']], [4])

        def select(roots):
            result = dict(self.cohort, requested=list(roots), methods=self.cohort['methods'].copy())
            result['frontiers'] = [self.frontier(5)]
            result['methods']['4'] = dict(self.cohort['methods']['1'], name='work4')
            return result

        result = self.run_cohorts(self.compile_batch, select)
        self.assertEqual(result['requested'], [1, 4])
        self.assertEqual(result['frontiers'], [self.frontier(5)])
        self.assertEqual(set(result['deferred']), {5})
        self.assertFalse(result['selection_complete'] or result['linked'])

    def test_shared_method_frontiers_validate_every_site_and_compile_one_body(self):
        self.cohort['frontiers'] = [self.frontier(3), self.frontier(3), self.frontier(5)]
        plan = self.collect()
        self.assertEqual([row['method_id'] for row in plan['requests']], [2, 3, 4])
        self.assertEqual(plan['origins'][3]['method_sites'], 2)
        self.assertTrue(plan['origins'][3]['direct'] and plan['origins'][3]['virtual'])
        self.cohort['frontiers'][1]['method']['code_sha256'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'frontier Code', self.collect)

    def test_declarations_without_lazy_targets_stay_visible(self):
        self.raw.methods[3].update(access=1025, code=None)
        self.cohort.update(methods={'1': self.cohort['methods']['1']}, lazy=[],
                           frontiers=[self.frontier(4), self.frontier(5)])
        result = self.run_cohorts(self.fail, self.fail)
        self.assertEqual(set(result['deferred']), {4, 5})
        self.assertFalse(result['selection_complete'])
        self.assertEqual(result['frontiers'], self.cohort['frontiers'])

    def test_frontier_rejects_changed_metadata_or_unjustified_replay(self):
        for change in (dict(symbol='boom_m4_body'), dict(class_id=3), dict(source_sha256='a' * 64),
                       dict(binding=dict(label='boom_m4', resolved_method=3))):
            self.cohort['frontiers'] = [dict(self.frontier(4), **change)]
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.collect()
        for change in (dict(id=True), dict(name='other'), dict(descriptor='(I)V'),
                       dict(stage='declaration'), dict(assembly_emitted=True),
                       dict(assembly_unit='unit'), dict(stage='unknown')):
            site = self.frontier(4)
            site['method'].update(change)
            self.cohort['frontiers'] = [site]
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.collect()

    def test_method_site_cannot_disappear_without_verified_code(self):
        self.cohort['frontiers'] = [self.frontier(4), self.frontier(5)]
        with self.assertRaisesRegex(ValueError, 'missing call sites'):
            self.run_cohorts(self.compile_batch, lambda roots: dict(self.select(roots), frontiers=[]))
        with self.assertRaisesRegex(ValueError, 'already compiled'):
            self.run_cohorts(self.compile_batch, self.select)

    def test_reject_directory_with_wrong_owner_bytecode_or_pending_entry(self):
        select, project = self.directory_case()
        cohort = select((1,))
        for change in (dict(owner=7), dict(code_sha256='b' * 64), dict(descriptor='(I)V'), dict(method=5), None):
            view = copy.deepcopy(project(cohort))
            if change:
                view['model']['records'][0].update(change)
            else:
                view['assembly'] = view['assembly'].replace('boom_m2', 'boom_m3')
            with self.subTest(change=change), self.assertRaises(ValueError):
                X.cohort_requests(self.sources, self.previous, self.methods, self.units, cohort, constructors=view)

    def test_unemitted_constructor_stays_pending_without_becoming_a_native_or_ready_site(self):
        select, project = self.directory_case()
        def pending(selection):
            view = project(selection)
            view['model']['records'][0]['target_emitted'] = False
            return view
        cohort = select((1,))
        result = X.replay_cohorts(self.sources, self.previous, self.methods, self.units, cohort,
                                  self.fail, self.fail, project_constructors=pending)
        self.assertEqual(result['rounds'], [])
        self.assertEqual(result['requested'], [1])
        self.assertEqual(set(result['deferred']), {5})
        self.assertEqual([r['method_id'] for r in result['requires_replay']], [2])
        self.assertFalse(result['selection_complete'])
        view = pending(cohort)
        view['model']['records'][0]['code_sha256'] = 'd' * 64
        self.assertRaisesRegex(ValueError, 'bytecode', X.cohort_requests, self.sources,
                               self.previous, self.methods, self.units, cohort, constructors=view)

    def test_original_constructor_partition_requires_an_explicit_emission_state(self):
        select, project = self.directory_case()
        cohort = select((1,))
        view = project(cohort)
        for invalid in (None, 0, 'false'):
            view['model']['records'][0]['target_emitted'] = invalid
            self.assertRaisesRegex(ValueError, 'pending original', X.cohort_requests, self.sources,
                                   self.previous, self.methods, self.units, cohort, constructors=view)

    def test_constructor_requires_an_original_instance_initializer(self):
        select, project = self.directory_case()
        cohort = select((1,))
        for change in (dict(name='work2'), dict(access=9), dict(access=257, code=None), dict(access=1025)):
            old = self.raw.methods[1]
            self.raw.methods[1] = dict(old, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                X.cohort_requests(self.sources, self.previous, self.methods, self.units, cohort,
                                  constructors=project(cohort))
            self.raw.methods[1] = old

    def test_compiled_constructor_cannot_disappear_from_the_next_directory(self):
        select, project = self.directory_case()

        def missing(selection):
            view = project(selection)
            if 2 in selection['requested']:
                view['projection'].update(added_ready_indices=[], changed_indices=[])
            return view

        with self.assertRaisesRegex(ValueError, 'missing from ready directory'):
            X.replay_cohorts(self.sources, self.previous, self.methods, self.units, select((1,)),
                             self.compile_batch, select, project_constructors=missing)

    def test_rejects_dropped_or_changed_pending_sites_and_roots(self):
        self.cohort['frontiers'] = [dict(symbol='site', binding=dict(caller_method=i)) for i in (1, 2)]
        for change in (dict(lazy=[]), dict(requested=[2, 1, 3, 4]),
                       dict(frontiers=self.cohort['frontiers'][:1]),
                       dict(frontiers=self.cohort['frontiers'][:1] * 2)):
            def select(roots):
                return dict(self.select(roots), **change)

            with self.subTest(change=change), self.assertRaises(ValueError):
                self.run_cohorts(self.compile_batch, select)

    def test_rejects_different_code_after_the_last_selection(self):
        self.cohort['frontiers'] = []

        def changed(roots):
            result = self.select(roots)
            result['methods']['4']['code_sha256'] = '0' * 64
            return result

        self.assertRaises(ValueError, self.run_cohorts, self.compile_batch, changed)

    def test_incomplete_compilation_cannot_reach_reselection(self):
        self.cohort['frontiers'] = []

        def incomplete(plan):
            replay, machine = self.compile_batch(plan)
            machine['units'].pop()
            return replay, machine

        self.assertRaises(ValueError, self.run_cohorts, incomplete, self.fail)

    def test_next_roots_are_stable_and_keep_outstanding_work(self):
        replay, machine = self.batch()
        before = copy.deepcopy((self.cohort, replay, machine))
        result = self.advance(replay, machine)
        self.assertEqual(result['requested'], [1, 2, 3, 4])
        self.assertEqual(result['added'], [2, 3, 4])
        self.assertEqual(result['deferred'], self.collect()['deferred'])
        self.assertEqual(result['frontiers'], self.cohort['frontiers'])
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])
        self.assertEqual(before, (self.cohort, replay, machine))

    def test_cannot_advance_past_a_native_or_missing_body(self):
        for uid in (1, 3, 5, True):
            replay, machine = self.batch()
            replay['original_methods'][0]['UID'] = machine['units'][-1]['UID'] = uid
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                self.advance(replay, machine)
        replay, machine = self.batch()
        replay['failed_methods'].append(dict(UID=4))
        self.assertRaises(ValueError, self.advance, replay, machine)

    def test_next_roots_require_the_original_slot_and_code(self):
        for key, value in [('declared_slot', 1), ('access', 9), ('Class_SHA256', 'd' * 64),
                           ('Code_SHA256', '0' * 64), ('descriptor', '()I')]:
            replay, machine = self.batch()
            replay['original_methods'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.advance(replay, machine)

    def test_next_roots_require_complete_matching_object_pairs(self):
        for change in [dict(UID=2), dict(complete_COFF_equal=False), dict(exports=['boom_m4']),
                       dict(assembly=dict(digest=dict(sha256='0' * 64)))]:
            replay, machine = self.batch()
            machine['units'][-1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.advance(replay, machine)
        for key, value in [('linked', True), ('executed', True), ('assembly_emitted', 1)]:
            replay, machine = self.batch()
            machine[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.advance(replay, machine)

    def test_shared_direct_and_virtual_dependency_compiled_once(self):
        plan = self.collect()
        self.assertEqual([r['method_id'] for r in plan['requests']], [2, 3, 4])
        self.assertEqual(plan['additional'], [2, 3])
        self.assertEqual(plan['delayed'], [4, 5])
        self.assertEqual(plan['deferred'], {5: dict(owner='game/Work', name='work5', descriptor='()V', flags=257)})
        self.assertEqual(plan['origins'][3], dict(owner='game/Work', slot=2, class_id=4,
                         source_sha256='c' * 64, direct=True, virtual=True))
        self.assertFalse(plan['linked'] or plan['executed'])

    def test_native_only_is_still_pending(self):
        self.cohort['methods'] = {'1': self.cohort['methods']['1']}
        self.cohort['lazy'] = ['boom_m5']
        result = self.collect()
        self.assertFalse(result['requests'])
        self.assertIn(5, result['deferred'])

    def test_reject_reused_or_malformed_lazy_symbols(self):
        for entry in ('boom_m7', 'boom_m1', 'boom_m04', 'boom_m3', 'boom_m19', 'boom_class4'):
            with self.subTest(entry=entry):
                self.cohort['lazy'].append(entry)
                self.assertRaises(ValueError, self.collect)
                self.cohort['lazy'].pop()

    def test_check_compiled_objects_and_selector_inputs(self):
        for row, key, wrong in ((self.cohort, 'requested', [1, 1]), (self.cohort, 'differences', ['changed']),
                                (self.cohort, 'native', {'implicit': [7]}), (self.units[0], 'exports', ['boom_m1']),
                                (self.units[0], 'complete_COFF_equal', False), (self.methods[0], 'Class', 3),
                                (self.methods[0], 'assembly_SHA256', 'a' * 64),
                                (self.cohort['methods']['2'], 'code_sha256', 'b' * 64)):
            with self.subTest(key=key):
                before = row[key]
                row[key] = wrong
                self.assertRaises(ValueError, self.collect)
                row[key] = before

    def test_forbid_missing_or_ambiguous_owner(self):
        self.cls['method_ids'][0] = 3
        self.assertRaises(ValueError, self.collect)
        self.cls['method_ids'][0] = 1
        self.cls['origin']['generated'] = True
        self.assertRaises(ValueError, self.collect)

    def test_no_bytecode_fallback_for_virtual_target(self):
        row = self.raw.methods[3]
        for flags in (2, 8, 257, 1025):
            with self.subTest(flags=flags):
                row['access'] = flags
                self.assertRaises(ValueError, self.collect)
        row.update(access=1, code=None)
        self.assertRaises(ValueError, self.collect)


class DependencyRequests(unittest.TestCase):
    def setUp(self):
        cls = dict(id=7, name='example/Jobs', method_ids=[10, 11, 12],
                   origin=dict(sha256='a' * 64, loader='app'))
        raw = SimpleNamespace(name=cls['name'], code=lambda method: dict(bytes=b'\xb1'),
                              methods=[dict(access=1, name=name, descriptor='()V')
                                       for name in ('run', 'send', '<init>')])
        self.sources = SimpleNamespace(classes=[cls], raw=lambda _: raw)
        self.methods = [dict(UID=10, assembly_SHA256='b' * 64)]
        self.units = [dict(UID=10, assembly=dict(digest=dict(sha256='b' * 64)), complete_COFF_equal=True,
                           exports=['boom_m10_body', 'boom_m10'], imports=['boom_m12', 'boom_m11'])]
        self.table = dict(id=4, rows=[dict(receiver=7, target=11, error=0), dict(receiver=8, target=10, error=0),
                                     dict(receiver=9, target=None, error=13)],
                          array_target=11, array_error=0, diagnostic=None)
        self.proof = dict(complete_cached_data_replay=True, receiver_pruning=False, tables=['4'],
                          unselected_target_UIDs=[11], target_Code_selection=[
                              dict(UID=10, original_Code_selected=True), dict(UID=11, original_Code_selected=False)])
        self.adapters = dict(dispatch_data=self.proof, additions=dict(selected_dispatch_tables={'4': self.table}))
        self.missing = dict(missing=['boom_m12', 'boom_class7'], diagnostics=['boom_m11'])

    def requests(self):
        return X.dependency_requests(self.sources, {}, self.methods, self.units, self.adapters, self.missing)

    def test_duplicate_target_preserves_all_reasons_and_array_fallback(self):
        result = self.requests()
        self.assertEqual([r['method_id'] for r in result['requests']], [11, 12])
        self.assertEqual(result['targets'], [11])
        self.assertEqual(result['methods'], [11, 12])
        self.assertEqual(result['origins'][11]['receiver_rows'], [[4, 7], [4, None]])
        self.assertEqual(result['origins'][11]['callers'], [10])
        self.assertEqual(result['requests'][1]['name'], '<init>')
        self.assertEqual(result['requests'][0]['code_sha256'], sha256(b'\xb1').hexdigest())

    def test_refuse_stale_target_or_pruned_table(self):
        for change in (dict(unselected_target_UIDs=[]), dict(receiver_pruning=True),
                       dict(target_Code_selection=[]), dict(tables=[])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.adapters['dispatch_data'] = dict(self.proof, **change)
                self.requests()

    def test_direct_method_must_be_an_unresolved_caller_import(self):
        self.units[0]['imports'].remove('boom_m12')
        with self.assertRaisesRegex(ValueError, 'Unbound'):
            self.requests()

    def test_refuse_modified_caller_assembly(self):
        self.units[0]['assembly']['digest']['sha256'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'assembly'):
            self.requests()

    def test_refuse_generated_native_and_invalid_virtual_targets(self):
        raw = self.sources.raw(None)
        for access in (0x100, 0x400, 0x08, 0x02):
            raw.methods[1]['access'] = access
            with self.subTest(access=access), self.assertRaises(ValueError):
                self.requests()
        raw.methods[1]['access'] = 1
        self.sources.classes[0]['origin']['generated'] = True
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.requests()

    def test_duplicate_method_identity(self):
        self.sources.classes.append(self.sources.classes[0])
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.requests()


class RuntimeRoots(unittest.TestCase):
    def setUp(self):
        classes, raw = [], {}
        self.states = {}
        self.digest = sha256(b'\xb1').hexdigest()

        def make(cid, name, parent, members):
            owner = dict(id=cid, name=name, access=1, method_ids=[m[0] for m in members],
                         origin=dict(sha256=f'{cid:064x}', loader='vanilla-application'))
            classes.append(owner)
            rows = [dict(name=n, descriptor='()V', access=flags, body=code) for _, n, flags, code in members]
            raw[cid] = SimpleNamespace(name=name, access=1, parent=parent, fields=[], interfaces=[],
                                       methods=rows, code=lambda m: dict(bytes=m['body']))
            initializer = next((dict(method=i, code_sha256=sha256(code).hexdigest(), assembly_emitted=True)
                                for i, n, _, code in members if n == '<clinit>'), None)
            self.states[cid] = dict(class_id=cid, source_sha256=owner['origin']['sha256'], name=name,
                                    access=1, fields=[], diagnostic=None, initializer=initializer,
                                    dependencies=[c['id'] for c in classes if c['name'] == parent])
            return owner

        owner = make(1, 'demo/Owner', 'demo/Base', [(10, 'start', 1, b'\xb1')])
        make(2, 'demo/Base', None, [(20, '<clinit>', 8, b'\xb8\x00\x02\xb1')])
        make(3, 'demo/Implementation', None, [(30, 'run', 1, b'\xb1')])
        make(4, 'demo/Helper', None, [(40, 'call', 9, b'\xb1'), (41, '<clinit>', 8, b'\xb1')])
        self.states[1]['dependencies'] = [2]
        raw[2].member = lambda index: dict(owner='demo/Helper', name='call', descriptor='()V', interface=False)
        self.sources = SimpleNamespace(classes=classes, raw=lambda c: raw[c['id']],
                                       lookup=lambda loader, name: next(c for c in classes if c['name'] == name))
        self.previous = dict(selected_methods={}, selected_classes=[], unprovided_diagnostic_symbols=[],
                             dispatch_rows_pruned=False)
        root = dict(UID=10, ClassID=1, Class=owner['name'], origin=owner['origin'], access=1, name='start',
                    descriptor='()V', Code_length=1, Code_SHA256=self.digest, already_selected_Code=False,
                    loader='vanilla-application', owner=owner['name'])
        self.request = dict(verified=True, original_method_roots=[root], calls=[], deferred_UIDs=[],
                            dispatch_rows_pruned=False)
        self.methods = [dict(UID=10, Class=1, name='start', descriptor='()V', Code_SHA256=self.digest,
                             Class_SHA256=owner['origin']['sha256'], assembly_SHA256='a' * 64)]
        self.units = [dict(UID=10, complete_COFF_equal=True, assembly=dict(digest=dict(sha256='a' * 64)),
                           exports=['boom_m10', 'boom_m10_body'], imports=[])]
        table = dict(id=7, rows=[dict(receiver=3, target=30, error=0)], array_target=None, array_error=0,
                     diagnostic=None)
        data = dict(complete_cached_data_replay=True, receiver_pruning=False, tables=['7'],
                    target_Code_selection=[dict(UID=30, original_Code_selected=False)], unselected_target_UIDs=[30])
        self.adapters = dict(additions=dict(selected_dispatch_tables={'7': table}), dispatch_data=data)
        self.unresolved = dict(missing=[], diagnostics=[])

    def expand(self, limit=12):
        return X.runtime_roots(self.sources, self.previous, self.request, self.methods, self.units,
                               self.adapters, self.unresolved, self.states, max_methods=limit)

    def test_initializer_calls_add_another_owner_and_its_initializer(self):
        before = copy.deepcopy((self.previous, self.request, self.states, self.adapters))
        result = self.expand()
        self.assertEqual([r['UID'] for r in result['walk']['original_method_roots']], [10, 20, 30, 40, 41])
        self.assertEqual([r['class_id'] for r in result['classes']], [1, 2, 3, 4])
        self.assertEqual(result['initializers'], [20, 41])
        self.assertEqual(result['requested'], [30])
        self.assertEqual(result['walk']['calls'][0]['target'], 40)
        self.assertFalse(result['executed'] or result['linked'])
        self.assertEqual(before, (self.previous, self.request, self.states, self.adapters))

    def test_pending_receiver_stays_visible_without_eager_class_admission(self):
        self.previous['unprovided_diagnostic_symbols'] = ['boom_m30']
        result = self.expand()
        self.assertEqual(result['retained_targets'], [30])
        self.assertEqual(result['requested'], [])
        self.assertEqual([c['class_id'] for c in result['classes']], [1, 2, 4])

    def test_direct_caller_requires_code_even_with_receiver_diagnostic(self):
        self.units[0]['imports'].append('boom_m30')
        self.previous['unprovided_diagnostic_symbols'] = self.unresolved['diagnostics'] = ['boom_m30']
        result = self.expand()
        self.assertEqual(result['requested'], [30])
        self.assertEqual(result['retained_targets'], [])

    def test_existing_parent_needs_no_duplicate_initializer(self):
        self.previous['selected_classes'] = [self.states.pop(2)]
        self.assertEqual(self.expand()['initializers'], [])

    def test_missing_transitive_parent_is_rejected(self):
        del self.states[2]
        with self.assertRaisesRegex(ValueError, 'class state'):
            self.expand()

    def test_original_initializer_hash_is_checked(self):
        self.states[4]['initializer']['code_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'clinit'):
            self.expand()

    def test_limit_does_not_publish_a_partial_batch(self):
        for size in (0, 2, 3, 4):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.expand(size)

    def test_changed_root_assembly_identity_is_rejected(self):
        self.methods[0]['Code_SHA256'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'paired assembly'):
            self.expand()

    def test_rejects_changed_original_call_plan(self):
        self.request['calls'].append(dict(caller=10, PC=0, target=40))
        with self.assertRaisesRegex(ValueError, 'calls changed'):
            self.expand()


class EntryClosure(unittest.TestCase):
    def test_virtual_constructor_virtual(self):
        calls = []
        steps = iter([step([1, 3], ['boom_m4', 'boom_m2']), step([1, 2, 3, 4]),
                      step(range(1, 6), ['boom_m6']), step(range(1, 7))])

        def select(ids):
            calls.append(ids)
            return next(steps)

        result = X.walk([1], select, max_methods=6)
        self.assertEqual(calls, [(1,), (1, 2, 4), (1, 2, 4, 5), (1, 2, 4, 5, 6)])
        self.assertEqual(result['rounds'][1]['constructors'], [5])
        self.assertEqual([r['method_id'] for r in result['requests']], list(range(1, 7)))
        self.assertTrue(result['fixed_point'])
        self.assertFalse(result['linked'] or result['executed'])

    def test_no_dependencies_preserves_input_and_root_order(self):
        item = step([1, 5])
        before = copy.deepcopy(item)
        result = X.walk([5, 1], lambda _: item)
        self.assertEqual(result['rounds'][0]['explicit'], [5, 1])
        self.assertEqual(item, before)

    def test_invalid_roots_and_limits_never_select(self):
        for roots, limit in [([], 1), ([1, 1], 2), ([True], 3), ([-1], 4), ([2**32], 2),
                             ([1, 2], 1), ([1], True)]:
            with self.subTest(roots=roots, limit=limit), self.assertRaises(ValueError):
                X.walk(roots, lambda _: self.fail('Unexpected selection'), max_methods=limit)

    def test_budget_counts_direct_and_pending_methods(self):
        for item in [step([1, 2]), step([1, 2], ['boom_m3']), step([1, 2, 5])]:
            with self.assertRaisesRegex(ValueError, 'budget'):
                X.walk([1], lambda _: item, max_methods=2)

    def test_rejects_stale_or_non_method_targets(self):
        for labels in [['boom_m1'], ['boom_m02'], ['boom_m2', 'boom_m2'], ['boom_m2_body'],
                       ['boom_m4294967296'], ['boom_batch_initialize_7'], [None]]:
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                X.walk([1], lambda _: step([1], labels))

    def test_rejects_lost_direct_dependency_and_different_code(self):
        changed = step([1, 2, 3, 5])
        changed['methods'][2]['code_sha256'] = 'c' * 64
        for later in [step([1, 3, 5]), changed, step([1, 2])]:
            passes = iter([step([1, 2], ['boom_m3']), later])
            with self.assertRaises(ValueError):
                X.walk([1], lambda _: next(passes))

    def test_pending_constructor_cannot_change_identity(self):
        for key, value in [('class_id', 8), ('descriptor', '(J)V'), ('name', 'other'),
                           ('source_sha256', 'b' * 64), ('code_sha256', 'b' * 64)]:
            late = step([1, 5], ['boom_m6'])
            late['methods'][5][key] = value
            passes = iter([step([1]), late])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Constructor identity'):
                X.walk([1], lambda _: next(passes))

    def test_refuses_providers_and_frontiers(self):
        for change in [dict(new_native_selections={'JNI': [7]}), dict(frontiers=[{'symbol': 'pending'}])]:
            with self.assertRaisesRegex(ValueError, 'provider'):
                X.walk([1], lambda _: dict(step([1, 5]), **change))

    def test_stale_directory_or_missing_original(self):
        for key in ['projection', 'selection', 'assembly', 'model']:
            item = step([1])
            view = item['constructors']
            if key == 'projection':
                view[key]['verified'] = False
            if key == 'selection':
                view[key]['selected_methods']['1']['name'] = 'other'
            if key == 'assembly':
                view[key] = view[key].replace('boom_m5', 'boom_m6')
            if key == 'model':
                view[key]['records'][0]['target_emitted'] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                X.walk([1], lambda _: item)

    def test_incomplete_code_and_unknown_requested_method(self):
        item = step([1, 5])
        item['methods'][1]['code_sha256'] = ''
        for data in [step([5]), item]:
            with self.assertRaises(ValueError):
                X.walk([1], lambda _: data)


if __name__ == '__main__':
    unittest.main()
