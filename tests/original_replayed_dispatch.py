"""Whole-class call and receiver checks for previously unindexed virtual adapters."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from zipfile import ZipFile


spec = importlib.util.spec_from_file_location(
    'virtual_replay', Path(__file__).resolve().parents[1] / 'scripts/original-replayed-dispatch.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class Replay(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.classes, self.raw, self.types = [], [], {}
        for i, name in enumerate(('demo/Caller', 'demo/Task', 'demo/Base', 'demo/Child')):
            parent = 'demo/Base' if i == 3 else None
            access = 0x601 if i == 1 else 1
            cls = dict(id=i, name=name, access=access, superclass=parent, method_ids=[] if i == 3 else [10+i],
                       origin=dict(loader='app', sha256=sha256(name.encode()).hexdigest()))
            self.classes.append(cls)
            self.raw.append(SimpleNamespace(name=name, parent=parent, access=access, methods=[],
                                            code=lambda m: m.get('code')))
            self.types[i] = dict(id=i, kind=2 if i == 1 else 1, defining_loader='app', name=name,
                                 source_sha256=cls['origin']['sha256'], ancestors=[1, 2] if i == 3 else [1] if i == 2 else [])
        self.raw[1].methods = [dict(name='run', descriptor='()V', access=0x401)]
        self.raw[2].methods = [dict(name='run', descriptor='()V', access=1, code=dict(bytes=b'\xb1'))]
        self.member = dict(owner='demo/Task', interface=True, name='run', descriptor='()V')
        self.raw[0].cp = [None, (11, 0)]
        self.raw[0].member = lambda cp: self.member
        body = bytes.fromhex('b900010100b1')
        self.raw[0].methods = [dict(name='call', descriptor='()V', access=1, code=dict(bytes=body))]
        self.label = 'boom_batch_call_0_1_185'
        self.binding = dict(label=self.label, caller_class=0, caller_method=10, opcode=185, constant=1,
                            descriptor='()V', kind='virtual_dispatch', resolved_method=11,
                            dispatch=dict(symbolic_owner=1, receiver_constraint=1, resolved_owner=1,
                                          resolved_index=0, interface=True))
        self.method = dict(UID=10, Class=0, name='call', descriptor='()V', Code_hex=body.hex(),
                           Code_SHA256=sha256(body).hexdigest(), Class_SHA256=self.classes[0]['origin']['sha256'],
                           bindings=[self.binding], emitted_PCs=[0, 5], assembly_SHA256='e' * 64)
        self.unit = dict(UID=10, complete_COFF_equal=True, assembly=dict(digest=dict(sha256='e' * 64)),
                         exports=['boom_m10', 'boom_m10_body'], imports=[self.label])
        self.selected = dict(dispatch_rows_pruned=False, selected_dispatch_sites={}, selected_dispatch_tables={},
                             selected_function_sha256={}, selected_methods={'10': R.X._paired_method(self.method, self.unit)})
        self.target = dict(class_id=2, name='run', descriptor='()V', code_sha256=sha256(b'\xb1').hexdigest(),
                           source_sha256=self.classes[2]['origin']['sha256'])
        with ZipFile(self.root / 'types.zip', 'w') as z:
            z.writestr('types.jsonl', '\n'.join(map(json.dumps, self.types.values())))
        layouts = [dict(class_id=i, defining_loader='app', name=c['name'], source_sha256=c['origin']['sha256'],
                        candidate=None if i == 1 else {'class': i}) for i, c in enumerate(self.classes)]
        (self.root / 'layouts').write_text('\n'.join(map(json.dumps, layouts)), 'utf8')
        summary = dict(layouts=R.T.A.artifact(self.root / 'layouts'), candidate_layouts=3,
                       runtime_metadata=dict(index=R.T.A.artifact(self.root / 'types.zip')))
        self.sources = SimpleNamespace(summary=summary, types=self.types, classes=self.classes,
                                       raw=lambda cls: self.raw[cls['id']],
                                       lookup=lambda loader, name: next((c for c in self.classes
                                           if c['origin']['loader'] == loader and c['name'] == name), None))
        self.index([], [])

    def index(self, sites, tables):
        path = self.root / 'index.zip'
        with ZipFile(path, 'w') as z:
            z.writestr('sites.jsonl', '\n'.join(map(json.dumps, sites)))
            z.writestr('tables.jsonl', '\n'.join(map(json.dumps, tables)))
        self.sources.summary['dispatch'] = dict(index=R.T.A.artifact(path), units=[])

    def prepare(self):
        return R.prepare(self.sources, self.selected, [self.method], [self.unit], [self.label])

    def class_call(self, symbolic=3, flags=1):
        self.raw[0].cp[1] = (10, 0)
        self.member.update(owner=self.classes[symbolic]['name'], interface=False)
        self.raw[2].methods[0]['access'] = flags
        self.label = 'boom_batch_call_0_1_182'
        self.binding.update(label=self.label, opcode=182, resolved_method=12)
        self.binding['dispatch'].update(symbolic_owner=symbolic, receiver_constraint=symbolic,
                                        resolved_owner=2, interface=False)
        body = bytes.fromhex('b60001b1')
        self.raw[0].methods[0]['code']['bytes'] = body
        self.method.update(Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest(), emitted_PCs=[0, 3])
        self.unit['imports'] = [self.label]
        self.selected['selected_methods']['10'] = R.X._paired_method(self.method, self.unit)
        self.selected['selected_methods']['12'] = self.target
        return self.binding['dispatch']

    def discovery(self):
        selection = deepcopy(self.selected)
        selection['selected_methods'].pop('10')
        dispatch = R.T.D.Dispatch(self.sources.summary['dispatch'], None)
        return R.Discovery(self.sources, selection, dispatch)

    def test_discovery_rebuilds_absent_call_and_rechecks_objects(self):
        view = self.discovery()
        site = view.site(self.label)
        self.assertEqual(site['caller_methods'], [10])
        self.assertEqual(site['dispatch'], self.binding['dispatch'])
        self.assertEqual(site['table'], 23)
        self.assertEqual(view.pending()['rebuilt'], [23])
        self.assertEqual(view.table(23)['rows'], [dict(receiver=i, target=12, error=0) for i in (2, 3)])
        self.assertNotIn(self.label, view.index.sites)
        pending = view.pending()
        self.assertEqual(R.confirm_discovery(self.sources, view.selection, [self.method], [self.unit], pending),
                         self.prepare())
        self.assertNotIn('10', view.selection['selected_methods'])
        self.assertRaises(ValueError, R.confirm_discovery, self.sources, view.selection, [self.method],
                          [dict(self.unit, imports=[])], pending)
        self.assertRaises(ValueError, R.confirm_discovery, self.sources, view.selection, [self.method],
                          [dict(self.unit, complete_COFF_equal=False)], pending)

    def test_discovery_requires_the_original_resolution_for_a_live_unimported_call(self):
        binding = dict(self.binding, kind='missing_class_resolution', protocol='demo/Missing', implemented=False,
                       resolution_path=[1], resolution_owner='demo/Task', label='boom_batch_missing_class_0_1_185')
        self.method.update(original_handlers=[], emitted_PCs=[0], reference_maps=[dict(pc=0)], bindings=[binding])
        self.unit['imports'] = [binding['label']]
        view = self.discovery()
        view.site(self.label)
        args = self.sources, view.selection, [self.method], [self.unit], view.pending()
        calls = [dict(UID=10, PC=0, binding=binding)]
        result = R.confirm_discovery(*args, resolution_calls=calls)
        self.assertEqual(result['inactive'][self.label], [dict(UID=10, PC=0, reason='class-resolution')])
        self.assertFalse(result['parts'] or result['ready'] or result['linked'])
        self.assertRaises(ValueError, R.confirm_discovery, *args)
        self.unit['imports'] = []
        self.assertRaises(ValueError, R.confirm_discovery, *args, resolution_calls=calls)

    def test_discovery_unreachable_call_cannot_hide_a_live_catch(self):
        body = bytes.fromhex('b20002b900010100b1')
        self.raw[0].cp.append((9, 0))
        self.raw[0].methods[0]['code']['bytes'] = body
        missing = dict(kind='missing_class_resolution', protocol='demo/Missing', implemented=False,
                       label='boom_batch_missing_class_0_2_178', opcode=178, constant=2, descriptor='I',
                       caller_class=0, caller_method=10)
        self.method.update(Code_SHA256=sha256(body).hexdigest(), Code_hex=body.hex(), original_handlers=[],
                           emitted_PCs=[0], reference_maps=[dict(pc=0)], bindings=[missing, self.binding])
        self.unit['imports'] = [missing['label']]
        view = self.discovery()
        view.site(self.label)
        args = self.sources, view.selection, [self.method], [self.unit], view.pending()
        calls = [dict(UID=10, PC=0, binding=missing)]
        result = R.confirm_discovery(*args, resolution_calls=calls)
        self.assertEqual(result['inactive'][self.label], [dict(UID=10, PC=3, reason='not-emitted')])
        handlers = [dict(start=0, end=3, target=3, catch_type=0)]
        self.raw[0].methods[0]['code']['handlers'] = handlers
        self.assertRaises(ValueError, R.confirm_discovery, *args, resolution_calls=calls)
        self.method.update(original_handlers=handlers, emitted_PCs=[0, 3, 8],
                           reference_maps=[dict(pc=i) for i in (0, 3, 8)])
        with self.assertRaisesRegex(ValueError, 'Live virtual call'):
            R.confirm_discovery(*args, resolution_calls=calls)

    def test_discovery_rechecks_table_digest_and_caller_list(self):
        view = self.discovery()
        view.site(self.label)
        pending = deepcopy(view.pending())
        pending['tables']['23'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'receiver tables'):
            R.confirm_discovery(self.sources, view.selection, [self.method], [self.unit], pending)
        pending = deepcopy(view.pending())
        pending['sites'][self.label]['caller_methods'].append(20)
        with self.assertRaisesRegex(ValueError, 'unindexed source'):
            R.confirm_discovery(self.sources, view.selection, [self.method], [self.unit], pending)

    def test_discovery_preserves_distinct_class_and_interface_tables(self):
        table = dict(self.prepare()['tables'][23], id=0, assembly_unit=0)
        self.index([], [dict(table, interface=False), dict(table, id=1)])
        view = self.discovery()
        site = view.site(self.label)
        self.assertEqual(site['table'], 1)
        self.assertEqual(view.table(1), dict(table, id=1))
        self.assertEqual(view.pending()['rebuilt'], [])
        self.assertEqual(view.site(self.label), site)
        self.assertEqual(view.pending()['sites'], {self.label: site})

    def test_discovery_preserves_empty_tables_only_for_verified_empty_receiver_sets(self):
        self.types[2]['ancestors'] = []
        self.types[3]['ancestors'] = [2]
        with ZipFile(self.root / 'types.zip', 'w') as z:
            z.writestr('types.jsonl', '\n'.join(map(json.dumps, self.types.values())))
        self.sources.summary['runtime_metadata']['index'] = R.T.A.artifact(self.root / 'types.zip')
        view = self.discovery()
        site = view.site_for(self.label, 10)
        self.assertEqual(view.table(site['table'])['rows'], [])
        result = R.confirm_discovery(self.sources, view.selection, [self.method], [self.unit], view.pending())
        self.assertEqual(result['ready'], [self.label])
        self.assertEqual(result['tables'][23]['array_error'], 13)
        self.assertFalse(result['requests'] or result['receiver_pruning'])
        self.assertIn('boom_batch_vtable23 DWORD 056445350h,1,0,0', result['parts']['dispatch']['assembly'])
        self.sources.summary['candidate_layouts'] += 1
        self.assertRaisesRegex(ValueError, 'layout candidates', self.discovery().site_for, self.label, 10)

    def test_discovery_preserves_repeated_targets_and_error_rows(self):
        table = dict(self.prepare()['tables'][23], id=0, assembly_unit=0)
        table['rows'][1].update(target=None, error=14)
        self.index([], [table])
        view = self.discovery()
        site = view.site(self.label)
        self.assertEqual(view.table(site['table']), table)
        self.assertEqual(view.pending()['tables'], {'0': R._fingerprint(table)})

    def test_discovery_does_not_replace_indexed_calls_or_diagnostics(self):
        original = self._indexed()
        self.index([original], [])
        view = self.discovery()
        self.assertEqual(view.site(self.label), original)
        self.assertFalse(view.sites)
        for change in (dict(diagnostic='unavailable'), dict(table=None), dict(assembly_unit=None)):
            self.index([dict(original, **change)], [])
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'unavailable'):
                self.discovery().site(self.label)

    def test_discovery_extends_partial_index_only_with_verified_class_callers(self):
        prior = self._indexed()
        prior['caller_methods'] = [17]
        table = dict(self.prepare()['tables'][23], id=0, assembly_unit=0)
        self.index([prior], [table])
        self.classes[0]['method_ids'].append(17)
        self.raw[0].methods.append(dict(self.raw[0].methods[0], name='another'))
        path = self.root / 'cached.asm'
        path.write_bytes((R.T.D.table_source(table) + R.T.D.constraint_source(prior)
                          + R.A._dispatch_body(self.label, 0)).encode())
        self.sources.summary['dispatch']['units'] = [dict(assembly=R.T.A.artifact(path))]
        view = self.discovery()
        self.assertEqual(view.site_for(self.label, 17), prior)
        site = view.site_for(self.label, 10)
        self.assertEqual(site['caller_methods'], [10, 17])
        self.assertEqual(view.index.site(self.label), prior)
        pending = view.pending()
        self.assertEqual(pending['indexed_callers'], {self.label: [17]})
        confirmed = R.confirm_discovery(self.sources, view.selection, [self.method], [self.unit], pending)
        self.assertEqual(confirmed['records'][self.label]['indexed_callers'], [17])
        self.assertEqual(confirmed['records'][self.label]['selected_callers'], [10])
        pending['indexed_callers'].clear()
        self.assertRaisesRegex(ValueError, 'indexed callers changed', R.confirm_discovery,
                               self.sources, view.selection, [self.method], [self.unit], pending)

    def test_discovery_partial_index_rejects_unrelated_or_changed_calls(self):
        prior = dict(self._indexed(), caller_methods=[17])
        table = dict(self.prepare()['tables'][23], id=0, assembly_unit=0)
        self.classes[0]['method_ids'].append(17)
        self.raw[0].methods.append(dict(self.raw[0].methods[0], name='another'))
        for change in (dict(table=1), dict(resolved_method=12), dict(descriptor='()I'),
                       dict(caller_methods=[18]), dict(caller_methods=[17, 17]), dict(caller_methods=[])):
            self.index([dict(prior, **change)], [table])
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.discovery().site_for(self.label, 10)
        self.index([prior], [table])
        self.assertRaises(ValueError, self.discovery().site_for, self.label, 99)

    def test_discovery_rejects_invalid_or_incomplete_original_tables(self):
        table = dict(self.prepare()['tables'][23], id=0, assembly_unit=0)
        for tables in ([table, dict(table, id=1)], [dict(table, id=1)], [dict(table, assembly_unit=None)],
                       [dict(table, rows=table['rows'][:1])], [dict(table, rows=table['rows'][::-1])]):
            self.index([], tables)
            self.assertRaises(ValueError, self.discovery().site, self.label)

    def test_discovery_refuses_stale_installed_data(self):
        view = self.discovery()
        view.selection['selected_dispatch_tables']['23'] = self.prepare()['tables'][23]
        self.assertRaises(ValueError, view.site, self.label)
        for name in ('selected_dispatch_sites', 'selected_function_sha256'):
            view = self.discovery()
            view.selection[name][self.label] = {}
            self.assertRaises(ValueError, view.site, self.label)
        view = self.discovery()
        view.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, view.site, self.label)

    def test_discovery_requires_the_original_constant_and_all_callers(self):
        for invalid in ('boom_batch_call_0_2_185', 'boom_batch_call_0_1_182',
                        'boom_batch_call_00_1_185', 'boom_batch_call_4_1_185', 'boom_m11'):
            self.assertRaises(ValueError, self.discovery().site, invalid)
        self.classes[0]['method_ids'].append(17)
        self.raw[0].methods.append(dict(self.raw[0].methods[0], name='another'))
        view = self.discovery()
        self.assertEqual(view.site(self.label)['caller_methods'], [10, 17])
        view = self.discovery()
        view.selection['selected_methods']['17'] = {}
        self.assertRaises(ValueError, view.site, self.label)

    def test_discovery_inherited_class_receiver_preserves_declaring_owner(self):
        self.class_call(flags=4)
        view = self.discovery()
        site = view.site(self.label)
        self.assertEqual(site['dispatch']['symbolic_owner'], 3)
        self.assertEqual(site['dispatch']['resolved_owner'], 2)
        self.assertEqual(site['table'], 24)
        self.assertEqual(R.confirm_discovery(self.sources, view.selection, [self.method],
                                              [self.unit], view.pending()), self.prepare())

    def test_discovery_distinguishes_unresolved_interface_from_unindexed_site(self):
        caller = dict(UID=10, ClassID=0, Class=self.raw[0].name, origin=self.classes[0]['origin'],
                      Code_SHA256=self.method['Code_SHA256'])
        op = next(iter(R.T.C.I.stream(bytes.fromhex(self.method['Code_hex']))))
        view = self.discovery()
        self.assertFalse(view.defer_interface(caller, self.raw[0], op))
        self.member['owner'] = 'absent/Callback'
        self.assertTrue(view.defer_interface(caller, self.raw[0], op))
        self.assertEqual(view.unresolved[10, 0]['label'], 'boom_batch_missing_class_0_1_185')
        self.assertEqual(view.sites, {})
        self.assertRaises(ValueError, view.defer_interface, caller, self.raw[0], op)
        self.member['owner'] = 'demo/Task'
        self.sources.lookup = lambda loader, name: None
        self.assertRaises(ValueError, self.discovery().defer_interface, caller, self.raw[0], op)

    def test_inherited_class_call_uses_symbolic_constraint_and_full_declaration_table(self):
        self.class_call(flags=4)
        result = self.prepare()
        self.assertEqual(result['ready'], [self.label])
        self.assertEqual([r['receiver'] for r in result['tables'][24]['rows']], [2, 3])
        self.assertIn('QWORD OFFSET boom_t3,OFFSET boom_t3', result['parts']['dispatch']['assembly'])
        self.assertEqual(result['positions'][0]['end_PC'], 3)

    def test_nearer_declaration_cannot_be_skipped(self):
        self.class_call()
        self.classes[3]['method_ids'].append(13)
        self.raw[3].methods.append(deepcopy(self.raw[2].methods[0]))
        self.assertRaisesRegex(ValueError, 'owner or method slot', self.prepare)

    def test_protected_receiver_depends_on_caller_package_and_ancestry(self):
        dispatch = self.class_call(symbolic=2, flags=4)
        self.classes[0]['name'] = self.raw[0].name = 'other/Caller'
        self.assertRaisesRegex(ValueError, 'Inaccessible', R._declaration, self.sources, self.binding)
        self.types[0]['ancestors'] = [1, 2]
        self.assertRaisesRegex(ValueError, 'protected receiver', R._declaration, self.sources, self.binding)
        dispatch['receiver_constraint'] = 0
        self.assertEqual(R._declaration(self.sources, self.binding)['access'], 4)
        self.raw[2].methods[0]['access'] = 0
        self.assertRaisesRegex(ValueError, 'Inaccessible', R._declaration, self.sources, self.binding)

    def test_package_override_requires_same_loader_and_package(self):
        self.class_call(symbolic=2, flags=0)
        self.raw[3].methods.append(deepcopy(self.raw[2].methods[0]))
        self.classes[3]['method_ids'].append(13)
        self.assertEqual(self.prepare()['requests'][0]['method_id'], 13)
        self.classes[3]['origin']['loader'] = 'foreign'
        self.assertRaisesRegex(ValueError, 'compatible access', R._implementation,
                               self.sources, 3, self.raw[2].methods[0], 2)
        self.classes[3]['origin']['loader'] = 'app'
        self.classes[3]['name'] = self.raw[3].name = 'other/Child'
        self.assertRaisesRegex(ValueError, 'compatible access', R._implementation,
                               self.sources, 3, self.raw[2].methods[0], 2)

    def test_interface_inherits_declaration_but_cannot_skip_a_redeclaration(self):
        self.classes[3].update(access=0x601, superclass='java/lang/Object')
        self.raw[3].access, self.raw[3].parent = 0x601, 'java/lang/Object'
        self.classes.append(dict(id=4, name='java/lang/Object', access=1, superclass=None,
                                 origin=dict(loader='bootstrap'), method_ids=[]))
        self.raw.append(SimpleNamespace(name='java/lang/Object', access=1, parent=None, methods=[]))
        self.types[3]['ancestors'] = [1, 4]
        self.member['owner'] = 'demo/Child'
        self.binding['dispatch'].update(symbolic_owner=3, receiver_constraint=3)
        self.assertEqual(R._declaration(self.sources, self.binding), self.raw[1].methods[0])
        self.raw[3].methods.append(deepcopy(self.raw[1].methods[0]))
        self.classes[3]['method_ids'].append(13)
        self.assertRaisesRegex(ValueError, 'owner or method slot', R._declaration, self.sources, self.binding)

    def test_virtual_call_cannot_target_private_static_or_final_methods(self):
        self.class_call()
        for flags in (2, 9, 17):
            self.raw[2].methods[0]['access'] = flags
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, 'overridable'):
                R._declaration(self.sources, self.binding)
        self.raw[2].methods[0]['access'] = 1
        self.classes[3]['access'] = self.raw[3].access = 17
        self.assertRaisesRegex(ValueError, 'symbolic owner', R._declaration, self.sources, self.binding)

    def test_shared_inherited_target_is_requested_once_and_blocks_entire_site(self):
        plan = self.prepare()
        self.assertEqual(plan['rebuilt'], [23])
        self.assertEqual(plan['missing'], {23: [12]})
        self.assertEqual(plan['requests'], [R.X._request(12, self.target)])
        self.assertEqual(plan['parts'], {})
        self.assertFalse(plan['linked'] or plan['executed'] or plan['actual_graph_installed'])

    def test_rebuild_keeps_all_receivers_and_original_invocation(self):
        self.selected['selected_methods']['12'] = self.target
        original = deepcopy(self.selected)
        result = self.prepare()
        self.assertEqual(result['ready'], [self.label])
        self.assertEqual(result['tables'][23]['rows'], [dict(receiver=i, target=12, error=0) for i in (2, 3)])
        self.assertEqual(result['positions'], [dict(caller=10, PC=0, end_PC=5, opcode=185, label=self.label)])
        self.assertEqual(result['parts']['dispatch']['assembly'].count(' QWORD OFFSET boom_m12\n'), 2)
        self.assertIn(R.A._dispatch_body(self.label, 23), result['parts']['adapters']['assembly'])
        self.assertEqual(original, self.selected)

    def test_own_override_requires_its_own_body(self):
        self.raw[3].methods.append(deepcopy(self.raw[2].methods[0]))
        self.classes[3]['method_ids'].append(13)
        self.assertEqual(self.prepare()['missing'], {23: [12, 13]})
        self.raw[3].methods[0].update(access=0x101, code=None)
        plan = self.prepare()
        self.assertEqual(set(plan['native']), {13})
        self.assertEqual([r['method_id'] for r in plan['requests']], [12])
        self.assertFalse(plan['parts'])

    def receiver_interfaces(self):
        self.classes[2]['method_ids'] = []
        self.raw[2].methods = []
        for cid, names in ((2, ['demo/Task']), (1, []), (3, [])):
            self.classes[cid]['interfaces'] = names
            self.raw[cid].interfaces = list(names)

    def test_resolution_walk_retains_abstract_receiver_error_rows(self):
        self.receiver_interfaces()
        self.classes[2]['access'] = self.raw[2].access = 0x401
        table = self.prepare()['tables'][23]
        self.assertEqual(table['rows'], [dict(receiver=i, target=None, error=14) for i in (2, 3)])
        self.classes[3]['method_ids'].append(13)
        self.raw[3].methods = [dict(name='run', descriptor='()V', access=1, code=dict(bytes=b'\xb1'))]
        self.assertEqual(self.prepare()['tables'][23]['rows'], [
            dict(receiver=2, target=None, error=14), dict(receiver=3, target=13, error=0)])

    def test_resolution_walk_more_specific_abstract_redeclaration_hides_a_default(self):
        self.receiver_interfaces()
        default = self.raw[1].methods[0]
        default.update(access=1, code=dict(bytes=b'\xb1'))
        self.assertEqual(self.prepare()['tables'][23]['rows'], [
            dict(receiver=i, target=11, error=0) for i in (2, 3)])
        self.classes.append(dict(self.classes[1], id=4, name='demo/Sub', method_ids=[14], interfaces=['demo/Task']))
        self.raw.append(deepcopy(self.raw[1]))
        self.raw[4].name, self.raw[4].interfaces = 'demo/Sub', ['demo/Task']
        self.types[4] = dict(self.types[1], id=4, name='demo/Sub', ancestors=[1])
        self.raw[3].interfaces = self.classes[3]['interfaces'] = ['demo/Sub']
        self.types[3]['ancestors'].append(4)
        args = self.sources, 3, default, 1
        self.assertEqual(R._implementation(*args, interface=True), (14, 0))
        self.raw[4].methods[0].update(access=0x401, code=None)
        self.assertEqual(R._implementation(*args, interface=True), (None, 14))
        self.raw[4].methods[0].update(access=1, code=dict(bytes=b'\xb1'))
        self.raw[4].interfaces = self.classes[4]['interfaces'] = []
        self.types[4]['ancestors'] = []
        self.assertEqual(R._implementation(*args, interface=True), (None, 13))

    def test_resolution_walk_missing_interface_or_hierarchy_cycle_is_not_an_abstract_method(self):
        self.receiver_interfaces()
        self.raw[1].interfaces = self.classes[1]['interfaces'] = ['demo/Task']
        self.assertRaises(ValueError, self.prepare)
        self.raw[1].interfaces = self.classes[1]['interfaces'] = []
        self.raw[2].interfaces = []
        self.assertRaises(ValueError, self.prepare)
        self.classes[2]['interfaces'] = []
        self.assertRaisesRegex(ValueError, 'ancestry', self.prepare)

    def test_resolution_walk_interface_inaccessible_target_preserves_error(self):
        self.raw[2].methods[0]['access'] = 4
        self.assertEqual(self.prepare()['tables'][23]['rows'], [
            dict(receiver=i, target=None, error=15) for i in (2, 3)])

    def test_incomplete_or_ambiguous_class_hierarchy_is_rejected(self):
        for flags in (0x401, 2, 9):
            self.raw[2].methods[0]['access'] = flags
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.prepare()
        self.raw[2].methods.clear()
        self.classes[2]['method_ids'].clear()
        self.assertRaisesRegex(ValueError, 'full method selection', self.prepare)

    def test_conflicting_loader_cp_or_declaration_is_rejected(self):
        for row, field, wrong in [(self.binding['dispatch'], 'resolved_index', 1),
                                  (self.binding['dispatch'], 'receiver_constraint', 3),
                                  (self.binding, 'resolved_method', 12), (self.member, 'interface', False),
                                  (self.member, 'name', 'other'), (self.member, 'descriptor', '(I)V'),
                                  (self.classes[0]['origin'], 'loader', 'other')]:
            before = row[field]
            row[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.prepare()
            row[field] = before

    def test_no_incomplete_objects_or_already_installed_entries(self):
        self.unit['imports'] = []
        self.assertRaisesRegex(ValueError, 'imports', self.prepare)
        self.unit['imports'] = [self.label]
        self.unit['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.prepare)
        self.unit['complete_COFF_equal'] = True
        self.selected['selected_dispatch_sites'][self.label] = {}
        self.assertRaises(ValueError, self.prepare)

    def test_tampered_layout_and_type_inventories_are_rejected(self):
        self.types[3]['ancestors'] = []
        self.assertRaisesRegex(ValueError, 'type inventory', self.prepare)
        self.types[3]['ancestors'] = [1, 2]
        (self.root / 'layouts').write_text('', 'utf8')
        self.assertRaisesRegex(ValueError, 'Changed source', self.prepare)

    def test_index_gap_or_inconsistent_cached_rows_cannot_be_repaired_by_pruning(self):
        table = dict(self.prepare()['tables'][23], assembly_unit=0)
        self.index([], [table])
        self.assertRaisesRegex(ValueError, 'reordered', self.prepare)
        table.update(id=0)
        table['rows'].pop()
        self.index([], [table])
        self.assertRaisesRegex(ValueError, 'Missing, reordered', self.prepare)

    def test_existing_database_entry_cannot_be_silently_replaced(self):
        ready = self.prepare()
        prior = dict(ready['records'][self.label], table=0, assembly_unit=0, diagnostic=None)
        table = dict(ready['tables'][23], id=0, assembly_unit=0)
        self.index([prior], [table])
        self.assertRaisesRegex(ValueError, 'Only missing original callers', self.prepare)
        self.index([prior], [])
        self.assertRaisesRegex(ValueError, 'no original table', self.prepare)

    def test_reordered_physical_calls_cannot_hide_a_caller(self):
        body = self.raw[0].methods[0]['code']
        body['bytes'] = b'\x00' + body['bytes']
        self.assertRaisesRegex(ValueError, 'caller Code', self.prepare)

    def _partition(self):
        return R.partition(self.sources, self.selected, [self.method], [self.unit], [self.label])

    def _indexed(self):
        record = self.prepare()['records'][self.label]
        return dict(record, table=0, assembly_unit=0, diagnostic=None)

    def test_absent_and_exact_virtual_entries_are_routed_separately(self):
        missing = self._partition()
        self.assertEqual(missing['absent'], [self.label])
        self.assertEqual(missing['replay'], [self.label])
        self.assertFalse(missing['cached'])
        self.index([self._indexed()], [])
        exact = self._partition()
        self.assertEqual(exact['cached'], [self.label])
        self.assertFalse(exact['replay'])
        self.assertFalse(exact['linked'] or exact['executed'])
        self.assertEqual(exact['positions'], missing['positions'])

    def test_unselected_method_sharing_constant_also_requires_replay(self):
        prior = self._indexed()
        self.index([prior], [])
        self.classes[0]['method_ids'].append(17)
        self.raw[0].methods.append(dict(self.raw[0].methods[0], name='another'))
        split = self._partition()
        self.assertEqual(split['incomplete'], {self.label: [17]})
        self.assertEqual(split['replay'], [self.label])
        self.assertEqual(split['cached'], [])
        self.assertEqual([p['caller'] for p in split['positions']], [10])

    def test_partition_rejects_fabricated_or_duplicate_callers(self):
        prior = self._indexed()
        for ids in ([10, 10], [10, 11], [10.0], [99]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.index([dict(prior, caller_methods=ids)], [])
                self._partition()
        self.index([prior, prior], [])
        self.assertRaises(ValueError, self._partition)

    def test_partition_checks_index_identity_before_route(self):
        prior = self._indexed()
        for key, value in [('class_sha256', '0' * 64), ('constant', 2), ('diagnostic', 1),
                           ('opcode', 182), ('descriptor', '()I'), ('table', None),
                           ('assembly_unit', False), ('dispatch', {})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.index([dict(prior, **{key: value})], [])
                self._partition()

    def test_partition_requires_live_original_call_and_matching_objects(self):
        self.index([self._indexed()], [])
        self.unit['imports'] = []
        self.assertRaises(ValueError, self._partition)
        self.unit['imports'] = [self.label]
        self.raw[0].methods[0]['code']['bytes'] = b'\xb1'
        self.assertRaises(ValueError, self._partition)

    def test_partition_excludes_existing_calls_and_pruned_tables(self):
        self.selected['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self._partition)
        self.selected['dispatch_rows_pruned'] = False
        self.selected['selected_dispatch_sites'][self.label] = {}
        self.assertRaises(ValueError, self._partition)
