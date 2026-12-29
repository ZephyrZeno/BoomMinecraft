"""Check method and frame binding for generated consumer callbacks."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch


spec = spec_from_file_location('member_test', Path(__file__).resolve().parents[1] / 'scripts/boom-aot-members.py')
X = module_from_spec(spec)
spec.loader.exec_module(X)


class MemberBindings(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        types = {cid: dict(id=cid, name=name, kind=kind, defining_loader=loader)
                 for cid, name, kind, loader in (
                     (1, 'java/lang/Object', 1, 'bootstrap'), (2, 'p/Work', 2, 'app'),
                     (3, 'V', 0, 'bootstrap'), (4, 'I', 0, 'bootstrap'), (5, 'D', 0, 'bootstrap'),
                     (6, 'Z', 0, 'bootstrap'), (7, '[I', 3, 'bootstrap'), (8, 'p/Other', 2, 'app'))}
        self.first, self.second = dict(loader='app'), dict(loader='child')
        self.files = SimpleNamespace(types=types, classes={9: dict(origin=self.first), 10: dict(origin=self.second)},
                                     type_names={(r['defining_loader'], r['name']): r for r in types.values()})
        references = {'Lp/Work;': 2, 'Lp/Other;': 8, 'Ljava/lang/Object;': 1, '[I': 7}
        self.files.ty = lambda loader, name: types[references[name]]
        self.records = []
        for host, origin, cid, name, sam in ((9, self.first, 2, 'p/Work', '(I)Z'),
                                            (10, self.second, 8, 'p/Other', '([I)Ljava/lang/Object;')):
            desc = '(D)L' + name + ';'
            plan = dict(host=dict(origin=origin, class_id=host), interface=dict(name=name, class_id=cid),
                        sam_name='map', sam_descriptor=sam, factory_descriptor=desc)
            methods = [dict(name=key, descriptor=d) for key, d in
                       [('<init>', '(D)V'), ('$capture', desc), ('map', sam)]]
            self.records.append(dict(contract=plan, methods=methods, object_constructor=dict(class_id=1)))

    def test_mixed_primitive_array_and_interface_bindings(self):
        self.assertEqual(X.member_bindings(self.files, self.records, 3), {
            'Ljava/lang/Object;': 1, 'Lp/Work;': 2, 'V': 3, 'I': 4, 'D': 5, 'Z': 6, '[I': 7, 'Lp/Other;': 8})

    def test_same_descriptor_with_another_type_id_is_not_merged(self):
        self.files.types[11] = dict(self.files.types[1], id=11, defining_loader='child')
        previous = self.files.ty
        self.files.ty = lambda loader, name: self.files.types[11] if (
            loader == 'child' and name == 'Ljava/lang/Object;') else previous(loader, name)
        with self.assertRaisesRegex(ValueError, 'conflicting types'):
            X.member_bindings(self.files, self.records, 3)

    def test_reject_changed_interface_and_wrong_primitive_or_void(self):
        with self.assertRaises(ValueError):
            X.member_bindings(self.files, self.records, 4)
        with patch.dict(self.files.types[5], kind=1), self.assertRaises(ValueError):
            X.member_bindings(self.files, self.records, 3)
        with patch.dict(self.records[1]['contract']['interface'], class_id=2), self.assertRaises(ValueError):
            X.member_bindings(self.files, self.records, 3)
        with patch.dict(self.records[0]['methods'][2], descriptor='(I)I'), self.assertRaises(ValueError):
            X.member_bindings(self.files, self.records, 3)


class ReflectionHistory(unittest.TestCase):
    def setUp(self):
        self.code = b'.code\nboom_method PROC FRAME\n ret\nboom_method ENDP\n'
        self.before = b'count 1\nold\n' + self.code
        self.after = b'count 2\nold\nnew\n' + self.code
        self.edits = [dict(offset=6, before='1', after='2'), dict(offset=12, before='', after='new\n')]

    @staticmethod
    def component(before, after, edits):
        output = sha256(after).hexdigest()
        delta = dict(base=sha256(before).hexdigest(), output=output, edits=edits)
        return dict(components=dict(NMTH=dict(kind='NMTH', assembly_sha256=output, format=None, patch=delta)))

    def replay(self, edits, before=None, after=None):
        recipe = self.component(before or self.before, after or self.after, edits)
        with patch.object(X, 'read', return_value=recipe):
            return X.reflection_history(self.before, [1])

    def test_unchanged_code_at_append_boundary(self):
        self.assertEqual(self.replay(self.edits), self.after)

    def test_multiple_successors(self):
        third = b'count 3\nold\nnew\nlast\n' + self.code
        edits = [dict(offset=6, before='2', after='3'), dict(offset=16, before='', after='last\n')]
        recipes = [self.component(self.before, self.after, self.edits), self.component(self.after, third, edits)]
        with patch.object(X, 'read', side_effect=recipes):
            self.assertEqual(X.reflection_history(self.before, [1, 2]), third)

    def test_reject_stale_digest(self):
        for args in (dict(before=b'other'), dict(after=b'other')):
            with self.assertRaises(ValueError):
                self.replay(self.edits, **args)

    def test_reject_changes_inside_procedure(self):
        after = self.before.replace(b'ret', b'nop')
        edits = [dict(offset=self.before.index(b'ret'), before='ret', after='nop')]
        with self.assertRaises(ValueError):
            self.replay(edits, after=after)

    def test_reject_overlap(self):
        with self.assertRaises(ValueError):
            self.replay([self.edits[0], *self.edits])

    def test_reject_wrong_old_value(self):
        with self.assertRaises(ValueError):
            self.replay([dict(self.edits[0], before='0'), self.edits[1]])


class VirtualHistory(unittest.TestCase):
    def setUp(self):
        self.state = dict(MHVR_delta=dict(path='last'), previous_MHVR=dict(path='earlier'))
        self.history = dict(last=dict(original_method_capacity=3, rows=[[2]]),
                            earlier=dict(MHVR_before=dict(path='base'), MHVR_delta=dict(path='first')),
                            first=dict(original_method_capacity=2, rows=[[1]]), base=dict(rows=[[0]]))

    def replay(self):
        with patch.object(X, 'read', side_effect=lambda ref: self.history[ref['path']]):
            return X.virtual_history(self.state)

    def test_reconstruct_identity_order(self):
        self.assertEqual(self.replay(), dict(original_method_capacity=3, rows=[[0], [1], [2]]))

    def test_reject_cycle(self):
        self.history['earlier'] = self.state
        with self.assertRaises(ValueError):
            self.replay()

    def test_reject_missing_prefix(self):
        self.history['base']['rows'].clear()
        with self.assertRaises(ValueError):
            self.replay()


class FrameOrigins(unittest.TestCase):
    def setUp(self):
        self.classes, self.methods, self.rows = {}, {}, []
        for uid, cid, entry in ((12, 1, b'server'), (33, 2, b'dependency')):
            digest = sha256(entry).hexdigest()
            self.classes[cid] = dict(id=cid, method_ids=[uid], origin=dict(sha256=digest, entry=entry))
            self.methods[uid] = dict(Class=cid, Class_SHA256=digest, declared_slot=0, Code_hex='b1')
            self.rows.append(dict(id=uid, class_id=cid, flags=1, code_length=1))

    def contracts(self):
        with patch.object(X.P.FRAMES, 'original_methods', return_value=('owner', [{}])), \
                patch.object(X.P.FRAMES, 'flags', return_value=1):
            return X.P.frame_contracts(self.rows, self.methods, self.classes, lambda cls: cls['origin']['entry'])

    def test_server_and_library_use_independent_classes(self):
        self.assertEqual([c['bytes'] for c in self.contracts()], [b'server', b'dependency'])

    def test_reject_misidentified_class(self):
        self.classes[2]['origin']['entry'] = b'server'
        with self.assertRaises(ValueError):
            self.contracts()

    def test_reject_missing_or_duplicate_uid(self):
        self.rows[1] = self.rows[0]
        with self.assertRaises(ValueError):
            self.contracts()

    def test_reject_wrong_slot(self):
        self.classes[1]['method_ids'] = [65]
        with self.assertRaises(ValueError):
            self.contracts()

    def test_reject_hidden_or_wrong_code_length(self):
        for key in ('flags', 'code_length'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.rows[0][key] = 2
                try:
                    self.contracts()
                finally:
                    self.rows[0][key] = 1


class MemberImports(unittest.TestCase):
    def setUp(self):
        self.record = dict(previous_members='epoch')
        methods = [dict(id=i, name=name, access=access) for i, name, access in (
            (10, '<init>', 2), (11, '$capture', 9), (12, 'accept', 1))]
        cb = dict(type_id=4, methods=methods)
        self.namespace = dict(new_normal_additions=[cb])
        self.factory = dict(record=cb, trace=dict(projected_sha256='trace'),
                            guarded_methods=[dict(UID=i, exports=[f'boom_m{i}']) for i in (1, 2)],
                            units=[dict(exports=['boom_m10', 'boom_m11', 'boom_m12'])])
        self.promoted = [dict(UID=1, old_row=[1, 2, 8, 0, None, None], new_row=[1, 2, 8, 1, 'boom_m1', None]),
                         dict(UID=2, old_row=[2, 3, 1, 2, None, 'boom_m2'], new_row=[2, 3, 1, 1, 'boom_m2', None])]
        frames = dict(trace_sha256='trace', records=[dict(uid=uid) for uid in (1, 2, 10, 11, 12)])
        self.proof = dict(promoted=dict(promoted=self.promoted), frames=frames, previous_members='epoch',
                          new_target_rows=[[11, 4, 9, 1, 'boom_m11', None], [12, 4, 1, 1, 'boom_m12', None]],
                          new_virtual_rows=[[uid, 4, i, 0, 0, 0] for i, uid in enumerate((10, 11, 12))])
        self.members = dict(proof=self.proof, symbols=X.SYMBOLS, verified=True,
                            runtime_metadata_installed=False, **X.B.FLAGS)

    def check(self):
        return X.member_requirements(self.record, self.factory, self.namespace, self.members)

    def demand_imports(self, **owners):
        module = X.B._load('boom-aot-demand-members')
        previous = dict(boom_m1='java', boom_m2='java', boom_m11='lambda', boom_m12='lambda')
        proposal = dict(symbol_owners={**previous, **owners}, pack=dict(object='java'))
        group = dict(records=[self.factory['record']], units=[dict(object='lambda')])
        return module.target_imports(self.proof, proposal, dict(group=group))

    def test_demand_only_adds_gap_and_new_bridge_and_factory(self):
        self.assertEqual(self.demand_imports(), ['boom_m1', 'boom_m11', 'boom_m12'])
        with self.assertRaises(ValueError):
            self.demand_imports(boom_m2='old-pending')
        with self.assertRaises(ValueError):
            self.demand_imports(boom_m12='java')

    def test_demand_rejects_a_retargeted_pending_row(self):
        self.promoted[1]['old_row'][-1] = 'boom_m1'
        with self.assertRaises(ValueError):
            self.demand_imports()

    def test_demand_rejects_mutated_virtual_identity_and_extra_constructor(self):
        self.proof['new_virtual_rows'][0][4] = 9
        with self.assertRaises(ValueError):
            self.demand_imports()
        self.proof['new_virtual_rows'][0][4] = 0
        self.proof['new_target_rows'].insert(0, [10, 4, 2, 1, 'boom_m10', None])
        with self.assertRaises(ValueError):
            self.demand_imports()

    def test_demand_keeps_initialization_outside_ordinary_methods(self):
        import tempfile
        module = X.B._load('boom-aot-demand-members')
        with tempfile.TemporaryDirectory() as tmp:
            units, methods, hashes = [], [], {}
            for uid, name in enumerate(('work', '<init>', '<clinit>'), 1):
                data = ''
                for label in (f'boom_m{uid}', f'boom_m{uid}_body'):
                    part = f'{label} PROC FRAME\n ret\n{label} ENDP\n'
                    data += part
                    hashes[label] = sha256(part.encode('ascii')).hexdigest()
                asm = X.R.save_bytes(Path(tmp) / f'{uid}.asm', data.encode('ascii'))
                units.append(dict(UID=uid, assembly=asm, complete_COFF_equal=True))
                methods.append(dict(UID=uid, name=name, assembly_SHA256=asm['digest']['sha256']))
            pack = dict(procedures=hashes.copy())
            selection = dict(selected_function_sha256=hashes)
            ordinary, code, special = module.original_procedures(methods, units[::-1], selection, pack)
            self.assertEqual([m['UID'] for m in ordinary], [1])
            self.assertEqual(set(code), {'boom_m1', 'boom_m1_body'})
            self.assertEqual(special, {'<init>': [2], '<clinit>': [3]})
            with patch.dict(hashes, boom_m2_body='changed'), self.assertRaises(ValueError):
                module.original_procedures(methods, units, selection, pack)
            with self.assertRaises(ValueError):
                module.original_procedures(methods, units[:-1], selection, pack)

    def test_pending_target_reuses_existing_import(self):
        changes = self.check()
        self.assertEqual(changes[X.P.DIRECTORY], {'boom_m1', 'boom_m11', 'boom_m12'})
        self.assertEqual(changes[X.P.ROM], {f'boom_trace_method{i}' for i in (1, 2, 10, 11, 12)})
        self.assertFalse(changes[X.REFLECTION])

    def test_wrong_original_class(self):
        self.promoted[1]['new_row'][1] = 5
        with self.assertRaises(ValueError):
            self.check()

    def test_no_silent_constructor_target(self):
        self.proof['new_target_rows'].insert(0, [10, 4, 2, 1, 'boom_m10', None])
        with self.assertRaises(ValueError):
            self.check()

    def test_no_overwritten_virtual_selector(self):
        self.proof['new_virtual_rows'][2][3] = 4
        with self.assertRaises(ValueError):
            self.check()

    def test_no_unpaired_method(self):
        self.factory['units'][0]['exports'].remove('boom_m12')
        with self.assertRaises(ValueError):
            self.check()

    def test_no_missing_trace(self):
        self.proof['frames']['records'].pop()
        with self.assertRaises(ValueError):
            self.check()
