"""Retained ordinary and hidden receivers in original Object tables."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-dispatch-expanded-source.py'
spec = importlib.util.spec_from_file_location('test_expanded_source', path)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


def receiver(cid, parent=1, *methods):
    return dict(type_id=cid, class_id=cid, class_mirror=dict(superclass=parent), methods=list(methods))


class NamedCompilerInputs(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.original = root / 'definition.class'
        self.original.write_bytes(b'original')
        self.current = D.T.A.artifact(self.original)
        self.subdir = root / 'other'
        self.subdir.mkdir()
        # Exercise the production resolver without requiring junction privileges.
        self.alias = dict(self.current, path=str(self.subdir / '..' / self.original.name))

    def test_resolved_alias_preserves_the_original_receipt(self):
        self.assertNotEqual(self.alias['path'], self.current['path'])
        self.assertTrue(D._same_input(self.alias, self.current))
        self.assertTrue(D._same_input(self.current, self.alias))

    def test_identical_copy_is_not_the_original_input(self):
        copy = self.subdir / self.original.name
        copy.write_bytes(self.original.read_bytes())
        self.assertFalse(D._same_input(self.current, D.T.A.artifact(copy)))

    def test_alias_cannot_hide_different_metadata(self):
        for ref in (dict(self.alias, digest=dict(self.alias['digest'], size=2)),
                    dict(self.alias, digest=dict(self.alias['digest'], sha256='b' * 64)),
                    dict(self.alias, extra='unrecorded'), dict(self.alias, path='definition.class')):
            with self.subTest(ref=ref):
                self.assertFalse(D._same_input(ref, self.current))

    def test_resolved_path_must_still_match_the_original_bytes(self):
        self.original.write_bytes(b'modified')
        with self.assertRaisesRegex(ValueError, 'Changed source artifact'):
            D._same_input(self.alias, self.current)


class NamedInterfaceDispatch(unittest.TestCase):
    def setUp(self):
        digest = 'a' * 64
        self.signature = ('readNative', '(Lpkg/Data;)V')
        self.raw_methods = [dict(name=n, descriptor=self.signature[1], access=17)
                            for n in ('read', 'readNative')]
        self.methods = [dict(m, id=40+i, class_id=20, ordinal=i, code_length=1,
                             code_sha256=hashlib.sha256(b'\xb1').hexdigest())
                        for i, m in enumerate(self.raw_methods)]
        self.record = dict(
            definition_profile='ordinary-generated-named-Class-v1', type_id=20, class_id=20,
            raw_class_name='pkg/Proxy', defined_name='pkg.Proxy', runtime_class_name='pkg.Proxy',
            hidden=False, compiler_definition_key='named-proxy', source_sha256=digest, methods=self.methods,
            type=dict(id=20, name='pkg/Proxy', source_sha256=digest, ancestors=[6], kind=1),
            class_mirror=dict(type_id=20, raw_access=17), class_file=dict(digest=dict(sha256=digest)),
            source_refs=dict(compiler_proof='proof', compiler_links='links'))
        self.documents = dict(
            proof=dict(verified=True, link_plan='reservation', original_Classfile=self.record['class_file'],
                       complete_COFF_equal=True, complete_method_emission_equal=True,
                       original_Code_CP_PC_and_exception_ranges_preserved=True),
            reservation=dict(verified=True, link_plan='links', proposed_ClassID=20, proposed_method_UIDs=[40, 41]),
            links=dict(definition_key='named-proxy', original_types=[]))
        raw = SimpleNamespace(name='pkg/Proxy', access=17, methods=self.raw_methods, code=lambda m: dict(bytes=b'\xb1'))
        self.answer = (41, 0)
        model = SimpleNamespace(inventory={40: (20,), 41: (20,)}, indices={40: 0, 41: 1},
                                select=lambda cid, uid, interface: self.answer)
        module = SimpleNamespace(N=None, D=None, receiver_model=lambda *a: (
            model, dict(raw_ancestry=[dict(class_file=self.record['class_file'])])))

        def checked(ref):
            return SimpleNamespace(read_bytes=lambda: json.dumps(self.documents[ref]).encode()
                                   if isinstance(ref, str) else b'class')

        module.__file__ = 'named.py'
        module.N = module.D = module
        for mock in (patch.object(D, '_load', return_value=module),
                     patch.object(D.T.A, 'checked', side_effect=checked),
                     patch.object(D.T.A, 'artifact', side_effect=lambda name: name),
                     patch.object(D.T.C.I, 'Source', return_value=raw),
                     patch.object(D, 'interface_method', return_value=(6, self.signature, True))):
            mock.start()
            self.addCleanup(mock.stop)

    def expand(self, **changes):
        return D.interface_extension(SimpleNamespace(classes=[]), dict(resolved_method=12, rows=[]),
                                     {}, [dict(self.record, **changes)])

    def test_same_descriptor_needs_the_correct_name_and_ordinal(self):
        rows, inputs = self.expand()
        self.assertEqual(rows, [dict(receiver=20, target=41, error=0)])
        self.assertIn(self.record['class_file'], inputs)
        for answer in ((40, 0), (None, 14)):
            self.answer = answer
            self.assertRaises(ValueError, self.expand)

    def test_reject_changed_class_or_compiler_identity(self):
        for change in [dict(class_id=21), dict(hidden=True), dict(source_sha256='b' * 64),
                       dict(compiler_definition_key='other'), dict(defined_name='other.Proxy')]:
            self.assertRaises(ValueError, self.expand, **change)
        for key, values in [('proof', dict(complete_COFF_equal=False)),
                            ('reservation', dict(proposed_method_UIDs=[41, 40])),
                            ('reservation', dict(proposed_ClassID=19))]:
            with patch.dict(self.documents[key], values):
                self.assertRaises(ValueError, self.expand)

    def test_reject_changed_method_bytes_or_owner(self):
        for change in [dict(class_id=21), dict(ordinal=0), dict(code_sha256='e' * 64),
                       dict(code_length=2), dict(access=9)]:
            with patch.dict(self.methods[1], change):
                self.assertRaises(ValueError, self.expand)


class CapturedInterfaceDispatch(unittest.TestCase):
    def setUp(self):
        self.sources = SimpleNamespace(classes={
            5: dict(origin=dict(sha256='host')),
            6: dict(name='p/Action', method_ids=[12], origin=dict(sha256='interface'))})
        self.table = dict(resolved_method=12, rows=[dict(receiver=9, target=24, error=0)])
        self.interface = dict(type_id=6, name='p/Action', method_uid=12,
                              class_file=dict(digest=dict(sha256='interface')))
        self.proof = dict(type_ids={'Ljava/lang/Object;': 1}, interfaces=[self.interface],
                          class_file=dict(digest=dict(sha256='template')),
                          host=dict(type_id=5, nest_host_type_id=5, loader=2, module=4, source_sha256='host'))
        self.method = dict(name='run', descriptor='()Ljava/lang/Object;', access=1)
        self.raw = SimpleNamespace(name='p/Host$$Lambda', access=0x1030, methods=[{}, self.method],
                                   code=lambda _: dict(bytes=b'\x01\xb0'))
        original = patch.object(D, 'interface_method', return_value=(6, ('run', '()Ljava/lang/Object;'), True))
        definition = patch.object(D, '_captured_definition', return_value=(self.proof, self.raw, ['evidence']))
        original.start()
        self.read = definition.start()
        self.addCleanup(original.stop)
        self.addCleanup(definition.stop)

    def slot(self, cid=20, uid=41):
        return dict(
            definition_profile='caller-captured-reference-lambda', definition_source=dict(path='proof'),
            type_id=cid, class_id=cid, source_sha256='template', class_file=self.proof['class_file'],
            raw_class_name=self.raw.name, defined_name=self.raw.name,
            runtime_class_name=f'p.Host$$Lambda/0x{cid:016x}', lookup_type=5, access_domain_alias=5,
            effective_nest_host=5, type=dict(kind=1, parent_component=1, ancestors=[1, 6]),
            class_mirror=dict(type_id=cid, raw_access=0x1030, superclass=1, loader=2, module=4),
            methods=[dict(id=uid-1, class_id=cid, ordinal=0, name='<init>'),
                     dict(self.method, id=uid, class_id=cid, ordinal=1, code_length=2,
                          code_sha256=hashlib.sha256(b'\x01\xb0').hexdigest())])

    def expand(self, *records):
        return D.interface_extension(self.sources, self.table, {}, records)

    def test_one_definition_retains_each_hidden_method(self):
        rows, inputs = self.expand(self.slot(), self.slot(21, 43))
        self.assertEqual(rows, [dict(receiver=20, target=41, error=0), dict(receiver=21, target=43, error=0)])
        self.assertEqual(inputs, ['evidence'])
        self.read.assert_called_once()
        self.interface['declared_slot'] = 0
        self.assertEqual(self.expand(self.slot())[0], rows[:1])

    def test_rejects_changed_interface_or_ambiguous_slot(self):
        for change in [dict(type_id=7), dict(name='p/Other'), dict(method_uid=13),
                       dict(declared_slot=1), dict(declared_slot=False)]:
            with self.subTest(change=change), patch.dict(self.interface, change):
                self.assertRaises(ValueError, self.expand, self.slot())
        self.sources.classes[6]['method_ids'].append(13)
        self.assertRaises(ValueError, self.expand, self.slot())

    def test_rejects_changed_capture_identity(self):
        for change in [dict(source_sha256='other'), dict(defined_name='other'), dict(lookup_type=3),
                       dict(runtime_class_name='other'), dict(effective_nest_host=9), dict(class_id=21)]:
            with self.subTest(change=change):
                self.assertRaises(ValueError, self.expand, dict(self.slot(), **change))
        record = self.slot()
        record['class_mirror']['loader'] = 1
        self.assertRaises(ValueError, self.expand, record)

    def test_rechecks_every_slot_even_when_definition_is_cached(self):
        for change in [dict(code_sha256='other'), dict(access=9), dict(ordinal=0), dict(class_id=20),
                       dict(id=44), dict(name='call'), dict(descriptor='()V'), dict(code_length=1)]:
            record = self.slot(21, 43)
            record['methods'][1].update(change)
            with self.subTest(change=change):
                self.assertRaises(ValueError, self.expand, self.slot(), record)

    def test_rejects_repeated_target_and_out_of_order_receiver(self):
        self.assertRaises(ValueError, self.expand, self.slot(), self.slot(21, 41))
        self.assertRaises(ValueError, self.expand, self.slot(), self.slot(19, 43))


class DefaultDispatch(unittest.TestCase):
    def setUp(self):
        self.signature = ('items', '()I')
        self.methods = dict(name='items', descriptor='()I', access=1)
        self.classes, self.types, self.raw = {}, {}, {}
        for cid, name, kind, ancestors in [(1, 'java/lang/Object', 1, []), (2, 'Parent', 2, [1]),
                                           (3, 'Child', 2, [1, 2])]:
            self.classes[cid] = dict(id=cid, name=name, method_ids=[], origin=dict(sha256=str(cid) * 64))
            self.types[cid] = dict(id=cid, kind=kind, name=name, ancestors=ancestors, source_sha256=str(cid) * 64)
            self.raw[cid] = SimpleNamespace(name=name, access=1 if cid == 1 else 0x601, methods=[],
                                            code=lambda m: None if m['access'] & 0x400 else dict(bytes=b'\x03\xac'))
        self.declare(2, 20)
        self.sources = SimpleNamespace(classes=self.classes, types=self.types, raw=lambda c: self.raw[c['id']],
            lookup=lambda loader, name: next(c for c in self.classes.values() if c['name'] == name))
        self.selected = {'20': self.selection(2)}
        self.record = dict(type_id=10, class_id=10, class_mirror=dict(type_id=10),
                           class_file=dict(path='generated.class', digest=dict(sha256='f' * 64)),
                           type=dict(id=10, name='Generated', defining_loader='app', kind=1, parent_component=1,
                                     ancestors=[1, 2, 3], source_sha256='f' * 64),
                           contract=dict(interface=dict(class_id=3, name='Child', source_sha256='3' * 64),
                                         sam_name='run', sam_descriptor='()V'), methods=[])
        self.body = SimpleNamespace(name='Generated', parent='java/lang/Object', interfaces=['Child'],
                                    access=1, methods=[])
        self.resolver = D._load('normal-lambda-inherited-dispatch-source')

    def declare(self, cid, uid, flags=1):
        self.classes[cid]['method_ids'].append(uid)
        self.raw[cid].methods.append(dict(self.methods, access=flags))

    def selection(self, cid):
        return dict(class_id=cid, name='items', descriptor='()I', source_sha256=str(cid) * 64,
                    code_sha256=hashlib.sha256(b'\x03\xac').hexdigest())

    def resolve(self):
        return D._inherited_default(self.sources, self.record, self.body, self.signature,
                                    self.selected, self.resolver)

    def test_two_receivers_can_share_the_same_original_default(self):
        other = dict(self.record, type_id=11, class_id=11, class_mirror=dict(type_id=11),
                     type=dict(self.record['type'], id=11))
        with patch.object(D, 'interface_method', return_value=(2, self.signature, False)), \
                patch.object(D.T.A, 'checked') as checked, patch.object(D.T.C.I, 'Source', return_value=self.body):
            checked.return_value.read_bytes.return_value = b'generated'
            rows, _ = D.interface_extension(self.sources, dict(rows=[]), {}, [self.record, other],
                                             selected_methods=self.selected)
        self.assertEqual(rows, [dict(receiver=i, target=20, error=0) for i in (10, 11)])

    def test_more_specific_default_needs_its_own_selected_body(self):
        self.assertEqual(self.resolve(), 20)
        self.declare(3, 21)
        self.assertRaises(ValueError, self.resolve)
        self.selected['21'] = self.selection(3)
        self.assertEqual(self.resolve(), 21)
        self.selected['21']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.resolve)

    def test_no_fallback_through_reabstracted_method(self):
        self.declare(3, 21, 0x401)
        self.assertRaises(ValueError, self.resolve)

    def test_object_declaration_takes_precedence(self):
        self.declare(1, 11)
        self.assertRaises(ValueError, self.resolve)

    def test_generated_override_in_either_inventory_prevents_default(self):
        for methods in (self.body.methods, self.record['methods']):
            methods.append(self.methods)
            self.assertRaises(ValueError, self.resolve)
            methods.clear()
        self.record['contract'].update(sam_name='items', sam_descriptor='()I')
        self.assertRaises(ValueError, self.resolve)

    def test_changed_generated_ancestry(self):
        self.record['type']['ancestors'].append(4)
        self.assertRaises(ValueError, self.resolve)
        self.record['type']['ancestors'].pop()
        self.body.interfaces.append('Extra')
        self.assertRaises(ValueError, self.resolve)

    def test_mismatched_original_class_or_missing_selection(self):
        self.types[2]['source_sha256'] = 'b' * 64
        self.assertRaises(ValueError, self.resolve)
        self.types[2]['source_sha256'] = '2' * 64
        self.selected.clear()
        self.assertRaises(ValueError, self.resolve)


class SerializableComparatorDispatch(unittest.TestCase):
    def setUp(self):
        from serializable_comparator import S, contract, integer_contract
        self.S = S
        tmp = TemporaryDirectory(dir=path.parents[1] / '.boom', prefix='dispatch-marker-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.classes = {name: dict(name=name, id=cid, origin=dict(loader='bootstrap', sha256=name))
                        for cid, name in [(7, 'java/lang/Object'), (4434, S.SERIAL), (6353, S.K.OWNER)]}
        self.marker = SimpleNamespace(name=S.SERIAL, access=0x601, methods=[], interfaces=[])
        self.sources = SimpleNamespace(
            lookup=lambda loader, name: self.classes.get(name) if loader == 'bootstrap' else None,
            raw=lambda cls: self.marker if cls['id'] == 4434 else SimpleNamespace(access=0x601),
            types={4434: dict(ancestors=[7]), 6353: dict(ancestors=[7])})
        self.records = [self.record(contract(), 88, 100), self.record(integer_contract(), 89, 104)]

    def record(self, plan, cid, base):
        for item in ('interface', 'marker_interface'):
            plan[item]['source_sha256'] = plan[item]['name']
        blob = self.S.generated_class(plan)
        raw = self.S.C.I.Source(blob)
        file = self.root / f'{cid}.class'
        file.write_bytes(blob)
        ref = D.T.A.artifact(file)
        sha = ref['digest']['sha256']
        methods = []
        for slot, method in enumerate(raw.methods):
            code = raw.code(method)['bytes']
            methods.append(dict(id=base + slot, class_id=cid, access=method['access'], original=False,
                                name=method['name'], descriptor=method['descriptor'], code_length=len(code),
                                code_sha256=hashlib.sha256(code).hexdigest()))
        return dict(type_id=cid, class_id=cid, class_mirror=dict(type_id=cid), class_file=ref, methods=methods,
                    contract=plan, origin=dict(sha256=sha, generated=dict(generator=plan['rule'])),
                    type=dict(id=cid, name=raw.name, defining_loader='bootstrap', kind=1, parent_component=7,
                              ancestors=[7, 4434, 6353], source_sha256=sha))

    def extend(self):
        signature = ('compare', self.S.K.SAM)
        with patch.object(D, 'interface_method', return_value=(6353, signature, True)):
            return D.interface_extension(self.sources, dict(rows=[]), {}, self.records)

    def test_both_serializable_overloads(self):
        rows, inputs = self.extend()
        self.assertEqual(rows, [dict(receiver=88, target=102, error=0), dict(receiver=89, target=106, error=0)])
        self.assertTrue(all(record['class_file'] in inputs for record in self.records))

    def equals_selection(self):
        root = self.classes['java/lang/Object']
        root['method_ids'] = [47]
        for cls in self.classes.values():
            cls['origin']['source_id'] = 'jdk:java.base'
        obj = SimpleNamespace(access=0x21, methods=[dict(name='equals', descriptor='(Ljava/lang/Object;)Z', access=1)],
                              code=lambda m: dict(bytes=b'\x03\xac'))
        original = self.sources.raw
        self.sources.raw = lambda cls: obj if cls['id'] == 7 else original(cls)
        equals = D.T.C.source_member(self.sources, root, 'equals', '(Ljava/lang/Object;)Z')
        for r in self.records:
            r['class_mirror']['superclass'] = 7
            r['contract']['object_equals'] = dict(equals)
        return {'47': dict(class_id=7, name='equals', descriptor=equals['descriptor'],
                           source_sha256=equals['class_sha256'], code_sha256=equals['code_sha256'])}

    def equality_rows(self, selected):
        signature = ('equals', '(Ljava/lang/Object;)Z')
        with patch.object(D, 'interface_method', return_value=(6353, signature, True)):
            return D.interface_extension(self.sources, dict(rows=[]), {}, self.records, selected_methods=selected)[0]

    def test_objects_share_original_equals_and_retain_distinct_compare_methods(self):
        selected = self.equals_selection()
        self.assertEqual(self.equality_rows(selected), [dict(receiver=i, target=47, error=0) for i in (88, 89)])
        self.assertEqual([row['target'] for row in self.extend()[0]], [102, 106])

    def test_comparator_equals_requires_selected_object_code(self):
        selected = self.equals_selection()
        self.assertRaises(ValueError, self.equality_rows, {})
        for change in (dict(code_sha256='wrong'), dict(class_id=6353), dict(name='compare')):
            self.assertRaises(ValueError, self.equality_rows, {'47': dict(selected['47'], **change)})

    def test_comparator_equals_rechecks_stored_target_and_superclass(self):
        selected = self.equals_selection()
        self.records[1]['contract']['object_equals']['method'] = 48
        self.assertRaises(ValueError, self.equality_rows, selected)
        self.records[1]['contract']['object_equals']['method'] = 47
        self.records[1]['class_mirror']['superclass'] = 8
        self.assertRaises(ValueError, self.equality_rows, selected)

    def test_equals_cannot_replace_an_override_or_another_method(self):
        selected = self.equals_selection()
        with patch.object(D, 'interface_method', return_value=(6353, ('equals', '(I)Z'), True)):
            self.assertRaises(ValueError, D.interface_extension, self.sources, dict(rows=[]), {},
                              self.records, selected_methods=selected)
        self.records[0]['methods'].append(dict(name='equals', descriptor='(Ljava/lang/Object;)Z'))
        self.assertRaises(ValueError, self.equality_rows, selected)

    def test_comparator_equals_verifies_serializable_marker(self):
        selected = self.equals_selection()
        self.records[1]['contract']['marker_interface']['source_sha256'] = 'changed'
        self.assertRaises(ValueError, self.equality_rows, selected)

    def test_marker_is_not_accepted_for_unrelated_factories(self):
        self.records[0]['contract']['rule'] = 'ordinary'
        self.assertRaises(ValueError, self.extend)

    def test_changed_marker_identity(self):
        self.records[1]['contract']['marker_interface']['source_sha256'] = 'changed'
        self.assertRaises(ValueError, self.extend)

    def test_marker_must_not_declare_methods(self):
        self.marker.methods = [dict(name='unexpected')]
        self.assertRaises(ValueError, self.extend)

    def test_missing_marker_ancestor(self):
        self.records[0]['type']['ancestors'].remove(4434)
        self.assertRaises(ValueError, self.extend)

    def test_changed_serialization_contract(self):
        self.records[0]['contract']['bootstrap_flags'] = 0
        self.assertRaises(ValueError, self.extend)

    def test_wrong_compare_code(self):
        self.records[0]['methods'][2]['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.extend)


class ExpandedDispatch(unittest.TestCase):
    def setUp(self):
        self.table = dict(id=4, resolved_method=8, interface=False, array_target=8, array_error=0,
                          rows=[dict(receiver=1, target=8, error=0), dict(receiver=3, target=9, error=0)])
        self.method = dict(class_id=1, name='equals', descriptor='(Ljava/lang/Object;)Z')
        self.override = dict(self.method, class_id=10, access=17, id=21, code_length=8)
        self.generated = [receiver(10, 1, self.override), receiver(11, 10), receiver(12, 3), receiver(13)]

    def expand(self):
        return D.extension(self.table, self.method, 1, self.generated)

    def interface_rows(self, **changes):
        root = dict(id=1, name='java/lang/Object', method_ids=[8],
                    origin=dict(loader='bootstrap', sha256='d' * 64))
        raw = SimpleNamespace(methods=[dict(self.method, access=1)], code=lambda m: dict(bytes=b'abc'))
        method = dict(self.method, source_sha256='d' * 64, code_sha256=hashlib.sha256(b'abc').hexdigest())
        dispatch = dict(interface=True, resolved_owner=1, resolved_index=0)
        site = dict(table=7, descriptor=self.method['descriptor'], opcode=185,
                    resolved_method=8, dispatch=dispatch, diagnostic=None)
        args = dict(sources=SimpleNamespace(raw=lambda owner: raw), root=root,
                    table=dict(self.table, id=7, interface=True, diagnostic=None),
                    sites={'a': site}, declaration=method, records=self.generated)
        for key, value in changes.items():
            if key == 'site':
                args['sites']['b'] = dict(site, **value)
            else:
                args[key].update(value)
        return D.interface_object_extension(**args)

    def test_interface_resolution_keeps_object_overrides_and_inheritance(self):
        self.assertEqual(self.interface_rows(), self.expand())
        self.assertFalse(self.table['interface'])

    def test_interface_resolution_checks_all_callers(self):
        for change in (dict(opcode=182), dict(resolved_method=9), dict(descriptor='()I'),
                       dict(dispatch=dict(interface=True, resolved_owner=1, resolved_index=1))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.interface_rows(site=change)

    def test_interface_resolution_requires_original_code_and_array_target(self):
        for change in (dict(root=dict(method_ids=[8, 8])), dict(table=dict(array_target=7)),
                       dict(declaration=dict(code_sha256='0' * 64)), dict(table=dict(interface=False))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.interface_rows(**change)

    def test_declared_and_inherited_targets(self):
        self.assertEqual([(r['receiver'], r['target']) for r in self.expand()],
                         [(10, 21), (11, 21), (12, 9), (13, 8)])
        self.assertEqual(len(self.table['rows']), 2)

    def test_hash_code_uses_its_own_descriptor(self):
        self.method.update(name='hashCode', descriptor='()I')
        self.assertEqual([r['target'] for r in self.expand()], [8, 8, 9, 8])

    def test_to_string_keeps_generated_and_inherited_overrides(self):
        self.method.update(name='toString', descriptor='()Ljava/lang/String;')
        self.override.update(name='toString', descriptor='()Ljava/lang/String;')
        self.assertEqual([r['target'] for r in self.expand()], [21, 21, 9, 8])
        self.assertEqual(self.interface_rows(), self.expand())
        self.override['descriptor'] = '()Ljava/lang/Object;'
        self.assertEqual([r['target'] for r in self.expand()], [8, 8, 9, 8])
        self.assertRaises(ValueError, self.interface_rows, declaration=dict(code_sha256='0' * 64))

    def test_native_declaration_and_proxy_override(self):
        origin = dict(loader='bootstrap', source_id='jdk:java.base', sha256='a' * 64)
        root = dict(name='java/lang/Object', id=1, origin=origin, method_ids=[8])
        method = dict(name='hashCode', descriptor='()I', access=0x101)
        raw = SimpleNamespace(methods=[method], code=lambda m: None)
        sources = SimpleNamespace(raw=lambda owner: raw)
        native = dict(method=8, class_id=1, class_sha256=origin['sha256'],
                      owner=root['name'], loader='bootstrap', source_id='jdk:java.base',
                      operation=0, **method)
        selection = dict(selected_methods={}, selected_runtime_provider_natives={'8': native})
        self.method = D.object_declaration(sources, selection, root, 8)
        self.override.update(name='hashCode', descriptor='()I')
        self.assertEqual([r['target'] for r in self.expand()], [21, 21, 9, 8])
        for key, value in [('method', 9), ('descriptor', '()J'), ('class_sha256', 'c' * 64),
                           ('source_id', 'other'), ('operation', 1)]:
            with self.subTest(key=key), patch.dict(native, {key: value}):
                self.assertRaises(ValueError, D.object_declaration, sources, selection, root, 8)
        selection['selected_methods']['8'] = method
        self.assertRaises(ValueError, D.object_declaration, sources, selection, root, 8)

    def test_unknown_parent(self):
        self.generated.append(receiver(14, 999))
        with self.assertRaises(ValueError):
            self.expand()

    def test_duplicate_and_out_of_order_receiver(self):
        for cid in (1, 10, 13):
            with self.subTest(cid=cid), self.assertRaises(ValueError):
                D.extension(self.table, self.method, 1, self.generated + [receiver(cid)])

    def test_wrong_override_owner_or_flags(self):
        for patch in (dict(access=9), dict(access=0x101), dict(access=0x401), dict(access=2),
                      dict(class_id=11), dict(code_length=0), dict(id=-1)):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                D.extension(self.table, self.method, 1, [receiver(10, 1, dict(self.override, **patch))])

    def test_duplicate_method_descriptor(self):
        self.generated[0]['methods'].append(self.override)
        with self.assertRaises(ValueError):
            self.expand()

    def test_wrong_declaration_array_and_interface(self):
        for patch in (dict(interface=True), dict(array_error=13), dict(array_target=None),
                      dict(resolved_method=99, array_target=99)):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                D.extension(dict(self.table, **patch), self.method, 1, self.generated)
        self.method.update(name='toString')
        with self.assertRaises(ValueError):
            self.expand()

    def test_only_ordinary_layouts_receive_rows(self):
        captures = dict(receiver(30), definition_profile='caller-captured-reference-lambda',
                        type={}, fields=[])
        slots = [dict(receiver(28), static_field={}), captures,
                 dict(receiver(33), definition_profile='caller-sensitive-injected-invoker', fields=[])]
        ns = dict(all_slots=slots, all_named_additions=[receiver(29)],
                  all_normal_additions=[receiver(34)], type_capacity=35)
        prefix = dict(generated=[receiver(25)])
        self.assertEqual([r['type_id'] for r in D.receivers(prefix, ns)], [25, 29, 30, 34])
        self.assertEqual(len(prefix['generated']), 1)
        slots.append(dict(captures))
        with self.assertRaises(ValueError):
            D.receivers(prefix, ns)
        slots.pop()
        del captures['type']
        with self.assertRaises(ValueError):
            D.receivers(prefix, ns)

    def test_runtime_replay_rejects_lost_or_changed_rows(self):
        extra = self.expand()
        rendered = D.T.D.table_source(dict(self.table, rows=self.table['rows'] + extra))
        prefix = '.const\nALIGN 8\nPUBLIC boom_batch_vtable4\n'
        item = dict(table_id=4, original_table=self.table, extension_rows=extra,
                    canonical_section_alignment_and_export_prefix=prefix,
                    complete_runtime_table_Source_SHA256=hashlib.sha256(rendered[len(prefix):].encode()).hexdigest())
        self.assertEqual(D.T.D.table_source(D.runtime_table(item)), rendered)
        for rows in (extra[:-1], [dict(extra[0], target=8), *extra[1:]], extra[::-1]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                D.runtime_table(dict(item, extension_rows=rows))
