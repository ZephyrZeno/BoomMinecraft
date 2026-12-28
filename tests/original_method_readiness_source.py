"""Ordinary Code readiness never follows from metadata or symbol names alone."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('readiness_under_test',
    ROOT / 'scripts/original-method-readiness-source.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class OwnerSelection(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(method_id=7, class_id=3, class_sha256='a' * 64),
                     dict(method_id=8, class_id=1, class_sha256='b' * 64),
                     dict(method_id=9, class_id=3, class_sha256='a' * 64)]
        self.known = dict(class_id=1, source_sha256='b' * 64)

    def test_owners_are_unique_sorted_and_exclude_existing_states(self):
        self.assertEqual(R.required_classes(self.rows, []), [1, 3])
        self.assertEqual(R.required_classes(self.rows, [self.known]), [3])
        self.assertEqual(R.required_classes(self.rows, [self.known, dict(class_id=3, source_sha256='a' * 64)]), [])

    def test_class_identity_conflict(self):
        self.assertRaises(ValueError, R.required_classes, self.rows, [dict(self.known, source_sha256='c' * 64)])
        self.rows[2]['class_sha256'] = 'c' * 64
        self.assertRaises(ValueError, R.required_classes, self.rows, [])

    def test_duplicate_or_invalid_owner_request(self):
        self.assertRaises(ValueError, R.required_classes, self.rows, [self.known, self.known])
        self.assertRaises(ValueError, R.required_classes, self.rows * 2, [])
        for key, value in [('method_id', False), ('class_id', -1), ('class_sha256', 'abcd')]:
            self.assertRaises(ValueError, R.required_classes, [dict(self.rows[0], **{key: value})], [])


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1,
            pool_bytes=128, row_bytes=32, source_epoch=19, namespace_token=29,
            original_method_capacity=40, original_Class_count=4,
            rows=[[7, 1, 1, 2, None, 'boom_m7'], [17, 2, 20, 0, None, None],
                  [23, 3, 1, 1, 'boom_m23', None]],
            row_counts=dict(ready=1, pending=1, gap=1))
        self.original = dict(UID=17, Class=2, access=20, name='getContents',
            descriptor='()[[Ljava/lang/Object;', Class_SHA256='a' * 64, Code_SHA256='b' * 64)
        self.functions = {name: name + ' PROC\n ret\n' + name + ' ENDP\n'
                          for name in ('boom_m17', 'boom_m17_body')}
        self.selection = dict(selected_methods={'17': dict(class_id=2, name='getContents',
            descriptor='()[[Ljava/lang/Object;', source_sha256='a' * 64, code_sha256='b' * 64)},
            selected_classes=[dict(class_id=2)],
            selected_function_sha256={name: R.sha(body) for name, body in self.functions.items()})
        self.before = '; Retained complete imports and original owner.\n' + R.M.render(self.model)[0]

    def project(self, **changes):
        args = dict(previous=self.before, model=self.model, selection=self.selection,
                    originals=[self.original], procedures=self.functions)
        args.update(changes)
        return R.project(**args)

    def test_promotes_gap_and_restores_every_original_byte(self):
        snapshot = copy.deepcopy((self.model, self.selection, self.original, self.functions))
        text, model, proof = self.project()
        self.assertEqual(model['rows'][1], [17, 2, 20, 1, 'boom_m17', None])
        self.assertEqual(model['rows'][::2], self.model['rows'][::2])
        self.assertEqual(model['row_counts'], dict(ready=2, pending=1, gap=0))
        self.assertTrue(text.startswith('EXTERN boom_m17:PROC\n' + self.before.split('.const\n')[0]))
        self.assertEqual(R.restore(text, model, proof), self.before)
        self.assertEqual((self.model, self.selection, self.original, self.functions), snapshot)
        self.assertFalse(proof['actual_graph_installed'])

    def test_pending_entry_does_not_add_duplicate_import(self):
        self.model['rows'][1][3:] = [2, None, 'boom_m17']
        self.model['row_counts'] = R.counts(self.model['rows'])
        self.before = R.M.render(self.model)[0]
        text, model, proof = self.project()
        self.assertEqual(proof['added_imports'], '')
        self.assertEqual(model['row_counts'], dict(ready=2, pending=1, gap=0))
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_real_backend_frame_header(self):
        self.functions['boom_m17_body'] = ('boom_m17_body PROC FRAME\n'
            ' sub rsp,40\n .allocstack 40\n .endprolog\n add rsp,40\n ret\nboom_m17_body ENDP\n')
        self.selection['selected_function_sha256']['boom_m17_body'] = R.sha(self.functions['boom_m17_body'])
        text, model, proof = self.project()
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_batch_preserves_uid_order_without_growing_namespace(self):
        original = dict(self.original, UID=7, Class=1, access=1, name='other', descriptor='()V')
        self.selection['selected_classes'].append(dict(class_id=1))
        self.selection['selected_methods']['7'] = dict(class_id=1, name='other',
            descriptor='()V', source_sha256='a' * 64, code_sha256='b' * 64)
        for name in ('boom_m7', 'boom_m7_body'):
            self.functions[name] = name + ' PROC\n ret\n' + name + ' ENDP\n'
            self.selection['selected_function_sha256'][name] = R.sha(self.functions[name])
        text, model, proof = self.project(originals=[self.original, original])
        self.assertEqual([row['UID'] for row in proof['promoted']], [7, 17])
        self.assertEqual(model['row_counts'], dict(ready=3, pending=0, gap=0))
        self.assertEqual(model['original_method_capacity'], 40)
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_metadata_and_selected_name_are_not_executable_evidence(self):
        for key in ('class_id', 'name', 'descriptor', 'source_sha256', 'code_sha256'):
            selection = copy.deepcopy(self.selection)
            selection['selected_methods']['17'][key] = 'different'
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(selection=selection)
        for selection in (dict(self.selection, selected_classes=[]),
                          dict(self.selection, selected_methods={}),
                          dict(self.selection, selected_function_sha256={})):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                self.project(selection=selection)

    def test_rejects_missing_foreign_or_modified_procedures(self):
        bad = [dict(self.functions, boom_m17='boom_m17 PROC\n int 3\nboom_m17 ENDP\n'),
               {'boom_m17': self.functions['boom_m17']}, {},
               dict(self.functions, boom_m18='boom_m18 PROC\n ret\nboom_m18 ENDP\n')]
        for functions in bad:
            with self.subTest(functions=functions), self.assertRaises(ValueError):
                self.project(procedures=functions)
        selection = copy.deepcopy(self.selection)
        functions = dict(self.functions, boom_m17='boom_m17 PROC\nboom_m18 PROC\n ret\nboom_m18 ENDP\nboom_m17 ENDP\n')
        selection['selected_function_sha256']['boom_m17'] = R.sha(functions['boom_m17'])
        with self.assertRaises(ValueError):
            self.project(selection=selection, procedures=functions)

    def test_rejects_nonordinary_or_unbounded_cohorts(self):
        changes = [('name', '<init>'), ('name', '<clinit>'), ('access', 0x100),
                   ('access', 0x400), ('access', True), ('UID', -1), ('UID', True),
                   ('UID', 40), ('Class', 4), ('Class_SHA256', 'z' * 64),
                   ('Code_SHA256', ''), ('generated', True), ('transformed', True)]
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.project(originals=[dict(self.original, **{key: value})])
        for originals in ([], [self.original, self.original]):
            with self.assertRaises(ValueError):
                self.project(originals=originals)

    def test_rejects_mismatched_or_already_ready_row(self):
        for field, value in ((0, 18), (1, 1), (2, 1)):
            model = copy.deepcopy(self.model)
            model['rows'][1][field] = value
            before = R.M.render(model)[0]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project(previous=before, model=model)
        model = copy.deepcopy(self.model)
        model['rows'][1][3:] = [1, 'boom_m17', None]
        model['row_counts'] = R.counts(model['rows'])
        with self.assertRaises(ValueError):
            self.project(previous=R.M.render(model)[0], model=model)

    def test_rejects_changed_current_owner_or_missing_import(self):
        for before in (self.before.replace(' DWORD 17,2,20,0', ' DWORD 17,1,20,0'),
                       self.before.replace('EXTERN boom_m7:PROC\n', ''),
                       self.before.replace('\n', '\r\n'), self.before + '.const\n'):
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.project(previous=before)

    def test_inverse_rejects_changed_result_model_or_proof(self):
        text, model, proof = self.project()
        with self.assertRaises(ValueError):
            R.restore(text + '; changed\n', model, proof)
        for key in ('prefix', 'previous_SHA256'):
            changed = copy.deepcopy(proof)
            changed[key] += 'x'
            with self.subTest(key=key), self.assertRaises(ValueError):
                R.restore(text, model, changed)
        changed = copy.deepcopy(model)
        changed['rows'][0][1] = 0
        with self.assertRaises(ValueError):
            R.restore(text, changed, proof)


class RetainedConstructorBatch(unittest.TestCase):
    def setUp(self):
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1,
                          pool_bytes=128, row_bytes=32, source_epoch=19, namespace_token=29,
                          original_method_capacity=40, original_Class_count=4,
                          rows=[[23, 3, 1, 1, 'boom_m23', None]],
                          row_counts=dict(ready=1, pending=0, gap=0))
        self.before = R.M.render(self.model)[0]
        self.selection = dict(selected_methods={}, selected_function_sha256={}, dispatch_rows_pruned=False)
        ctor = self.binding(17, 2, '<init>', '(Lsample/Value;I)V')
        wrapper = self.binding(23, 3, 'intValue', '()I')
        wrapper['original_member'].update(owner='java/lang/Integer', loader='bootstrap', source_id='jdk:java.base')
        ctor['constructor_unbox'] = wrapper
        self.request = dict(verified=True, factory_only=True, dispatch_rows_pruned=False,
                            original_method_roots=[], compiler_requests=[], factories_installed=False,
                            linked=False, executed=False, binding=ctor,
                            factory_labels=['factory_1'], retained_implementation_ids=[17, 23])

    def binding(self, uid, cid, name, descriptor):
        member = dict(method=uid, class_id=cid, name=name, descriptor=descriptor,
                      access=1, class_sha256='a' * 64, code_sha256='b' * 64)
        fact = dict(class_id=cid, name=name, descriptor=descriptor, source_sha256='a' * 64, code_sha256='b' * 64)
        self.selection['selected_methods'][str(uid)] = fact
        entry, body = R.sha(str(uid)), R.sha(str(uid) + '_body')
        self.selection['selected_function_sha256'].update({f'boom_m{uid}': entry, f'boom_m{uid}_body': body})
        return dict(original_member=member, selected=fact, entry_sha256=entry, body_sha256=body)

    def check(self, *requests):
        return R.retain_constructor_targets(self.before, self.model, self.selection, list(requests))

    def float_pair(self, descriptor='(FFLsample/Value;)V'):
        ctor = self.binding(17, 2, '<init>', descriptor)
        wrapper = self.binding(23, 3, 'floatValue', '()F')
        wrapper['original_member'].update(owner='java/lang/Float', loader='bootstrap', source_id='jdk:java.base')
        ctor['constructor_unbox'] = wrapper
        return dict(self.request, binding=ctor)

    def test_float_pair_retains_one_shared_conversion(self):
        first = self.float_pair()
        second = dict(copy.deepcopy(first), factory_labels=['factory_2'])
        before = copy.deepcopy((self.selection, self.model, first, second))
        result = self.check(first, second)
        self.assertEqual(result, self.check(second, first))
        self.assertEqual((result['constructors'], result['wrappers'], result['promoted']), ([17], [23], []))
        self.assertEqual(before, (self.selection, self.model, first, second))

    def test_float_pair_allows_reference_arrays(self):
        for descriptor in ('(FF[[I)V', '(FF[Ljava/lang/String;)V'):
            with self.subTest(descriptor=descriptor):
                self.assertEqual(self.check(self.float_pair(descriptor))['wrappers'], [23])

    def test_float_pair_requires_exact_descriptor(self):
        for descriptor in ('(FIF)V', '(FFI)V', '(FLsample/Value;F)V', '(FFL;)V', '(FFLsample/Value;I)V'):
            with self.subTest(descriptor=descriptor):
                self.assertRaises(ValueError, self.check, self.float_pair(descriptor))

    def test_float_pair_rejects_missing_or_duplicate_target(self):
        request = self.float_pair()
        wrapper = request['binding'].pop('constructor_unbox')
        request['retained_implementation_ids'] = [17]
        self.assertRaises(ValueError, self.check, request)
        request['binding']['constructor_unboxes'] = [wrapper, wrapper]
        request['retained_implementation_ids'] = [17, 23, 23]
        self.assertRaises(ValueError, self.check, request)

    def test_float_pair_rejects_integer_adapter(self):
        ctor = self.binding(17, 2, '<init>', '(FFLsample/Value;)V')
        ctor['constructor_unbox'] = self.request['binding']['constructor_unbox']
        self.assertRaises(ValueError, self.check, dict(self.request, binding=ctor))

    def test_float_pair_rejects_substituted_or_nonpublic_targets(self):
        for field, value in (('owner', 'sample/Float'), ('loader', 'app'), ('source_id', 'other'), ('access', 2)):
            request = self.float_pair()
            request['binding']['constructor_unbox']['original_member'][field] = value
            with self.subTest(field=field):
                self.assertRaises(ValueError, self.check, request)
        request = self.float_pair()
        request['binding']['original_member']['access'] = 2
        self.assertRaises(ValueError, self.check, request)

    def test_float_pair_requires_selected_conversion_body(self):
        request = self.float_pair()
        self.selection['selected_function_sha256'].pop('boom_m23_body')
        self.assertRaises(ValueError, self.check, request)

    def test_multiple_factories_share_one_wrapper(self):
        other = copy.deepcopy(self.request)
        other.update(factory_labels=['factory_2'], retained_implementation_ids=[18, 23])
        other['binding'].update(self.binding(18, 1, '<init>', '(II)V'))
        frozen = copy.deepcopy((self.selection, self.model, other))
        report = self.check(other, self.request)
        self.assertEqual(report, self.check(self.request, other))
        self.assertEqual((report['constructors'], report['wrappers'], report['promoted']), ([17, 18], [23], []))
        self.assertEqual(frozen, (self.selection, self.model, other))

    def test_mixed_constructor_retains_both_wrappers_in_descriptor_order(self):
        boolean = self.binding(24, 1, 'booleanValue', '()Z')
        boolean['original_member'].update(owner='java/lang/Boolean', loader='bootstrap', source_id='jdk:java.base')
        integer = self.request['binding']['constructor_unbox']
        ctor = self.binding(17, 2, '<init>', '(ZLsample/Value;I)V')
        ctor['constructor_unboxes'] = [boolean, integer]
        self.request.update(binding=ctor, retained_implementation_ids=[17, 24, 23])
        self.model['rows'].append([24, 1, 1, 1, 'boom_m24', None])
        self.model['row_counts']['ready'] = 2
        self.before = R.M.render(self.model)[0]
        result = self.check(self.request)
        self.assertEqual((result['wrappers'], result['promoted']), ([23, 24], []))
        ctor['constructor_unboxes'].reverse()
        self.request['retained_implementation_ids'] = [17, 23, 24]
        self.assertRaises(ValueError, self.check, self.request)

    def test_constructor_without_unboxing_does_not_promote_a_row(self):
        self.request['binding'] = self.binding(17, 2, '<init>', '()V')
        self.request['retained_implementation_ids'] = [17]
        self.assertEqual(self.check(self.request)['wrappers'], [])

    def test_reject_new_code_and_duplicate_factory(self):
        self.assertRaises(ValueError, self.check, self.request, self.request)
        self.assertRaises(ValueError, self.check, dict(self.request, compiler_requests=[{}]))
        self.assertRaises(ValueError, self.check, dict(self.request, factory_only=False))

    def test_reject_changed_entry_or_body(self):
        for name in list(self.selection['selected_function_sha256']):
            old = self.selection['selected_function_sha256'].pop(name)
            self.assertRaises(ValueError, self.check, self.request)
            self.selection['selected_function_sha256'][name] = old

    def test_wrapper_requires_ready_row(self):
        self.model['rows'][0][3:] = [0, None, None]
        self.model['row_counts'] = dict(ready=0, pending=0, gap=1)
        self.before = R.M.render(self.model)[0]
        self.assertRaises(ValueError, self.check, self.request)

    def test_different_wrapper_owner_rejected(self):
        self.request['binding']['constructor_unbox']['original_member']['loader'] = 'app'
        self.assertRaises(ValueError, self.check, self.request)

    def test_modified_call_directory_rejected(self):
        self.before = self.before.replace('boom_m23', 'boom_m25')
        self.assertRaises(ValueError, self.check, self.request)

    def test_reject_unrelated_binding(self):
        self.request['binding']['original_member']['descriptor'] = '(J)V'
        self.assertRaises(ValueError, self.check, self.request)


if __name__ == '__main__':
    unittest.main()
