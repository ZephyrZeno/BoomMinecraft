"""Compiler-side checks for the captured Comparator and its selected Java constructor."""
import copy
import hashlib
import unittest

from serializable_comparator import contract, integer_contract, load


M = load('serializable-comparator-members')
D = load('serializable-comparator-tables')
S, K = M.S, M.S.K


def comparator():
    plan = contract()
    plan['object_equals'] = dict(method=3, code_sha256='original')
    methods = [dict(id=10+i, class_id=88, access=flags, name=name, descriptor=desc)
               for i, (flags, name, desc) in enumerate(S.METHODS)]
    return dict(type_id=88, contract=plan, methods=methods,
                object_constructor=dict(class_id=7), layout=dict(fields=[dict(id=20)]))


class MemberTables(unittest.TestCase):
    def setUp(self):
        self.record = comparator()
        self.ids = {K.OBJECT: 7, K.FUNCTION: 9, 'I': 6, 'V': 5}
        normal, targets = [], []
        for i, (params, result) in enumerate([([9], 6353), ([7, 7], 6), ([], 7)], 1):
            method = self.record['methods'][i]
            normal.append(dict(owner=88, slot=i, name=method['name'], parameters=params, return_type=result,
                               modifiers=method['access']))
            targets.append(dict(holder=88, UID=10+i, entry=f'boom_m{10+i}', state=1, pending=None,
                                modifiers=method['access']))
        self.model = dict(
            baseline=dict(method_capacity=10), original_interface_holder_count=17,
            ClassRows64=[dict(type_id=88, declared_method_count=4, first_method_uid=10,
                              ClassRows64=[7, 4144, 0, 190, 6353, 1, 17, 2, 9, 1, 0, 0])],
            captured_interface_holders=[6353, 4434], normal_interface_holders=[6353, 4434],
            nest_facts=[dict(lookup_host=6353, type_id=88, effective_nest=6353,
                             original_host_ClassRows64=[7, 1537, 0, 190, 6353])],
            capture_field_facts=[dict(class_id=88, type_id=9, field_id=20, reference=True, access=0x1012)],
            NMTH_rows=normal, MHCT_rows=targets, constructors_excluded_from_NMTH_and_MHCT=True)

    def test_int_extractor_metadata_uses_declared_interface(self):
        record = self.record
        record['contract'] = integer_contract()
        ids = dict(self.ids, **{K.TO_INT: 17})
        with self.assertRaises(ValueError):
            M.check_bindings(record, self.model, ids)
        for method, (_, _, descriptor) in zip(record['methods'], S.declarations(K.INT_FACTORY), strict=True):
            method['descriptor'] = descriptor
        with self.assertRaises(ValueError):
            M.check_bindings(record, self.model, ids)
        self.model['capture_field_facts'][0]['type_id'] = 17
        with self.assertRaises(ValueError):
            M.check_bindings(record, self.model, ids)
        self.model['NMTH_rows'][0]['parameters'] = [17]
        M.check_bindings(record, self.model, ids)

    def test_private_method_has_a_raw_slot(self):
        M.check_bindings(self.record, self.model, self.ids)

    def test_disallow_different_nest_and_marker(self):
        for name, key, value in [('nest_facts', 'effective_nest', 88), ('ClassRows64', 'declared_method_count', 3),
                                 ('capture_field_facts', 'reference', False), ('capture_field_facts', 'type_id', 7),
                                 ('ClassRows64', 'first_method_uid', 11)]:
            changed = copy.deepcopy(self.model)
            changed[name][0][key] = value
            with self.subTest(name=name, key=key), self.assertRaises(ValueError):
                M.check_bindings(self.record, changed, self.ids)
        self.model['captured_interface_holders'].reverse()
        with self.assertRaises(ValueError):
            M.check_bindings(self.record, self.model, self.ids)

    def test_wrong_method_signature_or_address(self):
        for table, key, value in [('NMTH_rows', 'modifiers', 0x1011), ('NMTH_rows', 'parameters', [7]),
                                  ('MHCT_rows', 'entry', 'boom_m12'), ('MHCT_rows', 'state', 2)]:
            changed = copy.deepcopy(self.model)
            changed[table][-1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.check_bindings(self.record, changed, self.ids)


class DispatchTables(unittest.TestCase):
    def setUp(self):
        self.record = comparator()
        self.original = dict(per_record={'88': dict(SAM_original_UID=1)})
        self.changes = [dict(id=i, resolved_method=i, old_rows=1, new_rows=2, appended_receiver_types=[88])
                        for i in (1, 2)]
        self.selected = dict(selected_dispatch_tables={
            str(i): dict(id=i, resolved_method=i, interface=True) for i in (1, 2)})
        self.cases = [dict(type_id=88, host=6353, CP=61, resolved_UID=2, entry='boom_m3',
                           selection=dict(kind='original-Object-superclass'),
                           selected_target=dict(UID=3, access=1, holder=7, name='equals',
                                                descriptor='(Ljava/lang/Object;)Z', Code_SHA256='original'))]

        def table(tid, target=None):
            extra = '' if target is None else f' DWORD 88,0\n QWORD OFFSET boom_m{target}\n'
            return (f'\nboom_batch_vtable{tid} DWORD 056445350h,1,{1 if target is None else 2},0\n'
                    f' QWORD OFFSET boom_batch_vrows{tid},0\n DWORD 1,0\nboom_batch_vrows{tid} LABEL BYTE\n'
                    f' DWORD 8,0\n QWORD OFFSET boom_m5\n{extra}')
        self.before = table(1) + table(2)
        self.after = table(1, 12) + table(2, 3)

    def project(self, text):
        return D.dispatch(self.record, self.original, self.selected, self.changes, self.cases, self.before, text)

    def test_object_equals_and_compare(self):
        plan = self.project(self.after)
        self.assertEqual([t['appended'][0]['target'] for t in plan['tables']], [12, 3])

    def test_private_target_or_modified_old_rows(self):
        for old, new in [('boom_m12', 'boom_m13'), ('boom_m3', 'boom_m12'), ('boom_m5', 'boom_m4')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.project(self.after.replace(old, new))

    def test_missing_and_duplicate_cases(self):
        case, = self.cases
        for self.cases in ([], [case, case]):
            with self.assertRaises(ValueError):
                self.project(self.after)

    def test_exact_factory_diagnostic(self):
        label = self.record['contract']['binding_label']
        body = (f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row8\n'
                f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')
        stop = dict(verified=True, factory_installed=False, binding_label=label,
                    diagnostic=dict(canonical_symbol=label, row=8, canonical_stop=body))
        exports = [label] + [f'boom_m{i}' for i in range(10, 14)]
        text = '.code\n' + body + 'END\n'
        result, proof = D.retire_factory(self.record, stop, text, exports)
        self.assertEqual(result, '.code\nEND\n')
        self.assertEqual(D.B.DIAGNOSTICS.restore(result, proof), text)
        with self.assertRaises(ValueError):
            D.retire_factory(self.record, stop, text, exports[:-1])
        with self.assertRaises(ValueError):
            D.retire_factory(self.record, stop, text.replace('row8', 'row9'), exports)


class Payload(unittest.TestCase):
    def setUp(self):
        self.record = comparator()
        self.record['contract']['serialization_constructor'] = dict(
            method=5, owner=S.PAYLOAD, class_id=8, name='<init>', descriptor=S.PAYLOAD_CTOR,
            class_sha256='owner', code_sha256='code', access=1)
        label = 'boom_batch_call_8_47_182'
        self.clone = dict(label=label, caller_class=8, class_sha256='owner', constant=47, opcode=182,
                          descriptor=S.REPLACE, array_type=22, caller_methods=[5])
        self.method = dict(UID=5, Class=8, name='<init>', descriptor=S.PAYLOAD_CTOR,
                           Class_SHA256='owner', Code_SHA256='code', access=1,
                           bindings=[dict(self.clone, caller_method=5, kind='array_clone')])
        self.fresh = {n: f'{n} PROC\n ret\n{n} ENDP\n' for n in ('boom_m5', 'boom_m5_body')}
        self.adapter = {label: D.A.render_clone(self.clone).split('.code\n')[1].split('\n', 1)[1].removesuffix('END\n')}
        self.combined = dict(self.fresh, **self.adapter)
        digests = {n: hashlib.sha256(body.encode()).hexdigest() for n, body in self.combined.items()}
        self.selection = dict(selected_methods={'5': dict(name='<init>', descriptor=S.PAYLOAD_CTOR,
                              source_sha256='owner', class_id=8, code_sha256='code')},
                              selected_array_clone_contracts={label: self.clone})
        changes = dict(self.selection, selected_dispatch_sites={}, selected_function_sha256=digests)
        self.delta = dict(new_method_ids=[5], original_numeric_namespaces_unchanged=True,
                          verified_unchanged_prefix_and_explicit_additions=True, new_Class_states=[],
                          new_diagnostic_symbols=[], removed_diagnostic_symbols=[], new_static_reference_fields=[],
                          new_static_scalar_fields=[], ordinary_root_cells_before=7, ordinary_root_cells_after=7,
                          new_original_function_sha256=digests, source_map_additions=changes)

    def project(self):
        return D.payload(self.record, self.selection, self.delta, self.method, self.combined,
                         self.fresh, self.adapter, self.clone)

    def test_complete_original_replay(self):
        self.assertEqual(self.project()['procedures'], 3)

    def test_wrong_clone_type(self):
        self.clone['array_type'] = 23
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_replayed_constructor(self):
        self.fresh['boom_m5_body'] = self.fresh['boom_m5_body'].replace(' ret', ' nop\n ret')
        with self.assertRaises(ValueError):
            self.project()

    def test_extra_dependencies(self):
        self.delta['new_diagnostic_symbols'] = ['boom_m6']
        with self.assertRaises(ValueError):
            self.project()


if __name__ == '__main__':
    unittest.main()
