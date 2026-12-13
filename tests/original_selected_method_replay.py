"""Original method closure, initializer ownership and constructor transitions."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py'))
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    return api


V = load('original-selected-method-replay')
C = load('original-constructor-dependencies')


def proc(name, instructions=' ret'):
    return f'{name} PROC\n{instructions}\n{name} ENDP\n'


def hashes(procedures):
    return {key: hashlib.sha256(text.encode('ascii')).hexdigest() for key, text in procedures.items()}


class MethodReplay(unittest.TestCase):
    def setUp(self):
        identity = 'a' * 64
        methods, individual, selected = [], {}, {}
        for uid, name in [(10, '<init>'), (11, '<clinit>'), (12, 'values')]:
            entry = 'boom_m' + str(uid)
            body = entry + '_body'
            individual[uid] = {entry: proc(entry), body: proc(body)}
            code = hashlib.sha256(bytes([uid])).hexdigest()
            selected[str(uid)] = dict(name=name, class_id=4, descriptor='()V',
                                      source_sha256=identity, code_sha256=code)
            methods.append(dict(UID=uid, name=name, Class=4, descriptor='()V', access=8 if uid != 10 else 0,
                                Class_SHA256=identity, Code_SHA256=code, bindings=[]))
        combined = {key: text for pair in individual.values() for key, text in pair.items()}
        del combined['boom_m11']
        combined['boom_batch_initialize_4'] = proc('boom_batch_initialize_4', ' call boom_m11_body')
        label = 'boom_batch_call_4_2_182'
        call = dict(label=label, caller_class=4, constant=2, descriptor='()Ljava/lang/Object;', opcode=182,
                    array_type=83)
        methods[-1]['bindings'].append(dict(call, kind='array_clone', caller_method=12))
        arrays = {label: dict(call, class_sha256=identity, caller_methods=[12])}
        combined[label] = proc(label, ' lea r8,boom_batch_array_clone_pool\n lea r9,boom_t83\n jmp boom_array_clone')
        combined['invoke'] = proc('invoke')
        additions = dict(selected_methods=selected, selected_dispatch_sites={'invoke': dict(label='invoke')},
                         selected_array_clone_contracts=arrays)
        state = dict(class_id=4, source_sha256=identity,
                     initializer=dict(method=11, code_sha256=methods[1]['Code_SHA256'], assembly_emitted=True))
        delta = dict(verified_unchanged_prefix_and_explicit_additions=True, new_method_ids=[10, 11, 12],
                     new_Class_states=[state], source_map_additions=additions,
                     new_original_function_sha256=hashes(combined))
        self.args = delta, methods, individual, combined

    def test_whole_batch(self):
        result = V.verify(*self.args)
        self.assertEqual((result['ordinary_entries'], result['initializers'], result['array_clones'],
                          result['dispatch_sites'], result['procedures']), (2, 1, 1, 1, 8))
        self.assertFalse(result['linked'] or result['executed'])

    def concat_batch(self):
        delta, methods, _, combined = self.args
        shape = dict(class_id=6, value_offset=0, coder_offset=12, hash_offset=8, hash_is_zero_offset=13)
        contract = dict(abi=1, context_bytes=32, pool_bytes=80, bootstrap=dict(class_id=9),
                        source_layout=shape)
        name = 'boom_batch_call_4_3_186'
        call = dict(label=name, caller_class=4, constant=3, descriptor='(I)Ljava/lang/String;', opcode=186)
        methods[-1]['bindings'].append(dict(call, kind='invokedynamic', caller_method=12))
        plan = dict(arguments=['I'], parts=[dict(kind='literal', utf16=[65]),
                    dict(kind='argument', index=0, operation=1)], conversions=[])
        row = dict(call, class_sha256='a' * 64, caller_methods=[12], plan=plan, diagnostic=None)
        body = load('verify-batch-concat').body(name, plan, 9, shape)
        data, combined[name] = body.split('.code\n')
        delta['source_map_additions'].update(selected_String_concat_sites={name: row},
                                            selected_concat_data_sha256=hashes({name: data}))
        delta['new_original_function_sha256'] = hashes(combined)
        return contract, name, row

    def test_concat_requires_contract(self):
        contract, _, _ = self.concat_batch()
        self.assertEqual(V.verify(*self.args, concat_contract=contract)['procedures'], 9)
        with self.assertRaises(ValueError):
            V.verify(*self.args)

    def test_concat_procedure_even_with_replaced_hash(self):
        contract, name, _ = self.concat_batch()
        self.args[3][name] = proc(name)
        self.args[0]['new_original_function_sha256'] = hashes(self.args[3])
        with self.assertRaises(ValueError):
            V.verify(*self.args, concat_contract=contract)

    def test_concat_recipe(self):
        contract, _, row = self.concat_batch()
        row['plan']['parts'][0]['utf16'][0] += 1
        with self.assertRaises(ValueError):
            V.verify(*self.args, concat_contract=contract)

    def test_concat_caller(self):
        contract, _, row = self.concat_batch()
        row['caller_methods'] = [10]
        with self.assertRaises(ValueError):
            V.verify(*self.args, concat_contract=contract)

    def test_concat_has_data(self):
        contract, _, _ = self.concat_batch()
        self.args[0]['source_map_additions']['selected_concat_data_sha256'].clear()
        with self.assertRaises(ValueError):
            V.verify(*self.args, concat_contract=contract)

    def explicit_batch(self):
        delta, methods, individual, combined = copy.deepcopy(self.args)
        parent = delta['new_Class_states'][0]
        parent.update(fields=[], dependencies=[1, 2])
        child = dict(class_id=5, source_sha256='b' * 64, fields=[], initializer=None, dependencies=[4])
        delta['new_Class_states'].append(child)
        combined['boom_m11'] = individual[11]['boom_m11']
        for state in (parent, child):
            name = 'boom_batch_initialize_' + str(state['class_id'])
            combined[name] = V.STATE.initialization_body(state) + '\n'
        delta['new_original_function_sha256'] = hashes(combined)
        return delta, methods, individual, combined

    def test_explicit_initializers_are_separate_from_the_entry(self):
        args = self.explicit_batch()
        result = V.verify(*args, explicit_initializers=True)
        self.assertEqual((result['initializers'], result['procedures']), (1, 10))
        with self.assertRaises(ValueError):
            V.verify(*args)

    def mixed_batch(self):
        delta, methods, individual, combined = self.explicit_batch()
        child = delta['new_Class_states'][1]
        digest = hashlib.sha256(b'child-init').hexdigest()
        child['initializer'] = dict(method=13, code_sha256=digest, assembly_emitted=True)
        delta['new_method_ids'].append(13)
        delta['source_map_additions']['selected_methods']['13'] = dict(
            class_id=5, source_sha256=child['source_sha256'], code_sha256=digest, name='<clinit>', descriptor='()V')
        methods.append(dict(UID=13, name='<clinit>', Class=5, descriptor='()V', access=8,
                            Class_SHA256=child['source_sha256'], Code_SHA256=digest, bindings=[]))
        individual[13] = {name: proc(name) for name in ('boom_m13', 'boom_m13_body')}
        combined['boom_m13_body'] = individual[13]['boom_m13_body']
        combined['boom_batch_initialize_5'] = V.STATE.initialization_body(child) + '\n'
        delta['new_original_function_sha256'] = hashes(combined)
        return delta, methods, individual, combined

    def test_explicit_parent_and_implicit_child(self):
        args = self.mixed_batch()
        result = V.verify(*args, explicit_initializer_ids=[11])
        self.assertEqual((result['initializers'], result['procedures']), (2, 11))
        for ids in ([], [13], [11, 13], [11, 12], [11, 11], [11, True]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                V.verify(*args, explicit_initializer_ids=ids)
        with self.assertRaises(ValueError):
            V.verify(*args, explicit_initializers=True, explicit_initializer_ids=[11])

    def test_implicit_child_still_checks_dependency_order(self):
        delta, methods, individual, combined = self.mixed_batch()
        child = delta['new_Class_states'][1]
        combined['boom_batch_initialize_5'] = V.STATE.initialization_body(dict(child, dependencies=[])) + '\n'
        delta['new_original_function_sha256'] = hashes(combined)
        with self.assertRaises(ValueError):
            V.verify(delta, methods, individual, combined, explicit_initializer_ids=[11])

    def test_body_only_initializer_and_child_without_code(self):
        delta, methods, individual, combined = self.explicit_batch()
        del combined['boom_m11']
        delta['new_original_function_sha256'] = hashes(combined)
        actual = V.verify(delta, methods, individual, combined)
        self.assertEqual((actual['initializers'], actual['procedures']), (1, 9))

    def test_body_only_batch_must_retain_dependency_only_thunk(self):
        for change in ('missing', 'skipped_parent', 'duplicate', 'diagnostic'):
            with self.subTest(change=change):
                delta, methods, individual, combined = self.explicit_batch()
                del combined['boom_m11']
                child = delta['new_Class_states'][1]
                name = 'boom_batch_initialize_5'
                if change == 'missing':
                    del combined[name]
                elif change == 'skipped_parent':
                    combined[name] = V.STATE.initialization_body(dict(child, dependencies=[])) + '\n'
                elif change == 'duplicate':
                    delta['new_Class_states'].append(child)
                else:
                    child['diagnostic'] = 'unavailable'
                delta['new_original_function_sha256'] = hashes(combined)
                with self.assertRaises(ValueError):
                    V.verify(delta, methods, individual, combined)

    def test_explicit_entry_must_match_fresh_result(self):
        delta, methods, individual, combined = self.explicit_batch()
        combined['boom_m11'] = proc('boom_m11', ' nop')
        delta['new_original_function_sha256'] = hashes(combined)
        with self.assertRaises(ValueError):
            V.verify(delta, methods, individual, combined, explicit_initializers=True)

    def test_dependency_order_is_observable(self):
        args = self.explicit_batch()
        args[0]['new_Class_states'][0]['dependencies'].reverse()
        with self.assertRaises(ValueError):
            V.verify(*args, explicit_initializers=True)

    def test_child_without_initializer_must_still_initialize_parent(self):
        for change in ('omit', 'redirect', 'diagnostic', 'duplicate'):
            with self.subTest(change=change):
                delta, methods, individual, combined = self.explicit_batch()
                key = 'boom_batch_initialize_5'
                if change == 'omit':
                    del combined[key]
                elif change == 'redirect':
                    combined[key] = combined[key].replace('boom_class4', 'boom_class1')
                elif change == 'diagnostic':
                    delta['new_Class_states'][1]['diagnostic'] = 'unimplemented'
                else:
                    delta['new_Class_states'].append(delta['new_Class_states'][1])
                delta['new_original_function_sha256'] = hashes(combined)
                with self.assertRaises(ValueError):
                    V.verify(delta, methods, individual, combined, explicit_initializers=True)

    def test_reject_changed_code_even_with_recomputed_hash(self):
        for name in self.args[-1]:
            with self.subTest(procedure=name):
                delta, methods, individual, combined = copy.deepcopy(self.args)
                combined[name] = proc(name, ' nop')
                if name != 'invoke':
                    delta['new_original_function_sha256'] = hashes(combined)
                with self.assertRaises(ValueError):
                    V.verify(delta, methods, individual, combined)

    def test_reject_partial_or_ambiguous_inputs(self):
        for change in ('duplicate', 'origin', 'wrong_class', 'extra', 'missing', 'replay', 'clone', 'alias'):
            with self.subTest(change=change):
                delta, methods, individual, combined = copy.deepcopy(self.args)
                if change == 'duplicate':
                    methods[1] = methods[2]
                elif change == 'origin':
                    methods[0]['Code_SHA256'] = 'f' * 64
                elif change == 'wrong_class':
                    delta['new_Class_states'][0]['class_id'] += 1
                elif change == 'extra':
                    combined['boom_m11'] = proc('boom_m11')
                elif change == 'missing':
                    del combined['invoke']
                elif change == 'replay':
                    del individual[10]['boom_m10_body']
                elif change == 'clone':
                    methods[-1]['bindings'][0]['constant'] += 1
                else:
                    combined['boom_batch_initialize_4'] = proc('boom_batch_initialize_4',
                                                                ' call boom_m11_body\n call boom_m11_body')
                delta['new_original_function_sha256'] = hashes(combined)
                with self.assertRaises(ValueError):
                    V.verify(delta, methods, individual, combined)


class ConstructorDependencies(unittest.TestCase):
    def setUp(self):
        self.row = dict(owner=10, method=16, descriptor='(I)V', available=True, target_emitted=True,
                        source_sha256='a' * 64, code_sha256='b' * 64)
        self.model = dict(records=[self.row])
        self.proof = dict(verified=True, original_constructor_rows=1, changed_indices=[0],
                          added_ready_indices=[], pending_method_UIDs=[16])
        self.selection = dict(selected_classes=[dict(class_id=10, source_sha256='a' * 64)], selected_methods={})
        self.asm = 'boom_provider_constructor_selected_sites LABEL QWORD\n QWORD 0,OFFSET boom_m16\n'

    def test_pending_then_recompiled(self):
        request, = C.requests(self.model, self.proof, self.selection, self.asm)
        self.assertEqual(request, dict(class_id=10, method_id=16, name='<init>', descriptor='(I)V',
                                       class_sha256='a' * 64, code_sha256='b' * 64))
        self.selection['selected_methods']['16'] = dict(class_id=10, name='<init>', descriptor='(I)V',
                                                        source_sha256='a' * 64, code_sha256='b' * 64)
        ready = dict(self.proof, added_ready_indices=[0], pending_method_UIDs=[])
        compiled = self.asm.replace('0,OFFSET boom_m16', 'OFFSET provider_cinvoke_site0,0')
        self.assertEqual(C.requests(self.model, ready, self.selection, compiled), [])
        with self.assertRaises(ValueError):
            C.requests(self.model, ready, self.selection, self.asm)

    def test_pending_reference_requires_matching_data(self):
        for key, value in [('available', False), ('target_emitted', False), ('owner', 3),
                           ('method', 12), ('source_sha256', 'x'), ('code_sha256', '')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.requests(dict(records=[dict(self.row, **{key: value})]), self.proof, self.selection, self.asm)
        for key, value in [('verified', False), ('original_constructor_rows', 2), ('changed_indices', [0, 0]),
                           ('changed_indices', [-1]), ('pending_method_UIDs', []), ('added_ready_indices', [0])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.requests(self.model, dict(self.proof, **{key: value}), self.selection, self.asm)
        for bad in ('', self.asm + self.asm, self.asm.replace('boom_m16', 'boom_m15')):
            with self.assertRaises(ValueError):
                C.requests(self.model, self.proof, self.selection, bad)


if __name__ == '__main__':
    unittest.main()
