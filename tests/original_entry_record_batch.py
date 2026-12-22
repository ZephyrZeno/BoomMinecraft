"""Reference record adapters, including a stop inside a failed initializer."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch
import struct
import unittest

import original_entry_auto_batch as auto
import original_entry_next_batch as entries

M = auto.M._load('original-entry-record-batch')
F = M.RECORD.F


def record_class(descriptors=('Ljava/lang/Object;',)):
    """Two declared methods use the same original component getters."""
    pool = []

    def cp(tag, *words, data=b''):
        pool.append(bytes([tag]) + struct.pack('>' + 'H' * len(words), *words) + data)
        return len(pool)

    def utf(value):
        return cp(1, len(value), data=value.encode('ascii'))

    this = cp(7, utf('p/Pair'))
    parent = cp(7, utf('java/lang/Record'))
    owner = cp(7, utf(F.OWNER))
    method = cp(10, owner, cp(12, utf('bootstrap'), utf(F.DESCRIPTOR)))
    bsm = cp(15, data=struct.pack('>BH', 6, method))
    fields, getters = [], []
    for i, descriptor in enumerate(descriptors):
        field = utf('item' if not i else 'item' + str(i))
        desc = utf(descriptor)
        fields.append((field, desc))
        getters.append(cp(15, data=struct.pack('>BH', 1, cp(9, this, cp(12, field, desc)))))
    display = cp(8, fields[0][0])
    code_attr, record_attr, bootstrap_attr = map(utf, ['Code', 'Record', 'BootstrapMethods'])
    methods, sites = [], []
    for name, signature, dynamic, load in [
            ('hashCode', '()I', '(Lp/Pair;)I', b'\x2a'),
            ('equals', '(Ljava/lang/Object;)Z', '(Lp/Pair;Ljava/lang/Object;)Z', b'\x2a\x2b')]:
        name_id = utf(name)
        site = cp(18, 0, cp(12, name_id, utf(dynamic)))
        body = load + b'\xba' + struct.pack('>H', site) + b'\0\0\xac'
        code = struct.pack('>HHI', 2, 2, len(body)) + body + bytes(4)
        methods.append(struct.pack('>5HI', 17, name_id, utf(signature), 1, code_attr, len(code)) + code)
        sites.append(site)
    blob = bytes.fromhex('cafebabe 00000041') + struct.pack('>H', len(pool) + 1) + b''.join(pool)
    blob += struct.pack('>5H', 49, this, parent, 0, len(fields))
    blob += b''.join(struct.pack('>4H', 18, field, desc, 0) for field, desc in fields)
    blob += struct.pack('>H', len(methods)) + b''.join(methods)
    blob += struct.pack('>HHIH', 2, record_attr, 2 + 6 * len(fields), len(fields))
    blob += b''.join(struct.pack('>3H', field, desc, 0) for field, desc in fields)
    blob += struct.pack('>HI5H', bootstrap_attr, 10 + 2 * len(fields), 1, bsm, 2 + len(fields), this, display)
    blob += b''.join(struct.pack('>H', getter) for getter in getters)
    return blob, sites


def stub(index, uid, constant):
    name = f'boom_batch_call_0_{constant}_186'
    return (f'boom_diagnostic_row{index} DWORD {index},3,0,{uid},{constant},186\n'
            f' QWORD OFFSET boom_diagnostic_label{index},OFFSET boom_diagnostic_source{index},0\n'
            f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{index}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')


class RecordEntry(unittest.TestCase):
    def setUp(self):
        self.blob, self.sites = record_class()
        self.record = F.C.I.Source(self.blob)
        origin = dict(loader='vanilla-application', source_id='fixture', sha256=sha256(self.blob).hexdigest())
        self.classes = [dict(id=0, name=self.record.name, access=49, method_ids=[11, 12], origin=origin)]
        self.summary = {'string_literals': {'source_layout': {}}}
        self.methods = {}
        for uid, method in zip([11, 12], self.record.methods):
            self.methods[str(uid)] = dict(class_id=0, name=method['name'], descriptor=method['descriptor'],
                                          source_sha256=origin['sha256'],
                                          code_sha256=sha256(self.record.code(method)['bytes']).hexdigest())
        self.labels = [f'boom_batch_call_0_{cp}_186' for cp in self.sites]
        self.text = stub(54, 11, self.sites[0]) + stub(55, 12, self.sites[1]) + stub(56, 13, 99)
        self.owner = dict(role='remaining-original-diagnostics')
        self.selection = dict.fromkeys(F.A.IDENTITIES, 'locked')
        self.selection.update(selected_methods=self.methods, selected_function_sha256={},
                              selected_classes=[dict(class_id=i, diagnostic=None, fields=[]) for i in range(3)],
                              unprovided_diagnostic_symbols=self.labels + ['boom_batch_call_0_99_186'])
        failure = dict(class_id=9, kind=0xb001, depth=2, UID=11, PC=1)
        self.runs = {tag: entries.run(tag, 0xb001, 54, [failure]) for tag in 'abc'}
        self.fields = {(0, 0): dict(storage_bytes=8, reference=True, id=5, rows=[dict(receiver_class=0, offset=0)])}
        self.enterContext(patch.object(F, 'field_maps', return_value=self.fields))
        self.enterContext(patch.object(F.C, 'source_member', side_effect=self.jdk_member))
        load = auto.M._load
        self.enterContext(patch.object(auto.M, '_load', side_effect=lambda name:
                                       M if name == 'original-entry-record-batch' else load(name)))
        # The fixture supplies only the Record class. Pin the expected JDK rows separately.
        self.jdk_member(self.lookup('bootstrap', F.OWNER), 'bootstrap', F.DESCRIPTOR)
        self.jdk_member(self.lookup('bootstrap', 'java/util/Objects'), 'hashCode', '(Ljava/lang/Object;)I')
        self.jdk_member(self.lookup('bootstrap', 'java/util/Objects'), 'equals', '(Ljava/lang/Object;Ljava/lang/Object;)Z')

    def raw(self, cls):
        return self.record

    def lookup(self, loader, name):
        return dict(id=1 if name == F.OWNER else 2, name=name, origin=dict(source_id='jdk:java.base'))

    def jdk_member(self, *args):
        cls, name, descriptor = args[-3:]
        uid = {'bootstrap': 20, 'hashCode': 21, 'equals': 22, 'valueOf': 23}.get(name, 24)
        digest = F.PROFILE[name][1] if name in F.PROFILE else 'c' * 64
        if len(args) == 3:
            self.methods[str(uid)] = dict(class_id=cls['id'], name=name, descriptor=descriptor,
                                          source_sha256='b' * 64, code_sha256=digest)
        return dict(class_id=cls['id'], method=uid, owner=cls['name'], name=name, descriptor=descriptor,
                    class_sha256='b' * 64, code_sha256=digest, access=9)

    def args(self):
        return self, self.selection, self.runs, self.owner, self.text, lambda cls: self.blob

    def prepare(self):
        return auto.M.prepare(*self.args())

    def install_components(self, descriptors, offsets):
        self.blob, self.sites = record_class(descriptors)
        self.record = F.C.I.Source(self.blob)
        digest = self.classes[0]['origin']['sha256'] = sha256(self.blob).hexdigest()
        for uid, method in zip([11, 12], self.record.methods, strict=True):
            self.methods[str(uid)].update(source_sha256=digest,
                code_sha256=sha256(self.record.code(method)['bytes']).hexdigest())
        self.fields.clear()
        for i, (ty, offset) in enumerate(zip(descriptors, offsets, strict=True)):
            self.fields[0, i] = dict(storage_bytes=4 if ty == 'I' else 8, reference=ty.startswith('L'),
                                     id=5+i, rows=[dict(receiver_class=0, offset=offset)])

    def test_mixed_equality_int_short_circuit_precedes_reference_call(self):
        self.install_components(['Ljava/lang/Object;', 'I'], [0, 8])
        plan = F.site(self, self.classes[0], self.sites[1])
        text, _ = M.RECORD.body(plan, {})
        self.assertEqual(plan['rule'], F.INT_RULE)
        self.assertEqual(text.count(' mov eax,DWORD PTR [rax]\n'), 2)
        self.assertEqual(text.count(' mov rax,QWORD PTR [rax]\n'), 2)
        compare = text.index(' cmp eax,DWORD PTR [rsp+72]\n jne ' + plan['binding_label'] + '_false')
        self.assertLess(compare, text.index(' call boom_field_map5\n'))
        self.assertLess(compare, text.index(' lea rcx,boom_class2\n'))
        self.assertEqual(text.count(' call boom_m22\n'), 1)

    def test_primitive_fields_after_reference_prefix_keep_declaration_order(self):
        self.install_components(['I', 'Ljava/lang/Object;', 'I'], [8, 0, 12])
        plan = F.site(self, self.classes[0], self.sites[0])
        text, _ = M.RECORD.body(plan, {})
        self.assertEqual(text.count(' imul r10d,31\n'), 3)
        self.assertEqual(text.count(' call boom_m21\n'), 1)
        self.assertLess(text.index(' call boom_field_map5'), text.index(' call boom_field_map6'))
        self.assertLess(text.index(' call boom_field_map6'), text.index(' call boom_field_map7'))
        parts = M.RECORD.concat_plan(dict(plan, recipe_utf16=[1, 44, 1, 44, 1]))['parts']
        self.assertEqual([p['operation'] for p in parts if p['kind'] == 'argument'], [1, 5, 1])

    def test_int_only_does_not_call_reference_operations(self):
        self.install_components(['I', 'I'], [0, 4])
        del self.methods['21'], self.methods['22']
        for cp in self.sites:
            plan = F.site(self, self.classes[0], cp)
            M._qualify(plan, self.selection)
            text, proof = M.RECORD.body(plan, {})
            self.assertNotIn(' call boom_m', text)
            self.assertIsNone(proof['original_reference_target'])

    def test_mixed_field_map_cannot_alias_reference_storage(self):
        self.install_components(['Ljava/lang/Object;', 'I'], [0, 8])
        for change in (dict(reference=True), dict(storage_bytes=8), dict(id=5),
                       dict(rows=[dict(receiver_class=0, offset=0)]), dict(rows=[dict(receiver_class=1, offset=8)])):
            with self.subTest(change=change), patch.dict(self.fields[0, 1], change), self.assertRaises(ValueError):
                F.site(self, self.classes[0], self.sites[1])
        self.install_components(['J'], [0])
        self.assertRaises(ValueError, F.site, self, self.classes[0], self.sites[0])

    def test_prelink_record_requires_exact_caller_object_and_position(self):
        self.install_components(['Ljava/lang/Object;', 'I'], [0, 8])
        plan = F.site(self, self.classes[0], self.sites[1])
        label = plan['binding_label']
        self.selection['unprovided_diagnostic_symbols'] = []
        binding = dict(label=label, kind='invokedynamic', caller_method=12, caller_class=0, opcode=186,
                       descriptor=plan['source']['descriptor'], constant=self.sites[1])
        caller = dict(UID=12, Class=0, Code_hex=self.record.code(self.record.methods[1])['bytes'].hex(),
                      Code_SHA256=self.methods['12']['code_sha256'], Class_SHA256=self.methods['12']['source_sha256'],
                      assembly_SHA256='f' * 64, bindings=[binding], emitted_PCs=[0, 1, 2, 7])
        obj = dict(UID=12, assembly=dict(digest=dict(sha256='f' * 64)), complete_COFF_equal=True, imports=[label])
        args = self, self.selection, [caller], [obj], [label]
        result = M.project_calls(*args)
        self.assertEqual(result['exports'], [label])
        self.assertFalse(result['original_stop_observed'] or result['linked'] or result['executed'])
        for owner, change in ((caller, dict(emitted_PCs=[0, 1, 7])), (caller, dict(bindings=[binding, binding])),
                              (caller, dict(Code_hex='00')), (obj, dict(imports=[])), (obj, dict(complete_COFF_equal=False)),
                              (binding, dict(opcode=182)), (binding, dict(descriptor='()I')),
                              (self.selection, dict(unprovided_diagnostic_symbols=[label]))):
            with self.subTest(change=change), patch.dict(owner, change), self.assertRaises(ValueError):
                M.project_calls(*args)

    def test_direct_main_context(self):
        self.runs = {tag: entries.run(tag, 0xb001, 54, []) for tag in 'abc'}
        for run in self.runs.values():
            for offset in (12, 296, 560):
                struct.pack_into('<4I', run['report'], offset, 0xb001, 1, 11, 0)
            run['observation']['heap'].update(PC=1, UID=11)
            run['observation']['original_Context'].update(PC=1, UID=11)
        result = self.prepare()
        self.assertEqual(result['stop']['site'], result['stop']['original_Context'])
        self.assertEqual(result['stop']['observed_symbol'], self.labels[0])

    def test_nested_site_and_unobserved_companion(self):
        batch = self.prepare()
        self.assertEqual(batch['kind'], 'record-object-methods')
        self.assertEqual(batch['stop']['original_Context']['UID'], 10)
        self.assertEqual(batch['stop']['site']['UID'], 11)
        self.assertEqual(batch['stop']['observed_symbol'], self.labels[0])
        self.assertEqual(list(batch['request']['diagnostics']), self.labels)
        self.assertFalse(batch['stop']['implementation_observed'])
        self.assertEqual(batch['request']['original_method_roots'], [])

    def test_project_only_verified_sites(self):
        before = deepcopy(self.selection)
        updated, text, undo, delta, unit = M.project(*self.args(), self.prepare())
        self.assertEqual(self.selection, before)
        self.assertEqual(updated['unprovided_diagnostic_symbols'], ['boom_batch_call_0_99_186'])
        self.assertEqual(M.RETIRE.restore(text, undo), self.text)
        self.assertEqual(delta['changed_top_level_keys'], ['unprovided_diagnostic_symbols'])
        self.assertEqual(unit['exports'], self.labels)
        self.assertIn(' call boom_m21\n', unit['assembly'])
        self.assertIn(' call boom_m22\n', unit['assembly'])
        self.assertIn(' imul r10d,31\n', unit['assembly'])

    def test_already_fulfilled_companion(self):
        self.selection['unprovided_diagnostic_symbols'].remove(self.labels[1])
        self.text = self.text.replace(stub(55, 12, self.sites[1]), '')
        self.assertEqual(list(self.prepare()['request']['diagnostics']), self.labels[:1])

    def test_distinct_main_and_process_diagnostics(self):
        struct.pack_into('<I', self.runs['a']['report'], 312, 55)
        self.assertRaises(ValueError, self.prepare)

    def test_mismatched_nested_stop(self):
        self.runs['c']['observation']['class_failures']['rows'][0]['PC'] = 2
        self.assertRaises(ValueError, self.prepare)

    def test_ambiguous_failure(self):
        for run in self.runs.values():
            failures = run['observation']['class_failures']
            failures['rows'].append(dict(failures['rows'][0], class_id=8))
            failures['failed'] += 1
        self.assertRaises(ValueError, self.prepare)

    def test_wrong_program_counter(self):
        for run in self.runs.values():
            run['observation']['class_failures']['rows'][0]['PC'] = 0
        self.assertRaises(ValueError, self.prepare)

    def test_changed_class(self):
        self.blob += b'\0'
        self.assertRaises(ValueError, self.prepare)

    def test_different_stub_origin(self):
        self.text = self.text.replace('54,3,0,11,', '54,3,0,12,')
        self.assertRaises(ValueError, self.prepare)

    def test_different_operation_row(self):
        self.text = stub(55, 11, self.sites[0]) + stub(54, 12, self.sites[1]) + stub(56, 13, 99)
        self.assertRaises(ValueError, self.prepare)

    def test_field_map(self):
        self.fields[0, 0]['rows'][0]['offset'] = 8
        self.assertRaises(ValueError, self.prepare)

    def test_changed_dependency(self):
        self.methods['21']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.prepare)

    def test_initializer_not_selected(self):
        self.selection['selected_classes'][1]['initializer'] = dict(method=25, code_sha256='a' * 64)
        self.assertRaises(ValueError, self.prepare)

    def test_unselected_caller(self):
        del self.methods['12']
        self.assertRaises(ValueError, self.prepare)

    def test_replay_detects_mutation(self):
        batch = self.prepare()
        batch['request']['contracts'][0]['hash_multiplier'] = 1
        self.assertRaises(ValueError, M.project, *self.args(), batch)

    def test_pending_service(self):
        self.selection['unprovided_diagnostic_symbols'].append('boom_m21')
        self.assertRaises(ValueError, M.project, *self.args(), self.prepare())

    def test_duplicate_pending(self):
        self.selection['unprovided_diagnostic_symbols'].append(self.labels[1])
        self.assertRaises(ValueError, M.project, *self.args(), self.prepare())

    def test_cross_image(self):
        self.runs['c']['observation']['actual_PE'] = 'another-image'
        self.assertRaises(ValueError, self.prepare)

    def test_repeated_execution(self):
        self.runs['b']['observation']['execution'] = self.runs['a']['observation']['execution']
        self.assertRaises(ValueError, self.prepare)

    def test_incomplete_companion(self):
        self.text = self.text.replace(stub(55, 12, self.sites[1]), '')
        self.assertRaises(ValueError, self.prepare)

    def test_ambiguous_owner(self):
        self.text += stub(60, 11, self.sites[0])
        self.assertRaises(ValueError, self.prepare)
