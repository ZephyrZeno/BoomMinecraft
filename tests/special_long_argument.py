"""DMH long operands have two JVM slots but one raw x64 argument."""
import hashlib
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import special_double as base
import special_double_argument as arguments
import special_double_integration as integration

F, OBJECT, MEMBER = base.F, base.OBJECT, base.MEMBER
ENTRY = f'({OBJECT * 3}J)V'
SITE = f'({OBJECT * 2}J{MEMBER})V'


def original(*, entry=ENTRY, target=SITE, instructions='2b 2c 21', **kwargs):
    return arguments.original(entry=entry, target=target, instructions=instructions, **kwargs)


def project(site=SITE, **kwargs):
    fixture = base.BASE.fixture(site)
    with patch.object(base.BASE, 'API', SimpleNamespace(project_site=base.KEY.project_long_site)):
        return base.BASE.project(fixture, **kwargs)


class LongArguments(unittest.TestCase):
    def test_slot_maps_and_argument_indices(self):
        raw = original()
        self.assertEqual(base.FLOW.FLOW.ROUTE.family_for_raw(raw), 'special')
        shape = F.entry_shape(raw)
        self.assertEqual(shape['raw_argument_descriptors'], [OBJECT, OBJECT, 'J', MEMBER])
        self.assertEqual(shape['ordered_call_expressions'][-1]['arguments'][:-1],
                         [dict(parameter=i) for i in (1, 2, 3)])
        self.assertEqual(shape['expected_reference_maps'][-2:],
                         [dict(pc=14, local_slots=[0, 1, 2, 5], operand_values=[0, 1, 3]),
                          dict(pc=17, local_slots=[0, 1, 2, 5], operand_values=[])])
        proof = dict(entry_shape=shape, entry_result_descriptor='V')
        self.assertTrue(F.wide_proof(proof))
        self.assertFalse(F.double_proof(proof))
        with patch.dict(shape, target_descriptor=SITE.replace('J', 'D')):
            self.assertFalse(F.wide_proof(proof))

    def test_stores_and_reloads(self):
        expected = F.entry_shape(original())['ordered_call_expressions']
        for instructions in ('21 42 2b 2c 21', '21 37 06 2b 2c 16 06'):
            shape = F.entry_shape(original(instructions=instructions, extra=2))
            self.assertEqual(shape['ordered_call_expressions'], expected)
        with self.assertRaisesRegex(ValueError, 'local bound'):
            F.entry_shape(original(instructions='21 37 05 2b 2c 21'))

    def test_local_aliases_and_overwrites_are_rejected(self):
        for instructions in ('2b 2c 29', '2b 2c 16 04', '2b 2c 15 03',
                             '2a 3a 03 2b 2c 21', '2a 3a 04 2b 2c 21'):
            with self.subTest(code=instructions), self.assertRaisesRegex(ValueError, 'local load'):
                F.entry_shape(original(instructions=instructions))

    def test_slot_budgets_and_dup(self):
        for kwargs in (dict(stack=4), dict(temp=3), dict(instructions='2b 2c 21 59')):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                F.entry_shape(original(**kwargs))

    def test_primitive_type_and_member_tail(self):
        for target in (SITE.replace('J', 'D'), SITE.replace('J', 'I'), SITE.replace(MEMBER, OBJECT)):
            with self.subTest(target=target), self.assertRaises(ValueError):
                F.entry_shape(original(target=target))

    def test_mixed_arguments_and_long_return(self):
        raw = original(entry=f'({OBJECT * 2}JD{OBJECT})J', target=f'({OBJECT}JD{OBJECT}{MEMBER})J',
                       instructions='2b 20 18 04 19 06', temp=7, stack=7)
        body = raw.code(None)
        body['bytes'] = body['bytes'][:-1] + bytes([173])
        shape = F.entry_shape(raw)
        self.assertEqual(shape['input_reference_locals'], [0, 1, 6])
        self.assertEqual(shape['expected_reference_maps'][-2]['operand_values'], [0, 3, 4])
        self.assertEqual(shape['expected_reference_maps'][-1]['operand_values'], [])
        body['bytes'] = body['bytes'][:-1] + bytes([175])
        self.assertRaises(ValueError, F.entry_shape, raw)


class SpecialLongKey(unittest.TestCase):
    def test_key_and_original_assembly_descriptor(self):
        model = project()
        raw = base.KEY.validate_model(model)
        self.assertEqual(struct.unpack_from('<3I', raw, 20), (4, 5, 12))
        self.assertEqual(model['full_parameter_type_IDs'], [1, 1, 9, 2])
        self.assertEqual(integration.INLINE.validate_model(model), raw)
        self.assertEqual(base.FLOW.SPECIAL._key(dict(invocation_descriptor=SITE, key_model=model))[1], raw)
        self.assertEqual(base.FLOW.SPECIAL._descriptor(SITE, terminal_member=True, allow_int_result=True),
                         [4591, 4591, 109941, 4939])

    def test_jvm_count_raw_count_and_signature_must_match(self):
        model = project()
        for offset, count in ((20, 5), (24, 4)):
            raw = bytearray.fromhex(model['canonical_BSGN_hex'])
            struct.pack_into('<I', raw, offset, count)
            with self.assertRaisesRegex(ValueError, 'header'):
                base.KEY.validate_model(dict(model, canonical_BSGN_hex=raw.hex(),
                                             canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest()))
        for change in (dict(parameter_slots=4), dict(raw_argument_count=5),
                       dict(descriptor=SITE.replace('J', 'D')), dict(schema=base.KEY.SCHEMA),
                       dict(canonical_type_ids=dict(model['canonical_type_ids'], J=11))):
            self.assertRaises(ValueError, base.KEY.validate_model, dict(model, **change))

    def test_mixed_key_and_distinct_sorts(self):
        model = project(f'({OBJECT}JD{MEMBER})J')
        self.assertEqual(struct.unpack_from('<3I', base.KEY.validate_model(model), 20), (4, 6, 9))
        sorts = base.BASE.fixture(SITE).sorts
        sorts[9] = sorts[11]
        self.assertRaises(ValueError, project, sorts=bytes(sorts))
        self.assertRaises(ValueError, project, arguments.TARGET)
        self.assertRaises(ValueError, base.project, SITE)

    def test_installed_class_preserves_long_descriptor(self):
        fixture = integration.SpecialTemplate()
        fixture.setUp()
        slot = fixture.slot
        slot['methods'][0]['descriptor'] = ENTRY
        self.assertEqual(integration.API.partition(fixture.view())[0]['slots'], [slot])
        proof = dict(verified=True, profile=integration.API.PROFILE, class_file=slot['class_file'],
                     signature_kind=3, entry_result_descriptor='V', entry_Code_SHA256='entry',
                     initializer_Code_SHA256='init', entry_shape=F.entry_shape(original()))
        api = integration.CLASS
        with patch.object(api, 'read', return_value=proof), patch.object(api, 'checked', return_value='proof'):
            api._special_wide_pair(slot)
            slot['methods'][0]['descriptor'] = arguments.ENTRY
            self.assertRaises(ValueError, api._special_wide_pair, slot)


class AutomaticSpecialPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = base.load('test_special_plan', base.HERE.parent / 'scripts/lookup-special-invoke-plan.py')

    def test_helper_bindings_match_selected_original_code(self):
        selection = dict(selected_methods={}, selected_function_sha256={})
        ctx = dict(selection_ref='source', actual_parent_ref='parent')
        proof = dict(internal_constant=16, classdata_constant=34)
        sources = {'source': selection}
        for key, uid in (('internal_member', 45855), ('classdata_member', 47111)):
            method = dict(class_id=uid + 1, name=key, descriptor='()V', code_sha256=str(uid))
            selection['selected_methods'][str(uid)] = dict(method, source_sha256='original')
            proof[key] = dict(method, class_sha256='original', declared_slot=1, method=uid)
            entry = f'boom_m{uid}'
            functions = {entry: 'entry', entry + '_body': 'body'}
            selection['selected_function_sha256'].update(functions)
            sources[key] = dict(actual_parent='parent', source_closure='source', original_member=proof[key],
                                method_uid=uid, normal_entry_provided=True, normal_body_provided=True,
                                code_sha256=str(uid), compiled_original_functions=functions)
        originals = dict(normal_sources={k: k for k in ('internal_member', 'classdata_member')})
        io = SimpleNamespace(read=sources.__getitem__)
        rows = self.api.normal_bindings(io, ctx, proof, originals)
        self.assertEqual([(b['constant'], b['method_uid']) for b in rows], [(16, 45855), (34, 47111)])
        for func in selection['selected_function_sha256'].copy():
            with self.subTest(function=func), patch.dict(selection['selected_function_sha256'], {func: 'other'}):
                self.assertRaises(ValueError, self.api.normal_bindings, io, ctx, proof, originals)
        with patch.dict(sources['internal_member'], actual_parent='another image'):
            self.assertRaises(ValueError, self.api.normal_bindings, io, ctx, proof, originals)

    def test_signature_kernel_must_be_unique_in_selected_image(self):
        obj = dict(digest='hash')
        unit = dict(role='mhn-intrinsic-basic-signature-kernel', object=obj)
        record = dict(verified=True, complete_COFF_equal=True, complete_PE_byte_equal=True, unit=unit)
        io = SimpleNamespace(read=lambda ref: record, checked=lambda ref: base.HERE)
        for objects in ([], [obj, obj], [dict(digest='different')]):
            ctx = dict(basic_signature_machine='machine', objects=objects)
            with self.subTest(objects=objects), self.assertRaisesRegex(ValueError, 'selected ASM'):
                self.api.canonicalizer(io, ctx, {}, b'', [])

    def test_invalid_declaration_fails_before_preparing_signature(self):
        decl = dict(holder=4941, declared_slot=7, declaration_uid=46749, Code=None)
        proof = dict(special_declaration=decl, signature_kind=3, entry_result_descriptor='V',
                     entry_shape=F.entry_shape(original()))
        for change in (dict(declaration_uid=46748), dict(Code='body'), dict(declared_slot=6), dict(holder=4591)):
            with self.subTest(change=change), patch.dict(decl, change), self.assertRaisesRegex(ValueError, 'linkToSpecial'):
                self.api.SpecialPlan(None, {}, F, {}, proof, {}, [])


if __name__ == '__main__':
    unittest.main()
