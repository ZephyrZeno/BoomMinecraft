"""Identity, linkage and stack guards for double-returning special entries."""
import copy
import hashlib
import struct
import unittest
from unittest.mock import patch

import lookup_field_flow_linked as fixtures
import lookup_field_flow_source as fields
import special_double


T = fields.T
API = fixtures.load('lookup-special-double-metadata')
STACK = fixtures.load('hidden-stack-guard-selection')
INLINE = fixtures.load('derived-inline-signature-source')
CLASS = fixtures.load('derived-class-runtime-source')
LINK = fixtures.LINKED


class SpecialTemplate(unittest.TestCase):
    def setUp(self):
        example = fields.FieldTables()
        example.setUp()
        self.ns, self.old, self.bank, self.prep = example.ns, example.old, example.bank, example.prep
        self.ns.update(source_families=['special'], definition_profile=API.PROFILE)
        self.slot = self.ns['slots'][0]
        for item in (self.slot, self.ns['templates'][-1]):
            item['special_entry_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = API.PROFILE
        self.slot['methods'][0].update(name='invokeSpecial', descriptor='(' + special_double.OBJECT*3 + ')D',
                                       access=8, code_sha256='entry')
        self.slot['methods'][1].update(descriptor='()V', access=8, code_sha256='init')
        self.slot['runtime_class_name'] = 'java.lang.invoke.LambdaForm$DMH/0x0000000000000006'

    def view(self):
        return T.R.group_view(self.ns, self.prep, 'prep', family='special')

    def test_preserve_old_bank(self):
        before = copy.deepcopy(self.bank)
        model, slots = T.append_special(self.bank, self.old, self.ns, ['old', API.OWNER])
        self.assertEqual(model['template_internal_names'], ['old', API.OWNER])
        self.assertEqual(slots[-1]['first_method_uid'], 20)
        self.assertEqual(self.bank, before)
        self.assertEqual(API.partition(self.view())[0]['slots'], [self.slot])

    def test_wrong_owner(self):
        with self.assertRaises(ValueError):
            T.append_special(self.bank, self.old, self.ns, ['old', 'java/lang/invoke/LambdaForm$MH'])

    def test_different_definition(self):
        self.slot['special_entry_source'] = 'other'
        with self.assertRaises(ValueError):
            self.view()

    def test_unrelated_name_not_special(self):
        self.slot['methods'][0]['name'] = 'invokeVirtual'
        with self.assertRaises(ValueError):
            API.partition(self.view())

    def test_initializer_provenance(self):
        source = dict(verified=True, profile=API.PROFILE, class_file=self.slot['class_file'], signature_kind=3,
                      entry_result_descriptor='D', entry_Code_SHA256='entry', initializer_Code_SHA256='init',
                      entry_shape=dict(entry_result_descriptor='D', parameter_descriptors=[special_double.OBJECT]*3))
        with patch.object(CLASS, 'read', return_value=source), patch.object(CLASS, 'checked', return_value='proof'):
            CLASS._special_double_pair(self.slot)
            self.slot['methods'][1]['code_sha256'] = 'unrelated'
            with self.assertRaises(ValueError):
                CLASS._special_double_pair(self.slot)

    def test_packet_can_be_revalidated_when_next_template_arrives(self):
        model = special_double.project()
        self.assertEqual(INLINE.validate_model(model), bytes.fromhex(model['canonical_BSGN_hex']))
        with self.assertRaises(ValueError):
            INLINE.validate_model(dict(model, signature_kind=2))


class SignatureWrapper(unittest.TestCase):
    def setUp(self):
        self.image = fixtures.Image()
        self.image.virtual_section = lambda rva, size: dict(flags=0x40000000 if rva == 2048 else 0x60000000)
        model = special_double.project()
        key = dict(label=model['label'], symbol=model['signature_symbol'], packet=model['canonical_BSGN_hex'],
                   handler=model['handler'], caller=123, pc=11)
        self.plan = dict(slots=1, special_keys=[key], ordinary_calls=[dict(method=123, pc=11, symbol=key['label'])])
        self.symbols = {key['label']: 1000, key['symbol']: 2048, key['handler']: 500}
        raw = bytes.fromhex(key['packet'])
        self.image.data[2048:2048+len(raw)] = raw
        self.image.data[1000:1012] = struct.pack('<3siBi', bytes.fromhex('4c8d05'), 2048-1007, 0xe9, 500-1012)

    def test_expected_tail_jump(self):
        LINK.verify_special_keys(self.image, self.symbols, self.plan)

    def test_wrong_register_address_target_or_packet(self):
        for at in (1000, 1003, 1007, 1008, 2048, 2048+28):
            with self.subTest(offset=at):
                self.image.data[at] ^= 1
                with self.assertRaises(ValueError):
                    LINK.verify_special_keys(self.image, self.symbols, self.plan)
                self.image.data[at] ^= 1

    def test_writable_packet(self):
        self.image.virtual_section = lambda rva, size: dict(flags=0xc0000000 if rva == 2048 else 0x60000000)
        with self.assertRaises(ValueError):
            LINK.verify_special_keys(self.image, self.symbols, self.plan)

    def test_wrong_caller(self):
        self.plan['special_keys'][0]['caller'] += 1
        with self.assertRaises(ValueError):
            LINK.verify_special_keys(self.image, self.symbols, self.plan)


def file(name):
    return dict(path=name, digest=dict(size=1, sha256=hashlib.sha256(name.encode()).hexdigest()))


class StackSelection(unittest.TestCase):
    def setUp(self):
        helper = file('helper')
        self.prior = dict(verified=True, raw_objects=[file('original')], objects=[file('guarded'), helper],
                          changes=[dict(index=0, policy=dict(sites=2), object=file('guarded')),
                                   dict(index=None, policy=dict(sites=0), object=helper)])
        self.units = [dict(role='metadata', object=file('revised'), previous=file('original'), complete_COFF_equal=True,
                           assembly=file('revised.asm')),
                      dict(role='entries', object=file('new'), previous=None, complete_COFF_equal=True,
                           assembly=file('new.asm'))]
        self.selection = STACK.SELECT.compose([file('original'), helper], self.units, required_units=self.units)
        self.pairs = {}
        for i, unit in enumerate(self.units):
            source = file(unit['role'] + '.protected')
            self.pairs[i] = dict(assembly=source, raw=unit['object'], object=file('output'+str(i)),
                                 canonical_object=file('paired'+str(i)), projected_sha256=source['digest']['sha256'],
                                 normalized_sha256='a'*64, paired_sha256='a'*64)
        changes = [dict(index=i, object=row['object'], policy=dict(sites=2, projected_sha256=row['projected_sha256']))
                   for i, row in self.pairs.items()]
        self.plan = dict(sites=4, objects=[row['object'] for row in changes]+[helper],
                         changes=changes+[self.prior['changes'][-1]])

    def check(self):
        return STACK.link_units(self.prior, self.selection, self.plan, self.pairs)

    def test_logical_inputs_keep_their_positions(self):
        self.assertEqual(STACK.logical_objects(self.prior, self.selection), [file('revised'), file('new')])
        revised, added = self.check()
        self.assertEqual(revised['previous'], file('guarded'))
        self.assertEqual(revised['raw_previous'], file('original'))
        self.assertEqual(added['raw_object'], file('new'))
        self.assertIsNone(added['previous'])

    def test_same_output_cannot_be_its_own_pair(self):
        self.pairs[0]['canonical_object'] = self.pairs[0]['object']
        with self.assertRaises(ValueError):
            self.check()

    def test_old_method_count_cannot_change(self):
        self.plan['changes'][0]['policy']['sites'] = 1
        self.plan['sites'] -= 1
        with self.assertRaises(ValueError):
            self.check()

    def test_preserve_one_helper(self):
        self.plan['objects'][-1] = file('foreign-helper')
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_source_or_guarded_output(self):
        for key in ('raw', 'object'):
            with self.subTest(key=key):
                prior = self.pairs[1][key]
                self.pairs[1][key] = file('other')
                with self.assertRaises(ValueError):
                    self.check()
                self.pairs[1][key] = prior


if __name__ == '__main__':
    unittest.main()
