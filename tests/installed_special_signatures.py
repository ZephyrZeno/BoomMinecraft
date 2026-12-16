"""A retained linkToSpecial unit must be the exact one from the preceding image."""
import copy
import unittest

import lookup_field_flow_linked as fixtures
import special_double
import special_double_argument


API = fixtures.load('lookup-installed-special-signatures')


class InstalledSpecialSignatures(unittest.TestCase):
    def setUp(self):
        model = special_double.project(special_double_argument.TARGET)
        self.models = [model]
        self.table = {k: model[k] for k in ('type_capacity', 'source_epoch', 'namespace_token')}
        use, = model['original_selected_uses']
        pc, = use['PCs']
        self.owner = dict(role='derived-Class-TYPE-static-init-literal-template7',
                          object='actual.obj', assembly='actual.asm')
        self.slots = [dict(template_index=7, type_id=use['class_id'], source_sha256=use['source_sha256'],
                           methods=[dict(id=use['UID'], name=use['name'], descriptor=use['descriptor'],
                                         code_sha256=use['code_sha256'])])]
        key = dict(symbol=model['signature_symbol'], packet=model['canonical_BSGN_hex'],
                   caller=use['UID'], pc=pc, label=model['label'], handler=model['handler'])
        self.plan = dict(verified=True, template_index=7, profile='lambdaform-dmh-special', slots=1,
                         additions=[dict(role=self.owner['role'], object=self.owner['object'])],
                         special_keys=[key])
        self.assembly = (key['symbol'] + ' LABEL BYTE\n BYTE ' +
                         ','.join(map(str, bytes.fromhex(key['packet']))) + '\n').encode()
        self.prior = dict(verified=True, units=[dict(role='global')], unique_ABI1_keys=10,
                          unique_ABI2_consumers=1)

    def check(self):
        return API.installed_unit(self.plan, self.slots, self.table, self.models, self.owner, self.assembly)

    def test_append_once_without_changing_the_previous_view(self):
        old = copy.deepcopy(self.prior)
        unit = self.check()
        result = API.extend(self.prior, unit, 'keys.json')
        self.assertEqual(self.prior, old)
        self.assertEqual((result['unique_ABI1_keys'], result['unique_ABI2_consumers']), (11, 1))
        self.assertEqual(result['units'][-1], dict(role=self.owner['role'], assembly='actual.asm',
                                                  consumer_key_models='keys.json'))
        with self.assertRaises(ValueError):
            API.extend(dict(result, verified=True), unit, 'keys.json')

    def test_wrong_template_or_object(self):
        for field, other in [('role', 'derived-Class-TYPE-static-init-literal-template8'), ('object', 'old.obj')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                API.installed_unit(self.plan, self.slots, self.table, self.models,
                                   dict(self.owner, **{field: other}), self.assembly)

    def test_prior_capacity_epoch_and_namespace_must_all_match(self):
        for key, value in self.table.items():
            with self.subTest(field=key), self.assertRaises(ValueError):
                API.installed_unit(self.plan, self.slots, dict(self.table, **{key: value + 1}),
                                   self.models, self.owner, self.assembly)

    def test_caller_pc_handler_and_packet(self):
        for field in ('caller', 'pc', 'label', 'handler', 'packet'):
            key = self.plan['special_keys'][0]
            old = key[field]
            key[field] = old + (1 if type(old) is int else '00')
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check()
            key[field] = old

    def test_changed_code(self):
        self.slots[0]['methods'][0]['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_or_unclaimed_packet(self):
        for source in (b'', self.assembly + b'other LABEL BYTE\n BYTE 66,83,71,78\n',
                       self.assembly.replace(b'66,83,71,78', b'66,83,71,78,0')):
            with self.subTest(source=source[:12]), self.assertRaises(ValueError):
                API.installed_unit(self.plan, self.slots, self.table, self.models, self.owner, source)

    def test_duplicate_slot_or_signature(self):
        self.plan['slots'] = 2
        self.plan['special_keys'] *= 2
        self.slots *= 2
        self.models *= 2
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
