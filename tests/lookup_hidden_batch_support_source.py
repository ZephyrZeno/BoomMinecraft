"""Check the signature change required when spread classes follow the DMH."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('lookup_support_projection', 'scripts/lookup-hidden-batch-support-source.py')
FIX = load('lookup_support_record', 'tests/derived_signature_rebase_source.py')


class Signatures(unittest.TestCase):
    def setUp(self):
        self.tables = [FIX.pool(17), FIX.pool(19)]
        self.label = 'boom_static_signature'
        model, sorts = self.tables[0]
        ids = model['canonical_type_ids']
        args = [ids['Object'], ids['I'], ids['MemberName']]
        self.raw = FIX.record(model, sorts, 2, args, ids['Object'])
        self.source = FIX.declarations({self.label: self.raw})
        api = M.STATIC.K
        key = dict(schema=api.SCHEMA, domain='intrinsic_signature_query', name='linkToStatic',
            opcode=184, source_opcode=184, intrinsic_kind=2, signature_kind=2, handler=api.HANDLER,
            implicit_MethodHandle_receiver=False, first_user_is_existing_receiver=False,
            original_trailing_MemberName_is_control=True, type_capacity=17, canonical_type_ids=ids,
            full_parameter_type_IDs=args, full_return_type_ID=ids['Object'], user_parameter_type_IDs=args[:-1],
            user_argument_count=2, raw_argument_count=3, caller=dict(id=16), canonical_BSGN_hex=self.raw.hex(),
            source_epoch=model['source_epoch'], namespace_token=model['namespace_token'],
            canonical_parameter_type_IDs=args, canonical_return_type_ID=ids['Object'],
            canonical_BSGN_SHA256=hashlib.sha256(self.raw).hexdigest(), label='boom_static_wrapper',
            signature_symbol=self.label, key_symbol=self.label)
        self.site = dict(key_symbol=self.label, key_model=key, caller_type_id=16, return_type_id=ids['Object'],
                         raw_parameter_type_ids=args)
        self.carrier = dict(slots=[dict(definition=dict(runtime_type_id=16), call_sites=[self.site])])

    def project(self, canonicalize=FIX.record):
        return M._rebind(self.source, self.carrier, self.tables, canonicalize)

    def test_preserves_original_model(self):
        text, proof, models = self.project()
        self.assertTrue(proof['complete_original_source_inverse'])
        self.assertEqual(self.site['key_model']['type_capacity'], 17)
        self.assertEqual(models[self.label]['type_capacity'], 19)
        raw = M.STATIC.K.validate_model(models[self.label])
        self.assertEqual(raw[:48]+raw[52:], self.raw[:48]+self.raw[52:])
        self.assertEqual(text, FIX.declarations({self.label: raw}))

    def test_wrong_owner(self):
        self.site['caller_type_id'] -= 1
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_return(self):
        self.site['return_type_id'] = self.tables[0][0]['canonical_type_ids']['I']
        with self.assertRaises(ValueError):
            self.project()

    def test_incomplete_arguments(self):
        self.site['raw_parameter_type_ids'] = self.site['raw_parameter_type_ids'][:-1]
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_target_key(self):
        with self.assertRaises(ValueError):
            self.project(lambda *args: self.raw)

    def test_duplicate_symbol(self):
        self.carrier['slots'] *= 2
        with self.assertRaises(ValueError):
            self.project()


if __name__ == '__main__':
    unittest.main()
