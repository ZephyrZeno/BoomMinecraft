"""Synthetic mixed class, signature and image fixtures. No account or game files required."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location('test_'+name, Path(__file__).resolve().parents[1]/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('lookup-hidden-coupling-source')
S = load('lookup-hidden-signature-review-source')
L = load('lookup-hidden-linked-signatures')


class Ownership(unittest.TestCase):
    def setUp(self):
        groups, slots, templates, roots = [], [], [], []
        for index, (family, key, _) in enumerate(C.B.FAMILIES):
            raw = dict(digest=dict(sha256=str(index)*64))
            profile, cid = family.PROFILE, 20+index
            groups.append(dict(Classfile=raw, definition_source=index, ordinal=index, profile=profile, template_index=index))
            common = dict(definition_profile=profile, class_file=raw, **{key: index})
            templates.append(dict(common, index=index))
            names = [('invokeStatic', 'invoke')[index], '<clinit>']
            slots.append(dict(common, template_index=index, type_id=cid, source_sha256=raw['digest']['sha256'],
                              runtime_class_name=C.OWNERS[profile].replace('/', '.')+f'/0x{cid:016x}',
                              methods=[dict(id=index*2+i, name=n, class_id=cid) for i, n in enumerate(names)],
                              static_field=dict(id=index)))
            roots.append(dict(symbol=f'boom_hidden_definition_roots_template{index}', count=2))
        self.ns = dict(batch_only=True, actual_parent_namespace_unchanged=True, batch_groups=groups,
                       slots=slots, templates=templates, new_failure_root_spans=roots, definition_profile=C.R.PROFILE,
                       old_type_capacity=20, type_capacity=22, old_method_capacity=0, method_capacity=4,
                       old_field_capacity=0, field_capacity=2)

    def test_separate_source_owners(self):
        before = copy.deepcopy(self.ns)
        views = C.partition(self.ns)
        self.assertEqual([v['template_index'] for v in views], [0, 1])
        self.assertEqual(self.ns, before)

    def test_invalid_slot_ownership(self):
        for change in (dict(static_reference_source=1), dict(runtime_class_name='different'),
                       dict(definition_profile=C.PROFILES[1])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ns = copy.deepcopy(self.ns)
                ns['slots'][0].update(change)
                C.partition(ns)

    def test_swapped_original_method(self):
        self.ns['slots'][1]['methods'][0]['name'] = 'invokeStatic'
        with self.assertRaises(ValueError):
            C.partition(self.ns)

    def test_missing_failure_root(self):
        self.ns['new_failure_root_spans'][1]['count'] -= 1
        with self.assertRaises(ValueError):
            C.partition(self.ns)


IDS = dict(Object=1, MemberName=2, I=3, V=4)
TABLE = dict(type_capacity=50, canonical_type_ids=IDS, source_epoch=7, namespace_token=8)


def static_key(cid, cap):
    args = [1, 3, 2]
    raw = struct.pack('<8I2Q2IQ3I', 0x4e475342, 1, 64, 76, 2, 3, 3, 1, 7, 8, cap, 1, 0, *args)
    key = f'boom_key_{cid}'
    return dict(TABLE, type_capacity=cap, schema=S.K.SCHEMA, handler=S.K.HANDLER,
                domain='intrinsic_signature_query', name='linkToStatic', opcode=184, source_opcode=184,
                intrinsic_kind=2, signature_kind=2, implicit_MethodHandle_receiver=False,
                first_user_is_existing_receiver=False, original_trailing_MemberName_is_control=True,
                full_parameter_type_IDs=args, user_parameter_type_IDs=args[:-1], canonical_parameter_type_IDs=args,
                full_return_type_ID=1, canonical_return_type_ID=1, user_argument_count=2, raw_argument_count=3,
                caller=dict(id=cid), parameter_slots=3, key_symbol=key, signature_symbol=key, label=f'boom_thunk_{cid}',
                canonical_BSGN_hex=raw.hex(), canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest())


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(8192)

    def at(self, address, length):
        if address < 0 or address+length > len(self.data):
            raise ValueError('Address outside synthetic image')
        return self.data[address:address+length]


class Calls(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.refs = dict(ns=dict(type_capacity=50, slots=[dict(type_id=i) for i in range(20, 36)]), table=TABLE)
        self.symbols = {}
        self.static, self.spread = self.family(0), self.family(1)

    def family(self, index):
        requests, slots = [], []
        for offset in range(8):
            sites = []
            cid = 20 + index*8 + offset
            for cp in range(1, 2+index):
                target = 128 + (cid-20)*256 + (cp-1)*112
                thunk = 5000 + target//4
                label = f'call_{cid}_{cp}'
                self.symbols[label] = thunk
                struct.pack_into('<3si', self.image.data, thunk, b'\x4c\x8d\x05', target-thunk-7)
                pcs = [dict(PC=cp*7)]
                site = dict(label=label, caller_type_id=cid, constant=cp, occurrences=pcs, return_type_id=1,
                            user_parameter_type_ids=[1, 3], user_argument_count=2)
                row = dict(caller=cid, CP=cp, original_call_PCs=pcs, complete_BSGN=index==0)
                if index:
                    site.update(mode=2)
                    row.update(mode=2, result=1, full_user_argument_ids=[1, 3], request_ABI='MHSI64/1')
                    struct.pack_into('<8I4Q2I', self.image.data, target, 0x4953484d, 1, 64, 2, 2, 1, cid, cp,
                                     self.image.base+target+64, 7, 8, 0, 1, 3)
                else:
                    model = static_key(cid, 50)
                    site.update(key_symbol=model['key_symbol'], key_model=model, signature_kind=2,
                                raw_parameter_type_ids=[1, 3, 2], raw_argument_count=3)
                    row.update(signature_kind=2, full_parameter_type_IDs=[1, 3, 2], full_return_type_ID=1,
                               raw_key_SHA256=model['canonical_BSGN_SHA256'])
                    self.symbols[site['key_symbol']] = target
                    self.image.data[target:target+76] = S.K.validate_model(model)
                sites.append(site)
                requests.append(row)
            slots.append(dict(definition=dict(runtime_type_id=cid), call_sites=sites))
        self.refs[index] = dict(slots=slots)
        group = dict(requests=requests, group=dict(ordinal=index), carrier=index)
        return dict(verified=True, namespace='ns', new_BSPC='table', complete_BSGN=index==0, raw_MHSI=index==1,
                    requests=requests, groups=[group])

    def read(self, key):
        return self.refs[key]

    def verify(self):
        return L.verify(self, self.image, self.symbols, 'ns', self.static, self.spread, S.K.validate_model)

    def test_linked_negative_displacements(self):
        rows = self.verify()
        self.assertEqual(len(rows), 24)
        self.assertEqual(sum(row['request_ABI'] == 'complete_BSGN' for row in rows), 8)

    def test_capacity_is_only_change(self):
        old, new = static_key(21, 42), static_key(21, 50)
        self.assertEqual(S.final_key(old, new, TABLE), S.K.validate_model(new))
        new['caller']['id'] = 22
        with self.assertRaises(ValueError):
            S.final_key(old, new, TABLE)

    def test_corrupted_packet_or_vector(self):
        for offset in (128+48, 128+64, 2176+24, 2176+40, 2176+48, 2176+64):
            with self.subTest(offset=offset):
                self.image.data[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.image.data[offset] ^= 1

    def test_wrong_rip_destination(self):
        self.image.data[self.symbols['call_20_1']+3] ^= 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_pc(self):
        self.refs[1]['slots'][0]['call_sites'][0]['occurrences'] = [dict(PC=31)]
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_source_site(self):
        self.spread['requests'][1]['CP'] = 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_family_cannot_swap(self):
        self.static, self.spread = self.spread, self.static
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
