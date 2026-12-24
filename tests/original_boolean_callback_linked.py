"""Boolean constant-pool ownership and both branches of the linked SAM return."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

from normal_lambda_boolean_result import F, load, predicate


LINK = load('original-boolean-callback-linked')
CONSUMERS = load('original-static-lambda-consumers')


def boolean_class():
    pool = F.C.Pool()
    this, parent = pool.cls('java/lang/Boolean'), pool.cls('java/lang/Object')
    name, desc, attr = pool.utf('booleanValue'), pool.utf('()Z'), pool.utf('Code')
    code = b'\x04\xac'
    blob = (b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(pool.entries) + 1)
            + b''.join(pool.entries) + struct.pack('>6H', 0x11, this, parent, 0, 0, 1)
            + struct.pack('>5HIHHI', 1, name, desc, 1, attr, 12 + len(code), 1, 1, len(code))
            + code + bytes(6))
    return blob, sha256(code).hexdigest()


class ConstantBinding(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        blob, digest = boolean_class()
        file = Path(folder.name) / 'Boolean.class'
        file.write_bytes(blob)
        p = predicate()
        p['interface']['class_id'] = 4
        p['result_unbox'].update(class_id=5, code_sha256=digest, class_sha256=sha256(blob).hexdigest())
        self.record = dict(type_id=8, object_constructor=dict(class_id=1), contract=p)
        self.bindings = {p['generated_name']: 8, 'java/lang/Object': 1, 'sample/Predicate': 4,
                         'sample/Host': 9, 'sample/Value': 3, 'java/lang/Boolean': 5}
        row = dict(type_id=5, name='java/lang/Boolean', class_file=F.C.S.artifact(file),
                   current_method_UID_range=[73, 1],
                   origin=dict(loader='bootstrap', source_id='jdk:java.base', sha256=sha256(blob).hexdigest()))
        facts = dict(host_type_id=9, interface_type_id=4,
                     type_ids={'Ljava/lang/Object;': 1, 'Lsample/Value;': 3, F.BOXED_BOOLEAN: 5})
        self.normal = dict(per_record={'8': facts}, original_classes=[row])

    def test_unbox_owner_required_even_without_result_cast(self):
        self.assertEqual(CONSUMERS._bindings(self.record, self.bindings, self.normal), self.bindings)
        for changed in (None, 6, True):
            bindings = self.bindings.copy()
            if changed is None:
                del bindings['java/lang/Boolean']
            else:
                bindings['java/lang/Boolean'] = changed
            with self.assertRaises(ValueError):
                CONSUMERS._bindings(self.record, bindings, self.normal)

    def test_reject_redirected_method_or_changed_class(self):
        for k, v in [('class_id', 7), ('method', 74), ('code_sha256', 'c' * 64),
                     ('access', 17), ('class_sha256', 'a' * 64)]:
            record = deepcopy(self.record)
            record['contract']['result_unbox'][k] = v
            with self.subTest(k=k), self.assertRaises(ValueError):
                CONSUMERS._bindings(record, self.bindings, self.normal)

    def test_reject_missing_or_duplicate_original_owner(self):
        for n in (0, 2):
            normal = dict(self.normal, original_classes=self.normal['original_classes'] * n)
            with self.assertRaises(ValueError):
                CONSUMERS._bindings(self.record, self.bindings, normal)

    def test_reject_shadow_boolean(self):
        self.normal['original_classes'][0]['origin']['loader'] = 'application'
        with self.assertRaises(ValueError):
            CONSUMERS._bindings(self.record, self.bindings, self.normal)


class LinkedPredicate(unittest.TestCase):
    base = 0x2000
    last = 0x1200

    def setUp(self):
        p = predicate()
        blob = F.generated_class(p)
        raw = LINK.V.I.Source(blob)
        methods = []
        for n, decl in enumerate(raw.methods, 10):
            code = raw.code(decl)['bytes']
            methods.append(dict(id=n, name=decl['name'], descriptor=decl['descriptor'],
                                code_length=len(code), code_sha256=sha256(code).hexdigest()))
        self.record = dict(contract=p, class_file=dict(digest=dict(sha256=sha256(blob).hexdigest())),
                           methods=methods)
        self.blob = blob
        self.symbols = dict(boom_m12_body=self.base, boom_m27=0x3300, boom_m73=self.last)
        self.edges = [dict(caller=12, callee='boom_m27', call_RVA=self.base, target_RVA=0x3300)]
        # Displacements target a shared throw block and a separate null exit.
        self.body = bytearray.fromhex(
            'e8 00000000 833b00 757c 48837b1000 7575 833b00 7570 '
            'c7842418010000 08000000 c74304 08000000 c74308 0c000000 '
            '4885c0 744c 4889442440 488bcb 488d542440 e8 00000000 '
            '833b00 753b 48837b1000 7534 83e001 4889842440010000 '
            'c7842418010000 0b000000 c74304 0b000000 c74308 0c000000 '
            'eb1a c70307000000 eb06 c70304000000 48c784244001000000000000 '
            'c78424e000000000000000')
        self.second = self.body.index(0xe8, 1)
        struct.pack_into('<i', self.body, 1, 0x3300 - self.base - 5)
        struct.pack_into('<i', self.body, self.second + 1, self.last - self.base - self.second - 5)

    def virtual_section(self, at, size):
        return dict(flags=0x20000000)

    def at(self, at, size):
        return bytes(self.body[at - self.base:at - self.base + size])

    def verify(self):
        materialized = dict(runtime_functions=[(self.base, self.base + len(self.body), 0)])
        return LINK.verify(self, self.symbols, materialized, self.record, self.blob, self.edges)

    def test_exact_unbox_entry_and_actual_pcs(self):
        receipt = self.verify()
        self.assertEqual(receipt['target_RVA'], self.last)
        self.assertEqual(receipt['call_RVA'], self.base + self.second)
        self.assertEqual((receipt['invoke_PC'], receipt['unbox_PC'], receipt['return_PC']), (5, 8, 11))
        self.assertFalse(receipt['execution_inferred'])

    def test_reject_wrong_call_targets_and_pc_stores(self):
        for off in (1, self.second + 1, self.body.index(bytes.fromhex('c7430408')) + 3,
                    self.body.index(bytes.fromhex('c743040b')) + 3):
            self.body[off] ^= 1
            with self.subTest(off=off), self.assertRaises(ValueError):
                self.verify()
            self.body[off] ^= 1

    def test_reject_unsafe_result_paths(self):
        for marker in ('757c', '7575', '744c', '4889442440', '753b', '7534', '83e001',
                       'eb1a', 'c70304000000', '48c784244001000000000000'):
            data = bytes.fromhex(marker)
            off = self.body.index(data) + len(data) - 1
            self.body[off] ^= 1
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                self.verify()
            self.body[off] ^= 1

    def test_reject_ambiguous_original_call(self):
        self.edges *= 2
        with self.assertRaises(ValueError):
            self.verify()

    def test_reject_truncated_exit(self):
        self.body.pop()
        with self.assertRaises(ValueError):
            self.verify()
