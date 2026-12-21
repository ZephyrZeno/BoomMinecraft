"""Exercise virtual factory source selection and both linked calling conventions."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('virtual_factory', Path(__file__).resolve().parents[1] / 'scripts/original-virtual-factory.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class VirtualFactory(unittest.TestCase):
    def setUp(self):
        def method(uid, slot, result, flags, data, pcs):
            blob = bytes.fromhex(data)
            return dict(UID=uid, Class=1, declared_slot=slot, name='get', descriptor='()L' + result + ';',
                        access=flags, Class_SHA256='source', original_handlers=[], max_stack=1, max_locals=1,
                        Code_hex=data, Code_SHA256=sha256(blob).hexdigest(), emitted_PCs=pcs)

        self.factory = method(11, 0, 'View', 1, '2ab40001b80002b0', [0, 1, 4, 7])
        self.bridge = method(12, 1, 'Object', 0x1041, '2ab60003b0', [0, 1, 4])
        self.cls = dict(id=1, name='Factory', method_ids=[11, 12], origin=dict(sha256='source', loader='app'))
        self.other = dict(id=2, name='Maps', method_ids=[16], origin=dict(sha256='maps', loader='app'))
        field = dict(owner='Factory', name='size', descriptor='I')
        helper = dict(owner='Maps', name='create', descriptor='(I)LConcrete;', interface=False)
        getter = dict(owner='Factory', name='get', descriptor='()LView;', interface=False)
        pool = {1: field, 2: helper, 3: getter}
        self.raw = SimpleNamespace(name='Factory', access=1, methods=[self.factory.copy(), self.bridge.copy()],
                                   member=pool.get, code=lambda d: dict(bytes=bytes.fromhex(d['Code_hex']),
                                                                       max_stack=1, max_locals=1, handlers=[]))
        self.helper = SimpleNamespace(name='Maps', methods=[dict(helper, access=9)], code=lambda d: dict(bytes=b'code'))
        self.relations = {('LConcrete;', 'LView;'), ('LView;', 'LObject;')}
        self.sources = SimpleNamespace(classes={1: self.cls, 2: self.other},
                                       raw=lambda cls: self.raw if cls == self.cls else self.helper,
                                       lookup=lambda loader, name: self.other if (loader, name) == ('app', 'Maps') else None,
                                       assignable=lambda loader, a, b: loader == 'app' and (a, b) in self.relations)
        self.virtual = dict(caller=12, PC=1, end_PC=4, opcode=182, constant=3, target=11, defining_class=1,
                            kind='virtual-dispatch', member=getter.copy(), label='boom_batch_call_1_3_182')
        self.site = dict(constant=3, opcode=182, label=self.virtual['label'], caller_methods=[12], caller_class=1,
                         class_sha256='source', resolved_method=11, table=5, descriptor='()LView;', diagnostic=None,
                         dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=0, interface=False,
                                       receiver_constraint=1))
        self.table = dict(id=5, resolved_method=11, interface=False, diagnostic=None, rows=[dict(receiver=1, target=11, error=0)])
        self.field = dict(caller=11, PC=1, end_PC=4, opcode=180, constant=1, map_id=9, label='boom_field_map9',
                          storage_bytes=4, reference=False, field=field.copy())
        self.call = dict(caller=11, PC=4, end_PC=7, opcode=184, constant=2, member=helper.copy(), target=16,
                         label='boom_m16', defining_class=2, kind='selected')
        self.target = dict(class_id=2, source_sha256='maps', code_sha256=sha256(b'code').hexdigest(),
                           name='create', descriptor='(I)LConcrete;')

    def project(self):
        return M.project(self.sources, self.bridge, self.factory, self.virtual, self.site, self.table,
                         self.field, self.call, self.target)

    def test_two_return_widenings(self):
        plan = self.project()
        self.assertEqual((plan['bridge'], plan['factory'], plan['helper']['target']), (12, 11, 16))
        self.assertFalse(plan['execution_inferred'])

    def test_missing_type_relation(self):
        for relation in self.relations.copy():
            self.relations.remove(relation)
            self.assertRaises(ValueError, self.project)
            self.relations.add(relation)

    def test_wrong_loader(self):
        self.cls['origin']['loader'] = 'foreign'
        self.assertRaises(ValueError, self.project)

    def test_changed_factory_slot(self):
        self.site['dispatch']['resolved_index'] = 1
        self.assertRaises(ValueError, self.project)

    def test_ambiguous_receiver(self):
        self.table['rows'] *= 2
        self.assertRaises(ValueError, self.project)

    def test_wrong_receiver(self):
        self.table['rows'][0]['target'] = 12
        self.assertRaises(ValueError, self.project)

    def test_interface_site(self):
        self.site['dispatch']['interface'] = True
        self.assertRaises(ValueError, self.project)

    def test_erased_is_not_a_bridge(self):
        self.raw.methods[1]['access'] = self.bridge['access'] = 1
        self.assertRaises(ValueError, self.project)

    def test_pool_and_field_shape(self):
        for key, wrong in [('constant', 0), ('constant', 2), ('PC', 4), ('storage_bytes', 8),
                           ('reference', True), ('label', 'boom_field_map10')]:
            before = self.field[key]
            self.field[key] = wrong
            self.assertRaises(ValueError, self.project)
            self.field[key] = before

    def test_stale_helper(self):
        self.target['code_sha256'] = 'old'
        self.assertRaises(ValueError, self.project)

    def test_helper_is_not_static(self):
        self.helper.methods[0]['access'] = 1
        self.assertRaises(ValueError, self.project)

    def test_wrong_helper_symbol(self):
        self.call['label'] = 'boom_m16_body'
        self.assertRaises(ValueError, self.project)

    def test_hash_mismatch(self):
        self.bridge['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def linked(self, virtual, change=None):
        method = self.bridge if virtual else self.factory
        uid = method['UID']
        base = f'boom_m{uid}_body'
        sites = [self.virtual] if virtual else [self.field, self.call]
        labels, body, marks = [], bytearray(), {}
        hx = bytes.fromhex

        def pc(i):
            labels.append(f'{base}_L{i}:\n    mov DWORD PTR [rsp+232], {i}\n')
            body.extend(hx('c78424 e8000000') + struct.pack('<I', i))
            marks[i] = len(body)

        def rel(address):
            body.extend(b'\xe8' + struct.pack('<i', address - 105 - len(body)))

        pc(0)
        body.extend(hx('488b8424 c0000000 48898424 c8000000'))
        pc(1)
        if virtual:
            body.extend(hx('4c8b542430 41c74204 01000000 41c74208 0c000000 4883bc24 c8000000 00 751e'))
            body.extend(hx('4c8b542430 41c702 04000000 41c74204 01000000 41c74208 0c000000 eb44'))
        else:
            body.extend(hx('488b8c24 c8000000 488b542430'))
            rel(400)
            body.extend(hx('4c8b542430 41833a00 7412 41c74204 01000000 41c74208 0b000000 eb59 8b00 48898424 c8000000'))
            pc(4)
        marks['prepare'] = len(body)
        body.extend(hx('488b8424 c8000000 4889442440 488b4c2430 488d542440'))
        rel(500)
        marks['check'] = len(body)
        body.extend(hx('4c8b542430 41833a00 751d 48898424 c8000000'))
        pc(4 if virtual else 7)
        marks['result'] = len(body)
        body.extend(hx('488b8424 c8000000 eb0c 488b4c2430'))
        rel(600)
        body.extend(hx('33c0 48898424 00010000'))
        if change:
            key, offset = change
            body[marks[key] + offset] ^= 1
        material = dict(runtime_functions=[(100, 100 + len(body), 0)])
        symbols = {base: 100, 'boom_exception_materialize': 600, 'boom_field_map9': 400, sites[-1]['label']: 500}
        image = SimpleNamespace(at=lambda rva, n: bytes(body[rva-100:rva-100+n]),
                                virtual_section=lambda rva, n: dict(flags=0x20000000))
        return M._body(image, symbols, material, ''.join(labels), method, sites, virtual)

    def test_linked_bodies(self):
        self.assertEqual(len(self.linked(False)['calls']), 2)
        self.assertEqual(len(self.linked(True)['calls']), 1)

    def test_corrupt_shared_path(self):
        for virtual in (True, False):
            for patch in [(0, 4), ('prepare', 4), ('prepare', 12), ('check', 10), ('result', 9), ('result', 16)]:
                with self.subTest(virtual=virtual, patch=patch):
                    self.assertRaises(ValueError, self.linked, virtual, patch)

    def test_corrupt_field_path(self):
        for pos in (4, 14, 28, 32, 40, 46, 47):
            self.assertRaises(ValueError, self.linked, False, (1, pos))

    def test_corrupt_null_check(self):
        for pos in (8, 15, 24, 29, 40, 56):
            self.assertRaises(ValueError, self.linked, True, (1, pos))
