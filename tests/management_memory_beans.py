"""Management heap view, original getter semantics and Win64 binding tests."""
from copy import deepcopy
import struct
import unittest
from unittest.mock import Mock, patch

from management_library import Image, load, proof


L = load('management-memory-linked')
B = L.B


def beans():
    rows = [dict(method=40 + i, caller=50 + i, factory=60 + i, constructor=70 + i,
                 array=80 + i, component=90 + i, diagnostic_row=100 + i, operation=i,
                 owner=B.OWNER, loader='bootstrap', source_id='jdk:java.management', access=266,
                 class_id=21, class_sha256='a' * 64, name=k[0] + '0', PC=6,
                 descriptor='()[Ljava/lang/management/' + k[2] + 'MXBean;')
            for i, k in enumerate(B.KINDS)]
    return dict(verified=True, management=proof(), methods=rows)


class MemoryBeans(unittest.TestCase):
    def test_array_must_use_original_component(self):
        desc = '[Ljava/lang/management/MemoryManagerMXBean;'
        row = dict(id=81, descriptor=desc, defining_loader='bootstrap', component=dict(LinkedObject=91),
                   stack_type=dict(MetadataReference=81))
        self.assertEqual(B.array_type([row], 91, desc), 81)
        for bad in ([], [row] * 2, [dict(row, defining_loader='mod')], [dict(row, stack_type={})]):
            self.assertRaises(ValueError, B.array_type, bad, 91, desc)
        self.assertRaises(ValueError, B.array_type, [row], 90, desc)

    def test_preserve_cache_publisher(self):
        raw = Mock()
        desc = beans()['methods'][1]['descriptor'][2:]
        field = dict(owner=B.OWNER, name='mgrs', descriptor=desc)
        member = dict(owner=B.OWNER, name='getMemoryManagers0', descriptor='()' + desc, interface=False)
        raw.member.side_effect = {1: field, 2: member}.__getitem__
        code = bytes.fromhex('b20001 c70009 b80002 b30001 b20001 b0')
        args = ('getMemoryManagers', 'mgrs', desc)
        self.assertEqual(B.getter(raw, code, *args), 2)
        self.assertRaises(ValueError, B.getter, raw, code.replace(b'\x09', b'\x06'), *args)
        with patch.dict(field, name='pools'), self.assertRaises(ValueError):
            B.getter(raw, code, *args)
        with patch.dict(member, owner='other'), self.assertRaises(ValueError):
            B.getter(raw, code, *args)

    def test_factory_constructor_arguments(self):
        raw = Mock()
        for impl, params, instructions in [('MemoryPoolImpl', 'ZJJ', '1b201604'), ('GarbageCollectorImpl', '', '')]:
            name = 'sun/management/' + impl
            raw.class_name.return_value = name
            raw.member.return_value = dict(owner=name, name='<init>', interface=False,
                                           descriptor='(Ljava/lang/String;' + params + ')V')
            code = bytes.fromhex('bb0001 59 2a ' + instructions + ' b70002 b0')
            B.factory(raw, code, name, params)
            self.assertRaises(ValueError, B.factory, raw, code, name + 'Other', params)
            if params:
                self.assertRaises(ValueError, B.factory, raw, code.replace(b'\x16\x04', b'\x16\x03'), name, params)

    def test_metadata_aliases_and_abi(self):
        for key in ('method', 'factory', 'caller', 'constructor', 'diagnostic_row', 'array', 'component',
                    'name', 'descriptor', 'operation'):
            p = beans()
            p['methods'][0][key] = p['methods'][1][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.adapter_unit(p)

    def test_factory_before_array_publication(self):
        asm = B.adapter_unit(beans())
        for i, kind in enumerate(B.KINDS):
            label = kind[-1]
            body = asm.split(label + ' PROC FRAME\n')[1].split(label + ' ENDP')[0]
            order = [body.index('call ' + name) for name in (L.IMPORTS[0], 'boom_m' + str(60 + i), *L.IMPORTS[1:])]
            self.assertEqual(order, sorted(order))
            self.assertLess(order[-1], body.index('mov QWORD PTR [rax],rsi'))
            self.assertEqual(body.count('cmp QWORD PTR [rbx+16],0'), 5)
            self.assertIn('mov QWORD PTR [rsp+40],1', body)
            self.assertNotIn('boom_heap_collect', body)
            self.assertIn('lea r8,boom_t' + str(90 + i), body)
            self.assertIn('lea r8,boom_t' + str(80 + i), body)
        self.assertEqual(asm.count('mov QWORD PTR [rsp+64],-1'), 1)
        self.assertEqual(asm.count('mov QWORD PTR [rsp+72],-1'), 1)


class MemoryLinked(unittest.TestCase):
    def setUp(self):
        p = self.p = beans()
        image = self.image = Image()
        n = self.names = {key: 2304 + 128 * i for i, key in enumerate(sorted(L.symbols(p) | set(L.IMPORTS)))}
        n[B.M.POOL] = 128

        def frame(name, refs):
            pos = start = n[name]
            for prefix, name in refs:
                end = pos + len(prefix) + 4
                image.data[pos:end] = prefix + struct.pack('<i', n[name] - end)
                pos = end
            image.frames.append((start, pos, 0))

        call = b'\xe8'
        lea = b'\x4c\x8d\x05'
        for i in (0, 1):
            svc = B.KINDS[i][-1]
            arr, component = f'boom_t{80 + i}', f'boom_t{90 + i}'
            n[arr], n[component] = 256 + 32 * i, 512 + 32 * i
            struct.pack_into('<4IQ', image.data, n[arr], 0x54595045, 1, 3, 0, image.base + n[component])
            name, native = f'boom_m{40 + i}', f'boom_m{40 + i}_native'
            frame(f'boom_m{50 + i}_body', [(call, name)])
            frame(name, [(call, native)])
            frame(f'boom_m{60 + i}_body', [(call, f'boom_m{70 + i}')])
            frame(svc, [(call, L.IMPORTS[0]), (call, f'boom_m{60 + i}'), (lea, component),
                        (call, L.IMPORTS[1]), (lea, arr), (call, L.IMPORTS[2])])
            start = n[native]
            struct.pack_into('<3si2sIBi', image.data, start, lea, 128 - start - 7,
                             b'\x41\xb9', i, 0xe9, n[svc] - start - 18)

    def test_linked_pair(self):
        result = L.verify(self.image, self.names, self.p)
        self.assertEqual([m['factory'] for m in result['entries']], [60, 61])
        self.assertFalse(result['execution_inferred'])

    def test_no_alias_between_managers_and_pools(self):
        for offset in (272, 304, self.names['boom_m41_native'] + 9, self.names['boom_m50_body'] + 1,
                       self.names['boom_m61_body'] + 1, self.names[B.KINDS[1][-1]] + 9):
            changed = deepcopy(self.image)
            changed.data[offset] ^= 1
            self.assertRaises(ValueError, L.verify, changed, self.names, self.p)
