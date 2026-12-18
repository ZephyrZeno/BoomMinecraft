"""Uncaptured privileged actions, original library requests and the linked module chain."""
from copy import deepcopy
import hashlib
import io
import json
import struct
import unittest
import zipfile

import management_library as base
import original_static_lambda as static


L = base.load('management-extension-linked')
E = L.E
B = E.B
M = E.M


def proof():
    return dict(verified=True, literal=72, management=base.proof(), extension_native_methods=[])


def action():
    data = static.batch()
    record = data[0][0]
    p = record['contract']
    result = 'Ljava/lang/Void;'
    signature = '()' + result
    p.update(factory_descriptor='()Ljava/security/PrivilegedAction;', sam_name='run',
             sam_descriptor='()Ljava/lang/Object;', instantiated_descriptor=signature,
             sam_arguments=[], instantiated_arguments=[], implementation_arguments=[],
             instantiated_result=result, implementation_result=result)
    p['interface'].update(name=static.L.ACTION, source_sha256='iface')
    p['implementation'].update(name='lambda$static$0', descriptor=signature, interface=False)
    p['implementation_member'].update(name='lambda$static$0', descriptor=signature, access=4106,
                                      class_sha256='host', code_sha256='impl')
    record['methods'][1]['descriptor'] = p['factory_descriptor']
    record['methods'][2].update(name='run', descriptor=p['sam_descriptor'])
    data[1]['per_record']['20']['SAM_original_declarations'] = [
        dict(UID=16, holder=3, name='run', descriptor=p['sam_descriptor'], access=1025, original_Class_SHA256='iface')]
    data[4]['selected_methods']['13'] = dict(class_id=4, name='lambda$static$0', descriptor=signature,
                                              source_sha256='host', code_sha256='impl')
    return data


class PrivilegedAction(unittest.TestCase):
    def test_original_bridge(self):
        args = action()
        p = static.L.project(*args)
        self.assertEqual(p['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(p['tables'][0]['appended'], [dict(receiver=20, target=42)])
        self.assertTrue(static.S._supported(args[0][0]['contract']))

    def test_no_capture_or_argument_or_result_conversion(self):
        for field, value in [('captures', [static.OBJ]), ('sam_arguments', [static.OBJ]),
                             ('implementation_result', 'I'), ('instantiated_result', static.OBJ),
                             ('instantiated_descriptor', '()I'), ('factory_descriptor', '()Ljava/lang/Object;')]:
            data = action()
            data[0][0]['contract'][field] = value
            self.assertFalse(static.S._supported(data[0][0]['contract']))
            with self.subTest(field=field), self.assertRaises(ValueError):
                static.L.project(*data)

    def test_wrong_target_or_interface(self):
        for change in ('holder', 'abstract', 'code', 'handle', 'method'):
            args = action()
            declaration = args[1]['per_record']['20']['SAM_original_declarations'][0]
            contract = args[0][0]['contract']
            if change == 'holder':
                declaration['holder'] = 4
            if change == 'abstract':
                declaration['access'] = 1
            if change == 'code':
                args[4]['selected_methods']['13']['code_sha256'] = 'other'
            if change == 'handle':
                contract['implementation']['reference_kind'] = 5
            if change == 'method':
                contract['implementation_member']['access'] |= 256
            with self.subTest(change=change), self.assertRaises(ValueError):
                static.L.project(*args)


class Original:
    def __init__(self):
        plan = self.plan = action()[0][0]['contract']
        origin = dict(sha256='host')
        self.cls = dict(id=4, origin=origin, method_ids=[12, 13])
        plan['host'] = dict(name=E.PROVIDER, origin=origin, class_id=4)
        for key in ('implementation', 'implementation_member'):
            plan[key]['owner'] = E.PROVIDER
        self.methods = [dict(name='<clinit>', descriptor='()V', access=8),
                        dict(name='lambda$static$0', descriptor='()Ljava/lang/Void;', access=4106)]
        self.code_bytes = [bytes.fromhex('ba00090000 b8000a 57 b1'), bytes.fromhex('120b b8000c 01 b0')]
        self.selected = {str(uid): dict(class_id=4, name=m['name'], descriptor=m['descriptor'],
                         source_sha256='host', code_sha256=hashlib.sha256(self.code_bytes[i]).hexdigest())
                         for i, (uid, m) in enumerate(zip(self.cls['method_ids'], self.methods))}
        plan['source_instruction'] = dict(method=12, name='<clinit>', pc=0, descriptor='()V',
                                          code_sha256=self.selected['12']['code_sha256'])
        plan['implementation_member']['code_sha256'] = self.selected['13']['code_sha256']
        plan['bootstrap'] = dict(reference_kind=6, owner=E.C.C.BOOTSTRAP, name='metafactory',
                                 descriptor=E.C.C.DESCRIPTOR, interface=False)
        self.cp = {9: dict(InvokeDynamic=dict(name='run', descriptor=plan['factory_descriptor'],
                      bootstrap=plan['bootstrap'], arguments=[21, 22, 23])),
                   10: dict(owner='java/security/AccessController', name='doPrivileged',
                            descriptor='(Ljava/security/PrivilegedAction;)Ljava/lang/Object;', interface=False),
                   11: dict(StringUtf16=list(b'management_ext')),
                   12: dict(owner='java/lang/System', name='loadLibrary', descriptor='(Ljava/lang/String;)V', interface=False),
                   21: dict(MethodType=plan['sam_descriptor']), 22: dict(Handle=deepcopy(plan['implementation'])),
                   23: dict(MethodType=plan['instantiated_descriptor'])}

    def code(self, method):
        return dict(bytes=self.code_bytes[self.methods.index(method)])

    def symbol(self, cp):
        return self.cp[cp]

    member = symbol

    def request(self):
        return E.request(self.cls, self, self.selected, self.plan)


class ExtensionSource(unittest.TestCase):
    def test_request_starts_in_initializer(self):
        self.assertEqual(Original().request()['load_site']['PC'], 2)

    def test_changed_caller_bootstrap_or_literal(self):
        for cp, key, bad in [(10, 'name', 'other'), (11, 'StringUtf16', list(b'management')),
                             (12, 'name', 'load'), (22, 'Handle', {}), (23, 'MethodType', '()V')]:
            src = Original()
            src.cp[cp][key] = bad
            with self.subTest(cp=cp), self.assertRaises(ValueError):
                src.request()

    def test_both_source_hashes_are_checked(self):
        for uid in ('12', '13'):
            src = Original()
            src.selected[uid]['code_sha256'] = 'changed'
            with self.assertRaises(ValueError):
                src.request()

    def test_distinct_literal(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('canonical.jsonl', ''.join(json.dumps(dict(id=i, utf16=list(s))) + '\n'
                       for i, s in enumerate([b'management', b'management_ext'])))
        self.assertEqual(M.module_literal(buf, b'management_ext'), 1)
        self.assertEqual(M.module_literal(buf), 0)

    def test_widths_and_callbacks(self):
        asm = E.service()
        self.assertEqual(asm.count(' mov r8d,14\n call mxlib_source_name\n'), 2)
        self.assertIn(' mov r8d,18\n call mxlib_source_name\n', asm)
        self.assertIn(' mov r8d,61\n', asm)
        self.assertIn(' mov r9d,14\n', asm)
        self.assertIn(' cmp ecx,14\n', asm)
        self.assertIn(' call ' + M.SERVICE + '\n', asm)
        self.assertIn(' lea rax,' + E.MODULE + '\n', asm)
        self.assertIn(' call boom_builtin_module_check\n', asm)

    def test_unsupported_natives_and_shared_literal(self):
        for change in (dict(literal=True), dict(literal=42), dict(literal=2**32),
                       dict(extension_native_methods=['other'])):
            with self.assertRaises(ValueError):
                E.checked(dict(proof(), **change))

    def test_library_owner(self):
        original = ('EXTERN boom_management_library_module:BYTE\n'
                    'mj_module_rows QWORD OFFSET boom_management_library_module\n DWORD 42,4\n'
                    'mju_next_module:\n cmp edi,4\n call boom_m102\n')
        after = E.owner(original, proof())
        self.assertIn(' DWORD 72,5\n QWORD OFFSET boom_management_library_module', after)
        for wrong in (after, original.replace('42,4', '77,4'), original.replace('edi,4', 'edi,2')):
            with self.assertRaises(ValueError):
                E.owner(wrong, proof())


class ExtensionLinked(unittest.TestCase):
    def setUp(self):
        fixture = base.ManagementLinked()
        fixture.setUp()
        image = self.image = fixture.image
        data, b = image.data, image.base
        names = self.names = fixture.names
        names.update({E.SERVICE: 5460, E.MODULE: 640, E.CALLBACK: 5620, E.POOL: 736, E.NATIVE: 5700})
        struct.pack_into('<4I2Q', data, 736, 0x42494c4e, 1, 1, 64, b + 640, 0)
        struct.pack_into('<4IQ2I4Q', data, 640, 0x444f4d42, 1, 5, 0, 0, 0, 0, b + 5620, b + 6000, b + 256, 0)
        struct.pack_into('<QIIQII', data, 832, b + 640, 72, 5, b + 128, 42, 4)
        close = names['boom_main_jimage_unload_modules']
        struct.pack_into('<3si3s', data, close + 14, b'\x4c\x8d\x25', 832 - close - 21, b'\x83\xff\x05')

        def branch(source, at, target, opcode=232):
            p = names[source] + at
            struct.pack_into('<Bi', data, p, opcode, names[target] - p - 5)

        for symbol in (E.NATIVE, E.CALLBACK, E.SERVICE, 'boom_jna_library_service', M.SERVICE):
            image.frames.append((names[symbol], names[symbol] + 32, 0))
        branch('boom_m103_native', 13, E.SERVICE, 233)
        branch('boom_jna_library_service', 4, E.SERVICE)
        branch(E.SERVICE, 4, E.NATIVE)
        branch(E.SERVICE, 12, M.SERVICE)
        branch(M.SERVICE, 4, M.J.SERVICE)

    def test_complete_chain(self):
        r = L.verify(self.image, self.names, proof())
        self.assertEqual(len(r['calls']), 4)
        self.assertFalse(r['executed'])

    def test_reject_damaged_routes_pools_or_unload_order(self):
        for pos in (648, 656, 672, 688, 736, 752, 832, 840, 844, 848, 856, 5465, 5473,
                    self.names['boom_m103_native'] + 14, self.names['boom_jna_library_service'] + 5):
            self.image.data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                L.verify(self.image, self.names, proof())
            self.image.data[pos] ^= 1


if __name__ == '__main__':
    unittest.main()
