"""Source and linked-image invariants for hidden normal Lambda frames."""
import hashlib
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('stack-walk-hidden-lambda-source')
W = load('stack-walk-current-source')


class HiddenLambda(unittest.TestCase):
    def setUp(self):
        self.frames = [(90, 5, 3, 21), (91, 5, 2, 20), (92, 5, 4, 20)]
        self.trace = ('boom_trace_methods LABEL BYTE\n' + L.trace_row(47, 1, 7, 0)
                      + ''.join(L.trace_row(*r) for r in self.frames))
        self.blob = b'class-bytes'
        sha = hashlib.sha256(self.blob).hexdigest()
        rule = 'normal-lambda-static-reference-v1'
        gen = dict(generator=rule, abi=1, host_class='a/B', host_loader='app',
                   host_source_id='jar', host_sha256='d' * 64, host_method=15,
                   host_Code_sha256='e' * 64, site=4, pc=2)
        name = 'a/B$$BoomNormalLambda$0004'
        origin = dict(loader='app', source_id='boom:' + rule, binary_name=name.replace('/', '.'),
                      generated=gen, sha256=sha)
        host = dict(name='a/B', origin=dict(loader='app', source_id='jar', binary_name='a.B', sha256='d' * 64))
        contract = dict(host=host, rule=rule, generated_is_original=False, original_Java_Code_modified=False,
                        generated_name=name, source_instruction=dict(method=15, pc=2, code_sha256='e' * 64),
                        constant=4, interface=dict(name='p/F'), factory_descriptor='()Lp/F;',
                        sam_name='get', sam_descriptor='()Ljava/lang/Object;')
        methods = [dict(name=n, descriptor=d, access=a, code=b'x' * k) for n, d, a, k in (
            ('<init>', '()V', 4098, 3), ('$capture', '()Lp/F;', 4105, 2),
            ('get', '()Ljava/lang/Object;', 4113, 4))]
        self.raw = SimpleNamespace(name=name, parent='java/lang/Object', interfaces=['p/F'],
                                   methods=methods, code=lambda m: dict(bytes=m['code']))
        records = [dict(m, id=u, class_id=c, code_length=k, frame_flags=f, original=False,
                        code_sha256=hashlib.sha256(m['code']).hexdigest())
                   for m, (u, c, k, f) in zip(methods, self.frames)]
        self.row = dict(type_id=5, class_id=5, contract=contract, origin=origin, methods=records,
                        class_file=dict(digest=dict(size=len(self.blob), sha256=sha)))

    def project(self):
        return L.project([self.row], lambda ref: self.blob, lambda blob: self.raw, self.trace)

    def test_sparse_prefix_ordinal(self):
        self.assertEqual(self.project(), (1, self.frames))
        base = W.runtime_assembly(L.BASE.read_text('utf8'))
        service = L.assembly(base, *self.project(), W)
        self.assertIn('SW_LAMBDA_FIRST EQU 90\nSW_LAMBDA_ROW EQU 1\n', service)
        self.assertIn('cmp DWORD PTR [rdi+24],edx', service)
        self.assertNotIn(L.OLD_TEST, service)

    def test_frame_helper_is_private_to_the_client_mode(self):
        kernel = L.BASE.read_text('utf8')
        wrapper = W.runtime_assembly(kernel)
        self.assertNotIn('EXTERN sw_client_frame:', wrapper)
        self.assertIn(kernel.rstrip(), wrapper)
        for changed in (
            kernel + '\n call sw_client_frame\n',
            kernel + '\nIFDEF SW_FRAME_INFO\nELSE\n call sw_client_frame\nENDIF\n',
            kernel.replace('call sw_client_frame', 'call unexpected_runtime'),
            'SW_FRAME_INFO EQU 1\n' + kernel,
        ):
            with self.assertRaises(ValueError):
                W.runtime_assembly(changed)

    def test_unknown_generator(self):
        self.row['contract']['rule'] = 'unverified'
        self.assertRaises(ValueError, self.project)

    def test_host_mismatch(self):
        self.row['origin']['generated']['host_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_wrong_site(self):
        self.row['contract']['source_instruction']['pc'] += 1
        self.assertRaises(ValueError, self.project)

    def test_wrong_class_bytes(self):
        self.blob += b'x'
        self.assertRaises(ValueError, self.project)

    def test_wrong_method_code(self):
        self.raw.methods[-1]['code'] = b'bad!'
        self.assertRaises(ValueError, self.project)

    def test_wrong_declaration(self):
        self.raw.methods[2]['access'] += 2
        self.assertRaises(ValueError, self.project)

    def test_missing_hidden(self):
        self.row['methods'][1]['frame_flags'] = 4
        self.assertRaises(ValueError, self.project)

    def test_missing_row(self):
        self.trace = self.trace.replace('DWORD 92,20', 'DWORD 93,20')
        self.assertRaises(ValueError, self.project)

    def test_range_and_duplicate(self):
        for row in [(91, 5, 0, 20), (91, 5, 65536, 20), (90, 5, 1, 20), (92, 5, 1, 20)]:
            self.assertRaises(ValueError, L.packed, [self.frames[0], row])

    def test_unexpected_parent(self):
        parent = W.runtime_assembly(L.BASE.read_text('utf8')).replace('EQU 6\n', 'EQU 0\n')
        self.assertRaises(ValueError, L.assembly, parent, 1, self.frames, W)

    def test_linked_image(self):
        data = bytearray(512)
        data[16:40] = L.packed(self.frames)
        for i, (uid, cid, length, flags) in enumerate(self.frames):
            struct.pack_into('<IIQIIQ', data, 160 + 32 * i, uid, flags, 4096 + 308, length, cid, 0)
        symbols = {L.TABLE: 16, 'boom_trace_methods': 128, 'boom_trace_method90': 160, 'boom_t5': 308}
        section = {'flags': 0x40000000}
        image = SimpleNamespace(base=4096, at=lambda rva, n: data[rva:rva+n], virtual_section=lambda *_: section)
        self.assertEqual(L.verify_linked(image, symbols, 1, self.frames), 3)
        self.assertRaises(ValueError, L.verify_linked, image, symbols, 2, self.frames)
        for index in (16, 39, 160, 164, 168, 176, 180, 184, 255):
            data[index] ^= 1
            self.assertRaises(ValueError, L.verify_linked, image, symbols, 1, self.frames)
            data[index] ^= 1
        section['flags'] |= 0x80000000
        self.assertRaises(ValueError, L.verify_linked, image, symbols, 1, self.frames)


if __name__ == '__main__':
    unittest.main()
