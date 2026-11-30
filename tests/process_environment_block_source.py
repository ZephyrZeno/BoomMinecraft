"""Parsed original-Class and immutable native-binding contracts; no OS snapshot."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = module('process_environment_source', ROOT/'scripts/process-environment-block-source.py')
F = module('process_environment_Frame', ROOT/'scripts/verify-batch-frames.py')
I = module('process_environment_Class', ROOT/'scripts/verify-translation-ir.py')
B = module('process_environment_String_fixture', ROOT/'tests/method_handle_method_init_source.py')


def fixture(*, native_access=0x10a, native_descriptor='()Ljava/lang/String;',
            native_slot=17, code_opcode=184, cp_name='environmentBlock', cp_descriptor=None,
            native_code=False):
    """A small original-Class reader fixture, including the actual CP208 edge."""
    cp = []

    def utf(value):
        raw = value.encode()
        cp.append(b'\x01'+struct.pack('>H', len(raw))+raw)
        return len(cp)

    def cls(value):
        index = utf(value)
        cp.append(b'\x07'+struct.pack('>H', index))
        return len(cp)

    this, parent = cls(A.OWNER), cls('java/lang/Object')
    code_name = utf('Code')
    methods = []
    for slot in range(26):
        access, name, descriptor, code = 0x10a, 'unused'+str(slot), '()V', None
        if slot == native_slot:
            access, name, descriptor = native_access, 'environmentBlock', native_descriptor
            if native_code:
                code = b'\x01\xb0'
        if slot == 25:
            access, name, descriptor = 8, '<clinit>', '()V'
            code = b'\0'*39+bytes([code_opcode, 0, 208, 87, 177])
        attrs = []
        if code is not None:
            body = struct.pack('>HHI', 1, 0, len(code))+code+b'\0\0\0\0'
            attrs.append(struct.pack('>HI', code_name, len(body))+body)
        methods.append(struct.pack('>4H', access, utf(name), utf(descriptor), len(attrs))+b''.join(attrs))
    name, descriptor = utf(cp_name), utf(cp_descriptor or native_descriptor)
    while len(cp) < 206:
        utf('padding'+str(len(cp)))
    cp.append(b'\x0c'+struct.pack('>HH', name, descriptor))  # 207 NameAndType
    cp.append(b'\x0a'+struct.pack('>HH', this, 207))          # 208 Methodref
    raw = (bytes.fromhex('cafebabe00000041')+struct.pack('>H', len(cp)+1)+b''.join(cp)+
        struct.pack('>6H', 0x30, this, parent, 0, 0, 26)+b''.join(methods)+b'\0\0')
    row = dict(id=4616, name=A.OWNER, fields=[], method_ids=list(range(42560, 42586)),
        origin=dict(loader='bootstrap', source_id='jdk:java.base', sha256=A.sha256(raw)))
    fields = copy.deepcopy(A.STRING_FIELDS)
    string = B.original_class('java/lang/String', fields=fields)
    string_row = dict(id=4680, name='java/lang/String',
        fields=[dict(name=n, descriptor=d, access=a) for n, d, a in fields],
        origin=dict(loader='bootstrap', source_id='jdk:java.base', sha256=A.sha256(string)))
    shape = dict(A.SHAPE, source_sha256=A.sha256(string))
    return dict(class_row=row, raw_class=raw, string_row=string_row, raw_string=string,
        string_shape=shape, source_epoch=17, namespace_token=23)


def project(values=None):
    return A.project(**(fixture() if values is None else values),
        original_methods=F.original_methods, source_reader=I.Source)


def constants(source, label, symbols):
    """Encode MASM scalar declarations to check ABI offsets independently."""
    section = source.split(label+' DWORD ', 1)[1].split('ALIGN ', 1)[0].split('END\n', 1)[0]
    section = 'DWORD '+section
    data = bytearray()
    for line in section.splitlines():
        match = re.fullmatch(r'\s*(DWORD|QWORD) (.*)', line)
        if not match:
            continue
        kind, values = match.groups()
        for value in values.split(','):
            value = value.strip()
            if value.startswith('OFFSET '):
                number = symbols[value[7:]]
            else:
                number = int(value[:-1], 16) if value.lower().endswith('h') else int(value)
            data += struct.pack('<I' if kind == 'DWORD' else '<Q', number)
    return data


class ProcessEnvironmentSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = project()

    def test_original_native_and_direct_clinit_call_identity(self):
        self.assertEqual(self.model['native']['method'], 42577)
        self.assertEqual(self.model['native']['declared_slot'], 17)
        self.assertEqual(self.model['native']['access'], 0x10a)
        self.assertIsNone(self.model['native']['code_sha256'])
        self.assertEqual(self.model['native']['Frame_flags'], 32)
        self.assertEqual((self.model['caller']['method'], self.model['caller']['pc'],
            self.model['caller']['constant_pool_index']), (42585, 39, 208))

    def test_project_does_not_mutate_inputs(self):
        values = fixture()
        before = copy.deepcopy(values)
        project(values)
        self.assertEqual(values, before)

    def test_original_bootstrap_domain_required_for_both_Classes(self):
        for owner in ('class_row', 'string_row'):
            for key, value in (('loader', 'application'), ('source_id', 'user'), ('generated', True)):
                values = fixture()
                values[owner]['origin'][key] = value
                with self.subTest(owner=owner, key=key), self.assertRaises(ValueError):
                    project(values)

    def test_original_SHA_checked_for_both_Classes(self):
        for owner in ('class_row', 'string_row'):
            values = fixture()
            values[owner]['origin']['sha256'] = '0'*64
            with self.subTest(owner=owner), self.assertRaises(ValueError):
                project(values)

    def test_native_UID_slot_modifiers_descriptor_and_Code0_checked(self):
        for kwargs in (dict(native_access=0x109), dict(native_access=0x18a),
                dict(native_descriptor='()[B'), dict(native_slot=16), dict(native_code=True)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                project(fixture(**kwargs))
        values = fixture()
        values['class_row']['method_ids'] = list(range(42561, 42587))
        with self.assertRaises(ValueError):
            project(values)

    def test_direct_call_must_be_the_original_static_CP_edge(self):
        for kwargs in (dict(code_opcode=182), dict(cp_name='other'),
                dict(cp_descriptor='()Ljava/lang/Object;')):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                project(fixture(**kwargs))

    def test_String_fields_are_source_checked_not_only_layout_numbers(self):
        values = fixture()
        fields = [('value', '[C', 0x12), *A.STRING_FIELDS[1:]]
        raw = B.original_class('java/lang/String', fields=fields)
        values['raw_string'] = raw
        values['string_row']['origin']['sha256'] = A.sha256(raw)
        values['string_row']['fields'] = [dict(name=n, descriptor=d, access=a) for n, d, a in fields]
        values['string_shape']['source_sha256'] = A.sha256(raw)
        with self.assertRaises(ValueError):
            project(values)

    def test_String_source_shape_offsets_widths_and_identity_checked(self):
        for key, value in (('payload_bytes', 16), ('reference_prefix', 2), ('fields', 5),
                ('value_offset', 8), ('coder_offset', 13), ('hash_offset', 12),
                ('hash_is_zero_offset', 8), ('source_sha256', '0'*64)):
            values = fixture()
            values['string_shape'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                project(values)

    def test_epoch_namespace_are_explicit_nonzero_u64(self):
        for key in ('source_epoch', 'namespace_token'):
            for value in (0, -1, 2**64, True):
                values = fixture()
                values[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    project(values)

    def test_serialized_PEBP128_offsets_and_shared_PROP112_authority(self):
        source = A.data_assembly(self.model)
        names = set(re.findall(r'OFFSET (\w+)', source))
        pointers = {name: 0x1000+i*0x100 for i, name in enumerate(sorted(names))}
        pool = constants(source, A.POOL, pointers)
        prop = constants(source, A.COPY_POOL, pointers)
        self.assertEqual((len(pool), len(prop)), (128, 112))
        self.assertEqual(struct.unpack_from('<4I', pool), (0x50424550, 1, 128, 65535))
        self.assertEqual(struct.unpack_from('<4I', prop), (0x50524f50, 2, 0, 0))
        fields = {16:A.COPY_POOL, 24:'GetEnvironmentStringsW', 32:'FreeEnvironmentStringsW',
            40:'GetEnvironmentStringsA', 48:'FreeEnvironmentStringsA', 56:'boom_java_property_copy',
            64:'boom_heap_ptr', 72:'boom_java_properties_string_pool', 80:'boom_layout4680'}
        for offset, name in fields.items():
            self.assertEqual(struct.unpack_from('<Q', pool, offset)[0], pointers[name])
        self.assertEqual(struct.unpack_from('<2I4Q', pool, 88), (4680, 0, 17, 23, 0, 0))
        for p, q in ((16,64), (24,72), (88,56)):
            self.assertEqual(prop[p:p+8], pool[q:q+8])
        self.assertEqual(struct.unpack_from('<Q', prop, 104)[0], pointers['boom_java_string_literal'])
        self.assertNotIn('.data', source)

    def test_no_environment_values_or_unrelated_data_in_model(self):
        policy = self.model['policy']
        self.assertFalse(policy['environment_values_recorded'])
        self.assertFalse(policy['environment_mutated'])
        self.assertEqual(policy['new_persistent_roots'], [])
        self.assertFalse(policy['legacy_ANSI_decode'])
        self.assertEqual(policy['maximum_UTF16_units'], 65535)
        self.assertTrue(policy['collection_requires_quiescence'])

    def test_bounded_source_policy_cannot_be_silently_widened(self):
        for key, value in (('legacy_ANSI_decode', True), ('maximum_UTF16_units', 65536),
                ('collection_requires_quiescence', False), ('new_persistent_roots', ['root'])):
            model = copy.deepcopy(self.model)
            model['policy'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                A.data_assembly(model)

    def test_standard_native_Frame_whole_source_inverse_including_alias(self):
        source = A.facade_assembly(self.model, F.native_adapter)
        adapter = F.native_adapter(42577, 4616, A.POOL, A.SERVICE, 0)
        self.assertIn(adapter, source.replace(A.EXTERNAL+' LABEL BYTE\n', ''))
        self.assertEqual(source.count(A.EXTERNAL+' LABEL BYTE\n'), 1)
        self.assertEqual(re.findall(r'^PUBLIC (\w+)$', source, re.M),
            ['boom_m42577', 'boom_m42577_native', A.EXTERNAL])
        self.assertIn('boom_m42577_native PROC\n'+A.EXTERNAL+' LABEL BYTE\n lea r8,', source)

    def test_facade_cannot_skip_declaring_Class_or_trace(self):
        for call in ('boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave'):
            def broken(*args):
                return F.native_adapter(*args).replace('call '+call, 'nop')
            with self.subTest(call=call), self.assertRaises(ValueError):
                A.facade_assembly(self.model, broken)

    def test_runtime_envelope_preserves_whole_supplied_kernel(self):
        kernel = A.KERNEL.read_text(encoding='utf8')
        wrapped = A.runtime_assembly(kernel)
        self.assertEqual(wrapped, 'option casemap:none\n'+kernel+'\nEND\n')

    def test_kernel_cannot_add_imports_mutable_globals_or_extra_exports(self):
        kernel = A.KERNEL.read_text(encoding='utf8')
        for suffix in ('EXTERN boom_fake:PROC\n', '.data\nprivate DWORD 0\n',
                'PUBLIC boom_fake\n', ' call boom_fake\n'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                A.runtime_assembly(kernel+suffix)


if __name__ == '__main__':
    unittest.main()
