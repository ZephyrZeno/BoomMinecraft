"""Portable Class, original-entry and Context32 checks for a boxed long SAM."""
import copy
import importlib.util
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'long_supplier_test', ROOT / 'scripts/normal-lambda-long-supplier-projection.py')
PROJECTION = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PROJECTION)
A = PROJECTION.A
F, C, R = A.F, A.C, A.R
SHA = 'a' * 64


def contract():
    impl = dict(owner='p/Host', name='compute', descriptor='()J')
    ordinary = dict(CallerSensitive=False, signature_polymorphic=False)
    return dict(rule=F.RULE, host=dict(name='p/Host', class_id=3), constant=7,
                generated_name='p/Host$$BoomNormalLambda$7', interface=dict(name=F.SUPPLIER),
                implementation=dict(impl, reference_kind=6, interface=False),
                implementation_member=dict(impl, method=14, class_id=3, class_sha256=SHA, access=10, code_sha256=SHA),
                boxing_member=dict(class_id=4, owner=F.LONG, loader='bootstrap', source_id='jdk:java.base',
                                   name='valueOf', descriptor=F.VALUE_OF, method=15,
                                   access=9, code_sha256=SHA, class_sha256=SHA),
                sam_name='get', sam_descriptor='()Ljava/lang/Object;', factory_descriptor='()Ljava/util/function/Supplier;',
                sam_result='Ljava/lang/Object;', instantiated_result='Ljava/lang/Long;', implementation_result='J',
                instantiated_descriptor='()Ljava/lang/Long;', captures=[], sam_arguments=[],
                instantiated_arguments=[], implementation_arguments=[], ordinary_target=ordinary,
                ordinary_boxing_target=dict(ordinary), access_proof='same_original_lookup_host')


def selection(member):
    uid = str(member['method'])
    selected = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                    source_sha256=member['class_sha256'], code_sha256=member['code_sha256'])
    return dict(selected_classes=[dict(class_id=3, name='p/Host', diagnostic=None, source_sha256=SHA),
                                  dict(class_id=4, name=F.LONG, diagnostic=None, source_sha256=SHA)],
                selected_methods={uid: selected},
                selected_function_sha256={'boom_m' + uid: SHA, 'boom_m' + uid + '_body': SHA})


class BoxedLongTests(unittest.TestCase):
    def test_derive_original_site_from_diagnostic_and_instruction(self):
        caller = dict(contract()['implementation_member'], method=12, name='<clinit>', descriptor='()V', access=8)
        s = selection(caller)
        s['unprovided_diagnostic_symbols'] = ['boom_batch_call_3_7_186']
        original = dict(ClassID=3, UID=12, name='<clinit>', descriptor='()V', origin=dict(sha256=SHA),
                        Code_SHA256=SHA, already_selected_Code=True)
        op = dict(pc=8, opcode=186, wide_opcode=None, operand=dict(Constant=7), next=13)
        diagnostic = dict(canonical_symbol='boom_batch_call_3_7_186', row=5, DWORDs=[5, 3, 3, 12, 7, 186])
        stop = dict(verified=True, next_is_original_Java_Code_gap=False, diagnostic=diagnostic,
                    caller=dict(original=original, operation=op))
        self.assertEqual(PROJECTION.coordinates(stop, s), (3, 7))
        for part, key, bad in ((op, 'opcode', 184), (op, 'next', 12), (op, 'operand', dict(Constant=8)),
                               (original, 'UID', 13), (original, 'Code_SHA256', 'c' * 64),
                               (diagnostic, 'canonical_symbol', 'boom_batch_call_3_8_186'),
                               (diagnostic, 'row', 6), (s, 'unprovided_diagnostic_symbols', [])):
            old = part[key]
            part[key] = bad
            with self.assertRaises(ValueError):
                PROJECTION.coordinates(stop, s)
            part[key] = old

    def test_original_profile_is_unchanged(self):
        p = contract()
        self.assertTrue(R.domain(p))
        self.assertFalse(F.M.domain(p))
        self.assertIsNot(R.STATIC, F.M.STATIC)
        self.assertEqual(F.capture_layout(p), dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[]))
        for inverse in (F.SITE_INVERSE, F.WRITER_INVERSE, F.READER_INVERSE, A.TEMPLATE_INVERSE):
            self.assertTrue(inverse['whole_original_function_inverse'])

    def test_reject_other_types_or_arity(self):
        for key, value in (('implementation_result', 'D'), ('captures', ['J']), ('sam_arguments', ['I']),
                           ('instantiated_result', 'Ljava/lang/Number;'), ('source_instructions', []),
                           ('rule', 'unknown'), ('sam_name', 'call'), ('sam_result', 'J'),
                           ('factory_descriptor', '()Lp/Other;')):
            with self.subTest(key=key):
                p = dict(contract(), **{key: value})
                self.assertFalse(R.domain(p))

    def test_reject_other_handles_and_boxers(self):
        for owner, key, value in (
                ('implementation', 'reference_kind', 5), ('implementation', 'interface', True),
                ('implementation_member', 'class_id', 4), ('implementation_member', 'access', 0x10a),
                ('boxing_member', 'access', 10), ('boxing_member', 'loader', 'application'),
                ('boxing_member', 'descriptor', '(I)Ljava/lang/Long;'), ('boxing_member', 'name', 'decode'),
                ('boxing_member', 'source_id', 'jdk:other'), ('boxing_member', 'code_sha256', None),
                ('ordinary_target', 'CallerSensitive', True), ('ordinary_boxing_target', 'signature_polymorphic', True)):
            with self.subTest(owner=owner, key=key):
                p = contract()
                p[owner][key] = value
                self.assertFalse(F.boxed_domain(p))
                with self.assertRaises(ValueError):
                    F.generated_class(p)

    def test_exact_two_methodrefs_and_64_bit_transfer(self):
        p = contract()
        blob = F.generated_class(p)
        proof = F.semantics(blob, p)
        self.assertEqual([proof[k] for k in ('target_PC', 'boxing_PC', 'return_PC')], [0, 3, 6])
        raw = C.I.Source(blob)
        self.assertEqual([m['name'] for m in raw.methods], ['<init>', '$capture', 'get'])
        self.assertEqual(F.V.steps(raw, raw.methods[2]), [
            (184, 'p/Host', 'compute', '()J', False, None),
            (184, 'java/lang/Long', 'valueOf', '(J)Ljava/lang/Long;', False, None), (176,)])
        text = A.boxing_call(p, dict(id=42), 3)
        self.assertTrue(text.startswith(' mov QWORD PTR [rsp+64],rax\n'))
        self.assertIn(' lea rcx,boom_class4\n', text)
        self.assertIn(' lea rdx,[rsp+64]\n call boom_m15\n', text)
        with self.assertRaises(ValueError):
            A.boxing_call(p, dict(id=42), 0)

    def test_independent_reader_rejects_altered_calls_frame_and_return(self):
        p = contract()
        blob = F.generated_class(p)
        raw = C.I.Source(blob)
        code = raw.code(raw.methods[2])['bytes']
        start = blob.index(code)
        for changed in (blob.replace(b'valueOf', b'valueOx'),
                        blob.replace(b'(J)Ljava/lang/Long;', b'(I)Ljava/lang/Long;'),
                        blob.replace(code, code[:3] * 2 + code[6:]),
                        blob.replace(code, code[:3] + b'\xc0' + code[4:]),
                        blob.replace(code, code[:6] + b'\xad'),
                        blob[:start-8] + b'\0\1' + blob[start-6:]):
            self.assertNotEqual(changed, blob)
            with self.assertRaises((ValueError, AssertionError, TypeError, RuntimeError)):
                F.semantics(changed, p)

    def test_loader_must_resolve_original_long(self):
        cls = dict(name=F.LONG, access=1, origin=dict(loader='bootstrap', source_id='jdk:java.base'))
        host = dict(origin=dict(loader='app'))
        original = types.SimpleNamespace(lookup=lambda loader, name: cls)
        self.assertIs(F.original_base(original, host, F.LONG), cls)
        shadow = types.SimpleNamespace(lookup=lambda loader, name: cls if loader == 'bootstrap' else dict(cls, id=8))
        with self.assertRaises(ValueError):
            F.original_base(shadow, host, F.LONG)
        cls['origin']['generated'] = True
        with self.assertRaises(ValueError):
            F.original_base(original, host, F.LONG)

    def test_selection_and_machine_symbols_both_required(self):
        p = contract()
        s = selection(p['boxing_member'])
        symbols = {'boom_m14', 'boom_m14_body', 'boom_m15', 'boom_m15_body'}
        self.assertEqual(A.selected_box(p, s, symbols)['original_member'], p['boxing_member'])
        for missing in symbols:
            with self.assertRaises(ValueError):
                A.selected_box(p, s, symbols - {missing})
        for key, value in (('diagnostic', 'failed'), ('name', 'p/Fake'), ('source_sha256', 'b' * 64)):
            bad = copy.deepcopy(s)
            bad['selected_classes'][1][key] = value
            with self.assertRaises(ValueError):
                A.selected_box(p, bad, symbols)
        del s['selected_function_sha256']['boom_m15_body']
        with self.assertRaises(ValueError):
            A.selected_box(p, s, symbols)

    def test_class_initializer_requires_its_own_entry_and_exact_body(self):
        member = dict(contract()['implementation_member'], method=12, name='<clinit>', descriptor='()V', access=8)
        s = selection(member)
        init = s['selected_classes'][0]['initializer'] = dict(method=12, code_sha256=SHA, assembly_emitted=True)
        with self.assertRaises(ValueError):
            A.caller_entry(member, s)
        fn = s['selected_function_sha256']
        fn['boom_batch_initialize_3'] = fn.pop('boom_m12')
        proof = A.caller_entry(member, s)
        self.assertEqual((proof['entry'], proof['body']), ('boom_batch_initialize_3', 'boom_m12_body'))
        for key, value in (('assembly_emitted', False), ('method', 13), ('code_sha256', 'b' * 64)):
            bad = copy.deepcopy(s)
            bad['selected_classes'][0]['initializer'] = dict(init, **{key: value})
            with self.assertRaises(ValueError):
                A.caller_entry(member, bad)
        del fn['boom_m12_body']
        with self.assertRaises(ValueError):
            A.caller_entry(member, s)


if __name__ == '__main__':
    unittest.main()
