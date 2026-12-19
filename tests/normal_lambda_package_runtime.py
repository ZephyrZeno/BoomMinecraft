"""Exercise shared package-visible factories and their complete virtual receiver tables."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from generated_virtual_dispatch_source import class_bytes
from normal_lambda_package_instance_source import API, FixtureSources, ROOT, load


R = load('package_runtime_test', ROOT / 'scripts/normal-lambda-package-runtime.py')


class SharedPackageRuntime(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='package-runtime-test-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        src = self.src = FixtureSources(root, host_name='fixture/Base', shared=True)
        with zipfile.ZipFile(src.archive_paths['fixture']) as archive:
            blobs = {cls['id']: archive.read(cls['origin']['jar_entry']) for cls in src.classes}
        # Supply a root with no superclass and a second implementation in the same package.
        blobs[0] = class_bytes('java/lang/Object', '', 0x21, [('<init>', 1)])
        child = deepcopy(src.host)
        child.update(id=len(src.classes), name='fixture/Child')
        child['origin']['jar_entry'] = 'fixture/Child.class'
        src.classes.append(child)
        src.names[child['name']] = child
        blobs[child['id']] = class_bytes(child['name'], src.host['name'], 0x21, [('clear', 1)])
        self.blobs = blobs
        layouts, methods, functions = [], {}, {}
        for cls in src.classes:
            cid = cls['id']
            raw = API.I.Source(blobs[cid])
            src.parsed[cid] = raw
            digest = sha256(blobs[cid]).hexdigest()
            cls['origin']['sha256'] = digest
            cls.update(superclass=raw.parent, interfaces=raw.interfaces, fields=[],
                       method_ids=list(range(len(methods), len(methods) + len(raw.methods))))
            layouts.append(dict(class_id=cid, candidate=None if cls['access'] & 0x200 else {}))
            for uid, member in zip(cls['method_ids'], raw.methods):
                code = raw.code(member)
                methods[str(uid)] = dict(class_id=cid, name=member['name'], descriptor=member['descriptor'],
                                         source_sha256=digest,
                                         code_sha256=sha256(code['bytes']).hexdigest() if code else None)
                if code:
                    functions[f'boom_m{uid}_body'] = 'a' * 64
                    if member['name'] != '<clinit>':
                        functions[f'boom_m{uid}'] = 'b' * 64
        path = root / 'layouts.jsonl'
        path.write_text(''.join(json.dumps(row) + '\n' for row in layouts), encoding='utf8')
        src.summary['layouts'] = API.artifact(path)
        self.plan = R.site(src, src.host, src.constant)
        self.target, self.caller, self.initializer = src.host['method_ids']
        self.child = child
        self.override, = child['method_ids']
        state = dict(class_id=src.host['id'], diagnostic=None, source_sha256=src.host['origin']['sha256'],
                     initializer=dict(method=self.initializer, assembly_emitted=True,
                                      code_sha256=methods[str(self.initializer)]['code_sha256']))
        self.selection = dict(selected_methods=methods, selected_classes=[state],
                              selected_function_sha256=functions, dispatch_rows_pruned=False)
        self.symbols = set(functions)

    def dispatch(self):
        return R.dispatch(self.src, self.plan, self.selection, self.symbols, lambda cls: self.blobs[cls['id']])

    def callers(self):
        return R.selected_callers(self.src, self.plan, self.selection)

    def test_initializer_and_normal_call_share_one_factory(self):
        callers = self.callers()
        self.assertEqual([c['source_instruction']['method'] for c in callers], [self.caller, self.initializer])
        self.assertTrue(callers[1]['normal_entry_not_required'])
        self.assertIsNone(callers[1]['entry_SHA256'])
        self.assertEqual(R.F.generated_class(self.plan), API.generated_class(self.plan))

    def test_initializer_requires_matching_selected_state(self):
        self.selection['selected_classes'][0]['initializer']['method'] = self.caller
        self.assertRaises(ValueError, self.callers)

    def test_regular_caller_requires_selected_entry(self):
        del self.selection['selected_function_sha256'][f'boom_m{self.caller}']
        self.assertRaises(ValueError, self.callers)

    def test_complete_virtual_table_includes_override(self):
        result = self.dispatch()
        table = result['table']
        self.assertEqual([(row['receiver'], row['target']) for row in table['rows']],
                         [(self.src.host['id'], self.target), (self.child['id'], self.override)])
        self.assertEqual(table['receiver_constraint'], self.src.host['id'])
        self.assertFalse(result['receiver_pruning'])
        self.assertIn('jmp boom_batch_virtual_invoke', result['assembly'])
        self.assertIn(f'QWORD OFFSET boom_m{self.override}', result['assembly'])
        self.assertNotIn(f'call boom_m{self.target}', result['assembly'])

    def test_missing_override_cannot_fall_back_to_base(self):
        self.symbols.remove(f'boom_m{self.override}')
        self.assertRaises(ValueError, self.dispatch)

    def test_receiver_domain_must_be_complete(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.dispatch)

    def test_changed_subclass_bytes(self):
        self.blobs[self.child['id']] += b'\0'
        self.assertRaises(ValueError, self.dispatch)

    def test_missing_selected_override_body(self):
        del self.selection['selected_function_sha256'][f'boom_m{self.override}_body']
        self.assertRaises(ValueError, self.dispatch)

    def test_dispatch_symbol_collision(self):
        self.symbols.add(self.dispatch()['names']['label'])
        self.assertRaises(ValueError, self.dispatch)

    def test_no_direct_or_special_invocation(self):
        for key, value in [('opcode', 183), ('direct_declared_Java_body_required', True),
                           ('declaring_owner_initialization_requested', True), ('receiver_source', 'capture0')]:
            with self.subTest(key=key):
                plan = deepcopy(self.plan)
                plan['invocation'][key] = value
                self.assertFalse(R.domain(plan))
                self.assertRaises(ValueError, R._runtime, plan)

    def test_private_or_static_target_cannot_use_package_rule(self):
        for access in (1, 2, 8, 0x100, 0x400):
            with self.subTest(access=access):
                plan = deepcopy(self.plan)
                plan['implementation_member']['access'] = access
                self.assertFalse(R.domain(plan))

    def test_recheck_provenance_before_dispatch(self):
        self.plan['source_instructions'].pop()
        self.assertRaises(ValueError, self.dispatch)

    def test_invalid_constant_is_rejected(self):
        for cp in (False, 0, -1, 1, 65536):
            with self.subTest(cp=cp):
                self.assertRaises(ValueError, R.site, self.src, self.src.host, cp)


if __name__ == '__main__':
    unittest.main()
