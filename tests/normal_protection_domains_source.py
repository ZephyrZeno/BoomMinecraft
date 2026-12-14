"""Source-contract fixtures only: no Java PD objects or runtime authorization."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('normal_protection_domains_contract',
                                             ROOT / 'scripts/normal-protection-domains-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def class_bytes(name):
    def text(value):
        data = value.encode()
        return b'\x01' + struct.pack('>H', len(data)) + data
    return (struct.pack('>IHHH', 0xcafebabe, 0, 65, 5) + text(name) + b'\x07\x00\x01' +
            text('java/lang/Object') + b'\x07\x00\x03' + struct.pack('>HHHHHHH', 33, 2, 4, 0, 0, 0, 0))


class OriginalSelectionTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            'domain_selection', ROOT / 'scripts/normal-protection-domains-assembly.py')
        self.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.api)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'selection.json'

    def test_compact_and_indented_selection_match_in_either_order(self):
        target = dict(class_id=20, name='读取', descriptor='()J', detail={'class_id': 40})
        source = dict(selected_methods={'11': target, '12': {'class_id': 40}},
                      other={'selected_classes': [{'class_id': 40}]},
                      selected_classes=[{'class_id': 20}, {'class_id': 30}])
        for entries in (source, dict(reversed(list(source.items())))):
            for options in [dict(separators=(',', ':')), dict(indent=2), dict(indent=4)]:
                with self.subTest(options=options, order=list(entries)):
                    self.path.write_text(json.dumps(entries, ensure_ascii=False, **options), encoding='utf8')
                    self.assertEqual(self.api.selected_facts(self.path, {11, 99}, {20, 40}),
                                     dict(methods={11: target}, classes={20}))

    def test_invalid_selections_do_not_supply_provider_ids(self):
        for raw in ['{"selected_methods":{}', '{"selected_methods":[],"selected_classes":[]}',
                    '{"selected_methods":{},"selected_classes":[{"class_id":true}]}']:
            self.path.write_text(raw, encoding='utf8')
            with self.assertRaises(ValueError):
                self.api.selected_facts(self.path, {1}, {1})


class ProtectionDomainSourceTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.boom').mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=ROOT / '.boom')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = []
        self.files = []
        for source, names in (('first.jar', ['example/A', 'example/B']), ('second.jar', ['other/C'])):
            path = self.root / source
            with zipfile.ZipFile(path, 'w') as jar:
                for name in names:
                    raw = class_bytes(name)
                    jar.writestr(name + '.class', raw)
                    self.rows.append(self.row(len(self.rows), name, source, raw))
            self.files.append(dict(id=source, role='library', **M.artifact(path)))
        self.lock = dict(schema=1, tool_version='test', game_version='1.21.1', side='server',
                         target=dict(os='windows', arch='x86_64', os_version=None),
                         java=dict(major=21, version='21', runtime_files=[]), files=self.files,
                         classpath=[r['id'] for r in self.files], main_class='example.Main')
        self.plan = dict(schema=1, game_version='1.21.1', side='server', classes=len(self.rows),
                         jdk_fingerprint='test-system', artifacts={})
        self.save()

    def row(self, ident, name, source, raw, loader='vanilla-application'):
        return dict(id=ident, name=name, parse_error=None,
                    origin=dict(loader=loader, binary_name=name.replace('/', '.'), source_id=source,
                                jar_entry=name + '.class', java_class_major=65,
                                sha256=hashlib.sha256(raw).hexdigest()))

    def put(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding='utf8')
        return path

    def save(self):
        self.lock['fingerprint'] = M.lock_identity(self.lock)
        self.lock_file = self.put('lock.json', self.lock)
        classes = self.root / 'classes.jsonl'
        classes.write_text(''.join(json.dumps(c) + '\n' for c in self.rows), encoding='utf8')
        self.plan.update(input_fingerprint=self.lock['fingerprint'], classes=len(self.rows))
        self.plan['artifacts']['classes'] = M.artifact(classes)
        self.plan_file = self.put('plan.json', self.plan)

    def run_plan(self, **kwargs):
        return M.project(self.plan_file, self.lock_file, **kwargs)

    def expansion(self):
        host = self.rows[0]
        raw = class_bytes('example/Generated')
        path = self.root / 'Generated.class'
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        generated = dict(class_id=100, type_id=100, class_file=M.artifact(path),
                         contract=dict(host=dict(class_id=host['id'], name=host['name'], origin=copy.deepcopy(host['origin']))),
                         origin=dict(loader='vanilla-application', binary_name='example.Generated', sha256=digest,
                                     source_id='boom:test-generator',
                                     generated=dict(generator='test-generator', abi=1,
                                                    host_loader='vanilla-application', host_class=host['name'],
                                                    host_source_id=host['origin']['source_id'],
                                                    host_sha256=host['origin']['sha256'])),
                         type=dict(id=100, defining_loader='vanilla-application', source_sha256=digest),
                         class_mirror=dict(type_id=100, loader=2))
        batch = self.put('batch.json', dict(input_fingerprint=self.lock['fingerprint'], class_literals=dict(
            loader_keys=['bootstrap', 'platform', 'vanilla-application'])))
        value = dict(base=dict(source_classes=self.plan['artifacts']['classes'], input_fingerprint=self.lock['fingerprint']),
                     original_ranges=dict(classes=len(self.rows), types=100), generated=[generated])
        value['base']['batch_summary'] = M.artifact(batch)
        return value

    def with_expansion(self, value):
        path = self.put('expansion.json', value)
        proof = self.put('source-proof.json', dict(verified=True, expansion=M.artifact(path)))
        return self.run_plan(expansion_file=path, expansion_verification_file=proof)

    def signed_archive(self):
        path = self.root / 'first.jar'
        with zipfile.ZipFile(path, 'a') as jar:
            jar.writestr('META-INF/TEST.SF', b'synthetic signature metadata')
            jar.writestr('META-INF/TEST.RSA', b'not an actual cryptographic signature')
        self.files[0].update(M.artifact(path))
        self.save()

    def signer_receipt(self, split=False):
        # Synthetic receipts exercise the consumer schema, not signature crypto.
        source = self.root / 'verifier.txt'
        source.write_text('unit-test contract fixture', encoding='utf8')
        signers, ids = {}, []
        for i in range(2 if split else 1):
            der = self.root / ('certificate' + str(i) + '.der')
            der.write_bytes(b'synthetic DER fixture ' + bytes([i]))
            chain = [M.artifact(der)]
            identity = dict(schema='java-CodeSigner-DER-and-timestamp-v1', certificate_path_type='X.509',
                            chain_sha256=[chain[0]['digest']['sha256']], timestamp=None)
            ident = 'codesigner-sha256:' + hashlib.sha256(json.dumps(
                identity, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
            ids.append(ident)
            signers[ident] = dict(certificate_path_type='X.509', certificate_chain=chain,
                                  timestamp=None, identity=identity)
        entries = [dict(name=c['origin']['jar_entry'], size=len(class_bytes(c['name'])),
                        sha256=c['origin']['sha256'], signer_ids=[ids[i if split else 0]])
                   for i, c in enumerate(self.rows[:2])]
        value = dict(schema='offline-JarFile-verified-signers-v1', archive={k:self.files[0][k] for k in ('path', 'digest')},
                     verified_crypto_entry_contents=True, trust_validation_performed=False,
                     signed_status_is_per_entry=True, all_inputs_unchanged_after_verification=True,
                     verifier_source=M.artifact(source), verifier_tools=dict(fixture=M.artifact(source)),
                     inputs=[M.artifact(source)], signers=signers, entries=entries)
        return self.put('signers.json', value)

    def test_original_coverage_and_jar_grouping_without_authorization(self):
        result = self.run_plan()
        self.assertEqual(result['original_application_classes'], 3)
        self.assertEqual(sorted(len(g['original_class_ids']) for g in result['domain_groups']), [1, 2])
        self.assertFalse(result['runtime_admission_complete'])
        self.assertFalse(result['permissions_granted'])
        self.assertTrue(all(not g['default_null_binding_allowed'] for g in result['domain_groups']))

    def test_same_bytes_at_another_codesource_location_are_a_distinct_group(self):
        self.assertEqual(len({g['code_source']['location'] for g in self.run_plan()['domain_groups']}), 2)

    def test_changed_archive_is_rejected(self):
        with (self.root / 'first.jar').open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest changed'):
            self.run_plan()

    def test_changed_original_class_hash_is_rejected(self):
        self.rows[0]['origin']['sha256'] = '0' * 64
        self.save()
        with self.assertRaisesRegex(ValueError, 'Class content changed'):
            self.run_plan()

    def test_missing_locked_source_is_rejected(self):
        self.rows[0]['origin']['source_id'] = 'missing.jar'
        self.save()
        with self.assertRaisesRegex(ValueError, 'locked application classpath'):
            self.run_plan()

    def test_non_jdk_cannot_claim_bootstrap_or_platform_authority(self):
        self.rows[0]['origin']['loader'] = 'platform'
        self.save()
        with self.assertRaisesRegex(ValueError, 'locked application classpath'):
            self.run_plan()

    def test_unknown_loader_rejected(self):
        self.rows[0]['origin']['loader'] = 'custom-loader'
        self.save()
        with self.assertRaisesRegex(ValueError, 'Unknown loader'):
            self.run_plan()

    def test_lock_fingerprint_is_recomputed(self):
        self.lock['main_class'] = 'changed.Main'
        self.put('lock.json', self.lock)
        with self.assertRaisesRegex(ValueError, 'Input lock identity'):
            self.run_plan()

    def test_duplicate_original_ids_rejected(self):
        self.rows[1]['id'] = self.rows[0]['id']
        self.save()
        with self.assertRaisesRegex(ValueError, 'Class count or IDs'):
            self.run_plan()

    def test_generated_inherits_exact_original_host_group(self):
        result = self.with_expansion(self.expansion())
        inherited = result['generated_inheritance'][0]
        group = next(g for g in result['domain_groups'] if g['domain_id'] == inherited['domain_id'])
        self.assertEqual(group['original_class_ids'], [0, 1])
        self.assertEqual(group['generated_class_ids'], [100])

    def test_generated_missing_or_modified_host_rejected(self):
        for field, value in (('class_id', 91), ('name', 'changed/Host')):
            with self.subTest(field=field):
                exp = self.expansion()
                exp['generated'][0]['contract']['host'][field] = value
                with self.assertRaisesRegex(ValueError, 'host is missing or changed'):
                    self.with_expansion(exp)

    def test_generated_mixed_loader_rejected(self):
        exp = self.expansion()
        exp['generated'][0]['type']['defining_loader'] = 'platform'
        with self.assertRaisesRegex(ValueError, 'host source or loader'):
            self.with_expansion(exp)

    def test_generated_mirror_loader_mismatch_rejected(self):
        exp = self.expansion()
        exp['generated'][0]['class_mirror']['loader'] = 0
        with self.assertRaisesRegex(ValueError, 'type/mirror/loader/generator'):
            self.with_expansion(exp)

    def test_generated_file_tamper_rejected(self):
        exp = self.expansion()
        (self.root / 'Generated.class').write_bytes(class_bytes('different/Generated'))
        with self.assertRaisesRegex(ValueError, 'digest changed'):
            self.with_expansion(exp)

    def test_generated_requires_exact_source_proof(self):
        path = self.put('expansion.json', self.expansion())
        proof = self.put('proof.json', dict(verified=True, expansion=dict(path='wrong', digest={})))
        with self.assertRaisesRegex(ValueError, 'expansion proof differs'):
            self.run_plan(expansion_file=path, expansion_verification_file=proof)

    def test_signed_jar_without_receipt_is_pending_never_unsigned(self):
        self.signed_archive()
        result = self.run_plan()
        self.assertEqual(result['pending_signature_groups'], 1)
        pending = next(g for g in result['domain_groups'] if g['status'] == 'signature_verification_required')
        self.assertIsNone(pending['code_source']['signer_ids'])
        self.assertFalse(pending['runtime_domain_bound'])

    def test_per_entry_signers_split_same_jar_without_granting_trust(self):
        self.signed_archive()
        receipt = self.signer_receipt(split=True)
        result = self.run_plan(signature_receipts=[M.artifact(receipt)])
        self.assertEqual(result['pending_signature_groups'], 0)
        self.assertEqual(len(result['domain_groups']), 3)
        self.assertFalse(result['permissions_granted'])

    def test_signed_entry_hash_and_missing_entry_are_rejected(self):
        self.signed_archive()
        for missing in (False, True):
            with self.subTest(missing=missing):
                receipt = self.signer_receipt()
                data = json.loads(receipt.read_bytes())
                if missing:
                    data['entries'].pop(0)
                else:
                    data['entries'][0]['sha256'] = '0' * 64
                self.put('signers.json', data)
                with self.assertRaisesRegex(ValueError, 'Verified signed Class entry'):
                    self.run_plan(signature_receipts=[M.artifact(receipt)])

    def test_changed_der_is_rejected(self):
        self.signed_archive()
        receipt = self.signer_receipt()
        (self.root / 'certificate0.der').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest changed'):
            self.run_plan(signature_receipts=[M.artifact(receipt)])

    def test_signature_receipt_schema_and_crypto_scope_are_required(self):
        self.signed_archive()
        for field, value in (('schema', 'unknown'), ('verified_crypto_entry_contents', False),
                             ('trust_validation_performed', True)):
            with self.subTest(field=field):
                receipt = self.signer_receipt()
                data = json.loads(receipt.read_bytes())
                data[field] = value
                self.put('signers.json', data)
                with self.assertRaisesRegex(ValueError, 'cryptography verification receipt'):
                    self.run_plan(signature_receipts=[M.artifact(receipt)])

    def test_cli_output_boundary_rejected_before_reading_inputs(self):
        args = SimpleNamespace(output=ROOT / 'scripts/domain-plan-must-not-exist.json')
        with self.assertRaisesRegex(ValueError, 'ignored project outputs'):
            M.main(args)

    def test_existing_output_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Fresh output'):
            M.output_target(self.plan_file)

    def test_jdk_module_needs_locked_catalog(self):
        self.rows[0]['origin']['source_id'] = 'jdk:test.module'
        self.rows[0]['origin']['jar_entry'] = 'test.module/example/A.class'
        self.save()
        with self.assertRaisesRegex(ValueError, 'Locked system catalog'):
            self.run_plan()

    def module_fixture(self, loader='vanilla-application', resolved='application'):
        raw = class_bytes(self.rows[0]['name'])
        self.rows[0]['origin'].update(source_id='jdk:test.module', jar_entry='test.module/example/A.class', loader=loader)
        image = self.root / 'jdk/lib/modules'
        image.parent.mkdir(parents=True)
        image.write_bytes(b'locked synthetic module image')
        jmod = self.root / 'jdk/jmods/test.module.jmod'
        jmod.parent.mkdir()
        with zipfile.ZipFile(jmod, 'w') as jar:
            jar.writestr('classes/example/A.class', raw)
        image_ref = M.artifact(image)
        self.lock['java']['runtime_files'] = [image_ref]
        self.save()
        snapshot = self.put('modules.json', dict(input_fingerprint=self.lock['fingerprint'], image=image_ref,
            fingerprint='module-test', modules={'test.module': {}},
            graph=dict(resolved={'test.module': dict(loader=resolved)})))
        return self.put('catalog.json', dict(input_fingerprint=self.lock['fingerprint'], fingerprint='test-system',
            image=image_ref, module_snapshot=M.artifact(snapshot), module_snapshot_fingerprint='module-test',
            classes={self.rows[0]['origin']['binary_name']:self.rows[0]['origin']}))

    def test_runtime_module_retains_loader_and_jrt_codesource(self):
        result = self.run_plan(system_catalog_file=self.module_fixture())
        self.assertEqual(result['original_application_runtime_module_classes'], 1)
        group = next(g for g in result['domain_groups'] if g['code_source']['kind'] == 'runtime_module')
        self.assertEqual(group['code_source']['location'], 'jrt:/test.module')
        self.assertEqual(group['binding_action'], 'materialize_nonnull_domain')

    def test_module_graph_loader_mismatch_is_rejected(self):
        catalog = self.module_fixture(loader='platform', resolved='application')
        with self.assertRaisesRegex(ValueError, 'module loader differs'):
            self.run_plan(system_catalog_file=catalog)

    def test_generated_bootstrap_alias_does_not_become_a_null_bind(self):
        catalog = self.module_fixture(loader='bootstrap', resolved='bootstrap')
        exp = self.expansion()
        g = exp['generated'][0]
        g['origin']['loader'] = g['origin']['generated']['host_loader'] = g['type']['defining_loader'] = 'bootstrap'
        g['class_mirror']['loader'] = 0
        path = self.put('expansion.json', exp)
        proof = self.put('source-proof.json', dict(verified=True, expansion=M.artifact(path)))
        result = self.run_plan(system_catalog_file=catalog, expansion_file=path, expansion_verification_file=proof)
        self.assertEqual(result['generated_bootstrap_inheritance'][0]['class_id'], 100)
        self.assertNotIn(100, [r['class_id'] for r in result['bind_rows']])
        self.assertFalse(result['generated_bootstrap_inheritance_runtime_supported'])
        group = next(g for g in result['domain_groups'] if g['loader'] == 'bootstrap')
        self.assertEqual(group['binding_action'], 'inherit_prebound_host')
        self.assertIsNone(group['domain_index'])


if __name__ == '__main__':
    unittest.main()
