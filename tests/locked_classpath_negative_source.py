"""Portable locked-input search tests; tiny Class headers are not VM tests."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('locked_negative_test_API', ROOT / 'scripts/locked-classpath-negative-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def header(major=65, marker=1):
    return b'\xca\xfe\xba\xbe\0\0' + major.to_bytes(2, 'big') + bytes([marker])


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'input.jar'
    def jar(self, entries):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(self.path, 'w') as archive:
                for name, data in entries:
                    info = zipfile.ZipInfo(name)
                    # Preserve the raw ZIP spelling instead of letting the
                    # Windows writer normalize a backslash before our reader.
                    info.filename = info.orig_filename = name
                    archive.writestr(info, data)
        return S.archive_index(self.path)

    def test_selects_highest_eligible_release_and_keeps_physical_inventory(self):
        result = self.jar([('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\r\nMulti-Release: tr\r\n ue\r\n\r\n'),
                           ('p/A.class', header(52)), ('META-INF/versions/9/p/A.class', header(53)),
                           ('META-INF/versions/21/p/A.class', header(65, 2)),
                           ('META-INF/versions/25/p/A.class', header(69))])
        self.assertEqual(result['classes']['p/A']['entry'], 'META-INF/versions/21/p/A.class')
        self.assertEqual(result['classes']['p/A']['java_class_major'], 65)
        self.assertEqual(len(result['physical_classes']['p/A.class']), 4)
        self.assertFalse(result['physical_classes']['p/A.class'][-1]['eligible'])

    def test_disabled_multirelease_does_not_admit_versioned_class(self):
        result = self.jar([('p/A.class', header()), ('META-INF/versions/21/p/Missing.class', header())])
        self.assertNotIn('p/Missing', result['classes'])
        self.assertEqual(len(result['physical_classes']['p/Missing.class']), 1)

    def test_module_descriptor_and_meta_inf_are_not_ordinary_application_classes(self):
        result = self.jar([('module-info.class', header()), ('META-INF/Other.class', header()), ('p/A.class', header())])
        self.assertEqual(set(result['classes']), {'p/A'})

    def test_manifest_additional_classpath_is_not_silently_ignored(self):
        with self.assertRaises(ValueError):
            self.jar([('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\nClass-Path: extra.jar\n\n')])

    def test_duplicate_entries_and_noncanonical_paths_fail(self):
        for entries in [[('p/A.class', header()), ('p/A.class', header())],
                        [('../p/A.class', header())], [('p\\A.class', header())], [('/p/A.class', header())]]:
            with self.assertRaises(ValueError): self.jar(entries)

    def test_noncanonical_release_alias_requires_a_separate_rule(self):
        with self.assertRaises(ValueError):
            self.jar([('META-INF/MANIFEST.MF', b'Multi-Release: true\n\n'), ('META-INF/versions/021/p/A.class', header())])

    def test_effective_invalid_class_and_future_version_fail(self):
        for blob in [b'not a class', header(69), b'\xca\xfe\xba\xbe\xff\xff\0A']:
            with self.assertRaises(ValueError): self.jar([('p/A.class', blob)])

    def test_exact_case_and_cross_jar_precedence_remain_visible(self):
        index = self.jar([('p/A.class', header())])
        archives = [dict(source_id='first', index=index), dict(source_id='second', index=index)]
        rows = S.search_result(['p/A', 'p/a'], archives, {'java.base': ['module-info.class']})
        self.assertEqual([r['source_id'] for r in rows[0]['archive_hits']], ['first', 'second'])
        self.assertFalse(rows[0]['absent_from_all_locked_original_search_inputs'])
        self.assertTrue(rows[1]['absent_from_all_locked_original_search_inputs'])


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.text = 'jimage: original/modules\n\nModule: java.base\n    java/lang/Object.class\n    module-info.class\n\nModule: jdk.test\n    module-info.class\n    p/B.class\n'
        self.modules = {'java.base', 'jdk.test'}
    def parse(self, text=None): return S.jimage_index(self.text if text is None else text, 'original/modules', self.modules)

    def test_complete_image_inventory_finds_system_and_unresolved_module_types(self):
        image = self.parse()
        rows = S.search_result(['java/lang/Object', 'p/B', 'p/Missing'], [], image)
        self.assertEqual(rows[0]['all_runtime_module_hits'], ['java.base'])
        self.assertEqual(rows[1]['all_runtime_module_hits'], ['jdk.test'])
        self.assertTrue(rows[2]['absent_from_all_locked_original_search_inputs'])

    def test_wrong_image_or_missing_module_is_rejected(self):
        with self.assertRaises(ValueError): self.parse(self.text.replace('original/modules', 'other/modules'))
        with self.assertRaises(ValueError): self.parse(self.text.split('Module: jdk.test')[0])

    def test_duplicate_module_or_resource_is_rejected(self):
        with self.assertRaises(ValueError): self.parse(self.text + '\nModule: java.base\n    module-info.class\n')
        with self.assertRaises(ValueError): self.parse(self.text + '    p/B.class\n')

    def test_malformed_truncated_or_unsafe_resource_is_rejected(self):
        for text in [self.text.replace('    p/B.class', 'p/B.class'),
                     self.text.replace('    module-info.class', '', 1),
                     self.text.replace('    p/B.class', '    ../p/B.class')]:
            with self.assertRaises(ValueError): self.parse(text)

    def test_invalid_and_duplicate_requests_fail(self):
        for names in [[], ['p/A', 'p/A'], ['p.A'], ['p//A'], ['/p/A'], ['p/A;'], ['[Lp/A;']]:
            with self.assertRaises(ValueError): S.search_result(names, [], self.parse())


class LockIdentityTests(unittest.TestCase):
    def setUp(self):
        self.lock = dict(schema=1, tool_version='0.1.0', game_version='1.21.1', side='server',
                         target=dict(os='windows', arch='x86_64', os_version=None),
                         java=dict(major=21, version='21', runtime_files=[dict(path='jdk/modules', digest=dict(size=1, sha1='1', sha256='2'))]),
                         files=[dict(id='b', role='library', path='b.jar', digest=dict(size=2, sha1='3', sha256='4')),
                                dict(id='a', role='game', path='a.jar', digest=dict(size=3, sha1='5', sha256='6'))],
                         classpath=['a', 'b'], main_class='p.Main')

    def test_identity_excludes_paths_and_file_order_but_keeps_classpath_order(self):
        base = S.lock_identity(self.lock)
        other = copy.deepcopy(self.lock)
        other['files'].reverse(); other['files'][0]['path'] = 'moved.jar'
        other['java']['runtime_files'][0]['path'] = 'moved/modules'
        self.assertEqual(base, S.lock_identity(other))
        other['classpath'].reverse()
        self.assertNotEqual(base, S.lock_identity(other))

    def test_content_runtime_target_and_main_are_part_of_the_identity(self):
        base = S.lock_identity(self.lock)
        for change in [lambda x: x['java'].update(version='22'), lambda x: x['target'].update(arch='arm64'),
                       lambda x: x['files'][0]['digest'].update(sha256='changed'), lambda x: x.update(main_class='p.Other')]:
            other = copy.deepcopy(self.lock); change(other)
            self.assertNotEqual(base, S.lock_identity(other))

    def test_invalid_identity_is_rejected_before_any_input_read(self):
        self.lock['fingerprint'] = '0' * 64
        with patch.object(S, 'checked', side_effect=AssertionError('unexpected input read')):
            with self.assertRaises(ValueError): S.verify_lock(self.lock)

    def test_catalog_identity_preserves_typed_struct_order_and_excludes_paths(self):
        fd = dict(size=1, sha1='a', sha256='b')
        origin = dict(loader='bootstrap', binary_name='p.A', source_id='jdk:java.base', jar_entry='java.base/p/A.class',
                      java_class_major=65, sha256='c')
        catalog = dict(schema=1, mode='resolved_system_classes', input_fingerprint='f',
                       image=dict(path='modules', digest=fd), extractor=dict(path='jimage', digest=fd),
                       module_snapshot=dict(path='snapshot', digest=fd), module_snapshot_fingerprint='s',
                       packages={'p': dict(module='java.base', loader='bootstrap')}, classes={'p.A': origin})
        before = S.catalog_identity(catalog)
        moved = copy.deepcopy(catalog)
        moved['image']['path'] = 'elsewhere/modules'
        self.assertEqual(before, S.catalog_identity(moved))
        moved['classes']['p.A']['loader'] = 'platform'
        self.assertNotEqual(before, S.catalog_identity(moved))
        moved['classes']['p.A']['generated'] = {'not': 'original'}
        with self.assertRaises(ValueError): S.catalog_identity(moved)


if __name__ == '__main__': unittest.main()
