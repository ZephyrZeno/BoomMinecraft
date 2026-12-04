"""Exact original Class replay must honor the source epoch's MR-JAR selection."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile
ROOT=Path(__file__).resolve().parents[2]
s=importlib.util.spec_from_file_location('multi_release_original_reader',ROOT/'scripts/original-source-delta.py')
M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


class MultiRelease(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=ROOT/'.boom');self.addCleanup(self.tmp.cleanup)
        self.out=Path(self.tmp.name);self.archive=self.out/'input.jar'
        self.catalog=self.out/'catalog.json'
        self.catalog.write_text(json.dumps(dict(classes={'java.lang.Object':dict(source_id='jdk:java.base',binary_name='java.lang.Object',java_class_major=65)})))
        self.blobs={version:bytes.fromhex('cafebabe00000035')+bytes([version])for version in (0,9,17,21,25)}

    def fixture(self,entry='META-INF/versions/21/example/Worker.class',*,manifest=b'Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n',versions=(0,9,17,21,25),duplicate=False):
        with zipfile.ZipFile(self.archive,'w')as z:
            if manifest is not None:z.writestr('META-INF/MANIFEST.MF',manifest)
            for version in versions:
                name=('META-INF/versions/'+str(version)+'/'if version else'')+'example/Worker.class'
                z.writestr(name,self.blobs[version])
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore');z.writestr(entry,self.blobs[21])
        version=int(entry.split('/')[2])if entry.startswith('META-INF/')else 0
        blob=self.blobs.get(version,self.blobs[0])
        cls=dict(name='example/Worker',origin=dict(source_id='application.jar',jar_entry=entry,java_class_major=53,sha256=hashlib.sha256(blob).hexdigest()))
        summary=dict(frames=dict(original_input_files={'application.jar':M.artifact(self.archive)},original_system_catalog=M.artifact(self.catalog)))
        return summary,cls

    def test_highest_version_at_or_below_locked_feature(self):
        summary,cls=self.fixture();blob,refs=M.original_class(summary,cls)
        self.assertEqual(blob,self.blobs[21]);self.assertEqual(refs,[M.artifact(self.archive),M.artifact(self.catalog)])

    def test_continuation_and_case_are_manifest_semantics(self):
        summary,cls=self.fixture(manifest=b'Manifest-Version: 1.0\nmUlTi-ReLeAsE: tr\n ue\n\n')
        self.assertEqual(M.original_class(summary,cls)[0],self.blobs[21])

    def test_rejects_older_entry_when_newer_eligible_exists(self):
        summary,cls=self.fixture(entry='META-INF/versions/9/example/Worker.class')
        with self.assertRaisesRegex(ValueError,'highest eligible'):M.original_class(summary,cls)

    def test_rejects_base_entry_when_versioned_entry_wins(self):
        summary,cls=self.fixture(entry='example/Worker.class')
        with self.assertRaisesRegex(ValueError,'highest eligible'):M.original_class(summary,cls)

    def test_rejects_newer_than_locked_JDK(self):
        summary,cls=self.fixture(entry='META-INF/versions/25/example/Worker.class')
        with self.assertRaisesRegex(ValueError,'highest eligible'):M.original_class(summary,cls)

    def test_uses_base_without_multi_release_attribute(self):
        summary,cls=self.fixture(entry='example/Worker.class',manifest=b'Manifest-Version: 1.0\n\n')
        self.assertEqual(M.original_class(summary,cls)[0],self.blobs[0])

    def test_rejects_versioned_entry_without_main_attribute(self):
        for manifest in (None,b'Manifest-Version: 1.0\n\n',b'Manifest-Version: 1.0\n\nName: example/Worker.class\nMulti-Release: true\n\n'):
            summary,cls=self.fixture(manifest=manifest)
            with self.subTest(manifest=manifest),self.assertRaisesRegex(ValueError,'main Multi-Release'):M.original_class(summary,cls)

    def test_rejects_ambiguous_duplicate_Class_entry(self):
        summary,cls=self.fixture(duplicate=True)
        with self.assertRaisesRegex(ValueError,'One exact'):M.original_class(summary,cls)

    def test_rejects_duplicate_manifest_attribute(self):
        summary,cls=self.fixture(manifest=b'Manifest-Version: 1.0\nMulti-Release: true\nMulti-Release: false\n\n')
        with self.assertRaisesRegex(ValueError,'Duplicate manifest'):M.original_class(summary,cls)

    def test_rejects_changed_JDK_identity_after_cache_hit(self):
        summary,cls=self.fixture();M.original_class(summary,cls)
        self.catalog.write_text('{}')
        with self.assertRaisesRegex(ValueError,'Changed source artifact'):M.original_class(summary,cls)

    def test_eligible_lower_version_with_no_21_entry(self):
        summary,cls=self.fixture(entry='META-INF/versions/17/example/Worker.class',versions=(0,9,17,25))
        self.assertEqual(M.original_class(summary,cls)[0],self.blobs[17])

    def test_rejects_path_or_binary_name_mismatch(self):
        summary,cls=self.fixture()
        for entry in ('../outside.class','META-INF/versions/21/other/Worker.class','META-INF/versions/021/example/Worker.class'):
            changed=deepcopy(cls);changed['origin']['jar_entry']=entry
            with self.subTest(entry=entry),self.assertRaisesRegex(ValueError,'entry differs'):M.original_class(summary,changed)


if __name__=='__main__':unittest.main()
