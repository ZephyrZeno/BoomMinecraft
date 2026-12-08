"""Indexed JCLS output equals the original renderer, including aliases."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
R=load('indexed_jcls_original',ROOT/'scripts/normal-lambda-runtime-append-source.py')
API=load('indexed_jcls_API',ROOT/'scripts/jcls-indexed-name-source.py')
class Renderer:
    @staticmethod
    def pool_body(*args):return json.dumps(args,sort_keys=True)+'\n'
    @staticmethod
    def names_body(*args):return json.dumps(args,sort_keys=True)+'\n'


class IndexedNamesTests(unittest.TestCase):
    def compare(self,canonical,generated):
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/'classes.zip'
            with zipfile.ZipFile(path,'w')as archive:
                for name,rows in [('types.jsonl',[dict(type_id=0)]),('names.jsonl',[dict(type_id=0,canonical=0)]),('canonical_names.jsonl',canonical)]:
                    archive.writestr(name,'\n'.join(json.dumps(row)for row in rows)+'\n')
            summary=dict(class_literals=dict(index=R.artifact(path),source_shape={},loader_keys=['bootstrap'],modules=[],reverse_slots=0),string_literals=dict(source_layout={}))
            manifest=dict(generated=[dict(type_id=i+1,class_mirror=dict(type_id=i+1),runtime_class_name=name)for i,name in enumerate(generated)],appended_ranges=dict(types=[1,len(generated)+1]))
            indexed,inverse=API.project(R.jcls_body)
            self.assertEqual(indexed(summary,manifest,Renderer),R.jcls_body(summary,manifest,Renderer))
            self.assertTrue(inverse)
    def test_existing_and_repeated_generated_names_keep_same_canonical_ids(self):
        self.compare([dict(id=0,utf16=list(map(ord,'p.A')),java_hash=0,literal=None)],['p.A','p.B','p.B','p.C'])
    def test_duplicate_input_names_keep_first_original_identity(self):
        self.compare([dict(id=i,utf16=list(map(ord,'p.A')),java_hash=0,literal=None)for i in range(2)],['p.A','p.B'])
    def test_unicode_names_and_empty_append_are_unchanged(self):
        self.compare([dict(id=0,utf16=[65],java_hash=65,literal=None)],['包.类','q.$Proxy0'])
        self.compare([dict(id=0,utf16=[65],java_hash=65,literal=None)],[])


if __name__=='__main__':unittest.main()
