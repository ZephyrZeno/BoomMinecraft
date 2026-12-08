"""Source-selected sparse receiver IDs with inherited and interface methods."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
API=load('named_dispatch_test_API',ROOT/'scripts/named-generated-dispatch-source.py')
F=load('named_dispatch_raw_fixture',ROOT/'tests/named_generated_class_namespace_source.py')
V=load('named_dispatch_interface_fixture',ROOT/'tests/generated_virtual_dispatch_source.py')
R=load('named_dispatch_edit',ROOT/'scripts/normal-lambda-runtime-append-source.py')


class NamedDispatchTests(unittest.TestCase):
    def setUp(self):
        F.NamedNamespaceTests.setUp(self)
        for cid,methods in [(0,[('run',1)]),(2,[('run',0x401)])]:
            ref=self.args[5][cid]['class_file'];old=F.API.I.Source(Path(ref['path']).read_bytes())
            blob=V.class_bytes(old.name,old.parent,old.access,methods)
            Path(ref['path']).write_bytes(blob);ref['digest']=dict(size=len(blob),sha256=F.hashlib.sha256(blob).hexdigest())
            self.args[7][cid]['origin']['sha256']=ref['digest']['sha256']
        next_uid=0
        for cid,cls in enumerate(self.args[7]):
            raw=F.API.I.Source(Path(self.args[5][cid]['class_file']['path']).read_bytes())
            cls.update(access=raw.access,superclass=raw.parent,interfaces=raw.interfaces,method_ids=list(range(next_uid,next_uid+len(raw.methods))))
            next_uid+=len(raw.methods)
        self.ns=F.NamedNamespaceTests.reserve(self);self.record=self.ns['named_additions'][0]
        self.model,self.facts=API.receiver_model(self.record,self.args[7],self.args[5])
    def edit(self,text):
        path=Path(self.temp.name)/'tables.asm';path.write_text(text,encoding='utf8',newline='\n')
        return R.Edit(dict(role='dispatch',assembly=R.artifact(path),object=R.artifact(path)))
    def source(self):
        return '''option casemap:none
.const
boom_batch_vtable0 DWORD 056445350h,1,1,0
 QWORD OFFSET boom_batch_vrows0,OFFSET boom_m0
 DWORD 0,0
boom_batch_vrows0 LABEL BYTE
 DWORD 1,0
 QWORD OFFSET boom_m0
boom_batch_vtable1 DWORD 056445350h,1,0,0
 QWORD OFFSET boom_batch_vrows1,0
 DWORD 13,0
boom_batch_vrows1 LABEL BYTE
END
'''
    def tables(self):return [dict(id=0,resolved_method=0,interface=False),dict(id=1,resolved_method=1,interface=True)]

    def test_actual_sparse_ids_and_original_selector_are_retained(self):
        self.assertEqual(set(self.model.classes),{0,1,2,4})
        self.assertEqual(self.model.select(4,0,False),(12,0))
        self.assertEqual(self.model.select(4,1,True),(12,0))
        self.assertTrue(self.facts['actual_runtime_IDs_preserved'])

    def test_existing_rows_and_array_fallback_remain_exact(self):
        edit=self.edit(self.source());facts=API.append_receiver(edit,self.record,self.tables(),self.model)
        self.assertEqual([f['target']for f in facts],[12,12])
        self.assertIn(' DWORD 1,0\n QWORD OFFSET boom_m0\n DWORD 4,0\n QWORD OFFSET boom_m12',edit.text)
        self.assertIn('QWORD OFFSET boom_batch_vrows0,OFFSET boom_m0',edit.text)
        self.assertTrue(edit.plan()['exact_complete_source_inverse'])

    def test_missing_ancestry_source_and_changed_class_bytes_rejected(self):
        with self.assertRaises(ValueError):API.receiver_model(self.record,self.args[7],self.args[5][1:])
        path=Path(self.args[5][0]['class_file']['path']);path.write_bytes(path.read_bytes()+b'\0')
        with self.assertRaises(ValueError):API.receiver_model(self.record,self.args[7],self.args[5])

    def test_unknown_recipe_and_existing_receiver_cannot_be_silently_skipped(self):
        with self.assertRaises(ValueError):API.append_receiver(self.edit(self.source()),self.record,self.tables()[:1],self.model)
        changed=self.source().replace(' DWORD 1,0\n QWORD OFFSET boom_m0',' DWORD 4,0\n QWORD OFFSET boom_m0')
        with self.assertRaises(ValueError):API.append_receiver(self.edit(changed),self.record,self.tables(),self.model)

    def test_application_receiver_resolves_original_bootstrap_and_application_ancestry(self):
        self.record['class_mirror']['loader']=2;self.record['type']['defining_loader']='application'
        self.args[7][2]['origin']['loader']='application'
        model,facts=API.receiver_model(self.record,self.args[7],self.args[5])
        self.assertEqual(model.classes[4]['origin']['loader'],'application')
        self.assertEqual(model.select(4,1,True),(12,0))

    def test_dispatch_rejects_receiver_loader_substitution(self):
        self.record['class_mirror']['loader']=2
        with self.assertRaises(ValueError):API.receiver_model(self.record,self.args[7],self.args[5])


if __name__=='__main__':unittest.main()
