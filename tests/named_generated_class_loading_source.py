"""Directory ordering, byte identity and pending-admission boundary tests."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('named_loading_test_API',ROOT/'scripts/named-generated-class-loading-source.py')
M=load('named_loading_member_fixture',ROOT/'tests/named_generated_class_members_source.py')
L=load('named_loading_name_API',ROOT/'scripts/class-loader-find-loaded-source.py')


class LoadingSourceTests(unittest.TestCase):
    def setUp(self):
        M.NamedMemberTests.setUp(self)
        self.record=self.namespace['named_additions'][0]
        self.members=M.NamedMemberTests.project(self)
        names=['java/lang/Object','p/Base','p/I']
        rows,units=L.canonical_name_rows([[ord(c)for c in name]for name in names])
        self.tables=dict(type_rows=b''.join(struct.pack('<4I',*row)for row in
            [(0,0,1,0),(1,0,1,0),(2,0,1,0),(0xffffffff,0,4,0)]),
            name_rows=b''.join(struct.pack('<4I',r['offset'],r['length'],r['java_hash'],0)for r in rows),
            name_units=struct.pack('<'+'H'*len(units),*units),G_boot_name_ids=struct.pack('<3I',0,1,2))
        originals=[]
        for row,source in zip(self.args[7],self.args[5]):
            catalogue=copy.deepcopy(row);catalogue['origin']['source_id']='fixture'
            originals.append((catalogue,Path(source['class_file']['path']).read_bytes()))
        records,packed,blob=A.B.project(originals,self.tables['type_rows'],4)
        self.book=dict(Source_only=True,Source_epoch=10,type_capacity=4,row_count=len(records),
            classes=records,coverage=[0,0,0],original_classes_defined=False)
        indices={r['class_id']:i for i,r in enumerate(records)}
        defs=[]
        for item in records:
            cid=item['class_id'];defs.append(dict(class_id=cid,name=item['name'],defining_loader=0,
                original_Class_SHA256=item['original_sha256'],definition_state_initialized=False,
                dependency_first=0,dependency_count=0,dependencies=[],matcher_index=indices[cid]))
        self.definition=dict(Source_epoch=10,type_capacity=4,name_capacity=3,loader_count=3,
            rows=sorted(defs,key=lambda r:r['class_id']),dependencies=[])
        self.inputs=dict(namespace=self.namespace,record=self.record,members=self.members,tables=self.tables,
            definition=self.definition,book=self.book,matcher_rows=packed,matcher_blob=blob,epoch=11)

    def project(self):return A.append_directories(**self.inputs)

    def test_named_append_keeps_state_pending_and_old_bytes_exact(self):
        old=copy.deepcopy(self.inputs);result=self.project();proof=result['proof']
        self.assertEqual(self.inputs,old)
        self.assertEqual((proof['class_id'],proof['name_id'],proof['name_capacity']),(4,3,4))
        self.assertEqual(result['tables']['type_rows'][:64],self.tables['type_rows'])
        self.assertEqual(result['tables']['name_rows'][:48],self.tables['name_rows'])
        self.assertTrue(result['tables']['name_units'].startswith(self.tables['name_units']))
        self.assertTrue(result['matcher_blob'].startswith(self.inputs['matcher_blob']))
        row=result['definition']['rows'][-1]
        self.assertEqual((row['policy'],row['module'],row['dependencies']),(0,65,[1,2]))
        self.assertTrue(row['executable_admission_pending']);self.assertFalse(row['definition_state_initialized'])
        self.assertFalse(proof['Class_defined']);self.assertFalse(proof['loaded_entries_seeded'])
        self.assertEqual(proof['coverage'],[0,0,0])
        self.assertEqual(result['book']['schema'],'source_named_class_bytes_book_v2')
        self.assertEqual(result['tables']['G_boot_name_ids'],self.tables['G_boot_name_ids'])

    def test_equal_canonical_name_in_another_loader_reuses_name_id(self):
        name=self.record['raw_class_name'];data=name.encode('utf-16-le');h=0
        for char in name:h=(31*h+ord(char))&0xffffffff
        self.tables['name_rows']+=struct.pack('<4I',len(self.tables['name_units'])//2,len(data)//2,h,0)
        self.tables['name_units']+=data;self.definition['name_capacity']=4
        result=self.project();self.assertFalse(result['proof']['new_name'])
        self.assertEqual(result['proof']['name_id'],3);self.assertEqual(result['proof']['name_capacity'],4)

    def test_all_old_definition_indices_rejoin_sorted_matcher(self):
        result=self.project();indices={r['class_id']:i for i,r in enumerate(result['book']['classes'])}
        for row in result['definition']['rows']:self.assertEqual(row['matcher_index'],indices[row['class_id']])
        archive=dict(Source_epoch=10,rows=[dict(class_id=r['class_id'],matcher_index=r['matcher_index'],
            byte_offset=99)for r in self.definition['rows']])
        projected=A.reindex_archive(archive,self.definition,result['definition'])
        self.assertEqual(projected['Source_epoch'],11)
        for row in projected['rows']:
            self.assertEqual(row['matcher_index'],indices[row['class_id']]);self.assertEqual(row['byte_offset'],99)

    def test_mutated_old_blob_is_rejected(self):
        blob=self.inputs['matcher_blob'];self.inputs['matcher_blob']=bytes([blob[0]^1])+blob[1:]
        with self.assertRaises(ValueError):self.project()

    def test_changed_old_matcher_tuple_is_rejected(self):
        rows=bytearray(self.inputs['matcher_rows']);struct.pack_into('<I',rows,12,0);self.inputs['matcher_rows']=bytes(rows)
        with self.assertRaises(ValueError):self.project()

    def test_old_definition_join_corruption_is_rejected(self):
        self.definition['rows'][0]['matcher_index']+=1
        with self.assertRaises(ValueError):self.project()

    def test_hidden_flag_or_module_identity_cannot_be_substituted(self):
        self.record['class_mirror']['flags']=2
        with self.assertRaises(ValueError):self.project()
        self.record['class_mirror']['flags']=0;self.members['lookup_module']=0
        with self.assertRaises(ValueError):self.project()

    def test_raw_class_digest_and_direct_dependency_identity_are_required(self):
        self.record['source_sha256']='0'*64
        with self.assertRaises(ValueError):self.project()
        self.record['source_sha256']=self.record['class_file']['digest']['sha256']
        self.record['type']['ancestors'].remove(2)
        with self.assertRaises(ValueError):self.project()

    def test_reusing_epoch_or_forged_class_state_is_rejected(self):
        self.inputs['epoch']=10
        with self.assertRaises(ValueError):self.project()
        self.inputs['epoch']=11;self.definition['rows'][0]['definition_state_initialized']=True
        with self.assertRaises(ValueError):self.project()

    def test_archive_reindex_rejects_stale_reference(self):
        result=self.project();archive=dict(Source_epoch=10,rows=[dict(class_id=0,matcher_index=999)])
        with self.assertRaises(ValueError):A.reindex_archive(archive,self.definition,result['definition'])

    def test_application_class_uses_its_loader_in_every_directory(self):
        self.record['class_mirror']['loader']=2;self.record['type']['defining_loader']='application'
        self.members['lookup_loader']=2;self.members['ClassRows64'][0]['ClassRows64'][2]=2
        result=self.project();cid=self.record['type_id']
        self.assertEqual(result['definition']['rows'][-1]['defining_loader'],2)
        self.assertEqual(next(r for r in result['book']['classes']if r['class_id']==cid)['loader'],2)
        self.assertEqual(struct.unpack_from('<4I',result['tables']['type_rows'],cid*16)[1],2)
        self.assertEqual(result['proof']['new_type_row'][1],2)
        self.assertEqual(result['proof']['definition_policy'],0)

    def test_child_only_hierarchy_type_is_not_visible_to_bootstrap_class(self):
        changed=bytearray(self.tables['type_rows']);struct.pack_into('<I',changed,2*16+4,2)
        self.tables['type_rows']=bytes(changed)
        with self.assertRaises(ValueError):self.project()


if __name__=='__main__':unittest.main()
