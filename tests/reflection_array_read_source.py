"""Reject source/native-frame mismatches without executing Java."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reflection_read_source',ROOT/'scripts/reflection-array-read-source.py')
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(owner=API.OWNER,name=name,descriptor=descriptor,operation=i,
            class_id=5203,method=50312+i,symbol='boom_m'+str(50312+i),access=0x109,code_sha256=None)
            for i,(name,descriptor)in enumerate(API.SIGNATURES)]

    def test_frames_keep_distinct_normal_entries_and_pending_guard(self):
        text=API.normal_frames(list(reversed(self.rows)))
        for row in self.rows:
            symbol=row['symbol']
            self.assertIn(f'PUBLIC {symbol}\nPUBLIC {symbol}_native\n',text)
            self.assertIn(f'cmp QWORD PTR [rcx+16],0\n jne {symbol}_zero',text)
            self.assertIn(f'mov r9d,{row["operation"]}\n jmp {API.SERVICE}',text)
            self.assertNotIn('cmp QWORD PTR [rcx+24]',text)
        self.assertEqual(text.count('call boom_trace_enter'),2)
        self.assertEqual(text.count('call boom_trace_leave'),2)

    def test_declaration_mutations_are_rejected(self):
        for key,value in [('owner','other/Array'),('name','set'),('descriptor','()I'),
                          ('access',0x10a),('code_sha256','0'*64),('symbol','boom_foreign'),('operation',2)]:
            rows=copy.deepcopy(self.rows);rows[0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):API.normal_frames(rows)

    def test_distinct_uids_and_same_declaring_class_required(self):
        for key,value in [('method',self.rows[0]['method']),('class_id',5204)]:
            rows=copy.deepcopy(self.rows);rows[1][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):API.normal_frames(rows)

    def test_both_native_declarations_required(self):
        for rows in [[],self.rows[:1],self.rows+[copy.deepcopy(self.rows[1])]]:
            with self.assertRaises(ValueError):API.normal_frames(rows)

    def test_boxing_table_requires_exact_original_primitive_order_and_java_code(self):
        boxes=[dict(kind=i,owner='java/lang/'+name,name='valueOf',descriptor='('+primitive+')Ljava/lang/'+name+';',
            method=100+i,symbol='boom_m'+str(100+i),access=9,Code_sha256='a'*64)
            for i,(name,primitive)in enumerate(API.BOXES)]
        text=API.boxing_pool(list(reversed(boxes)))
        self.assertLess(text.index(' QWORD OFFSET boom_m102'),text.index(' QWORD OFFSET boom_m103'))
        for key,value in [('owner','java/lang/Short'),('access',0x109),('Code_sha256',None),('descriptor','(S)Ljava/lang/Character;')]:
            changed=copy.deepcopy(boxes);changed[2][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):API.boxing_pool(changed)


if __name__=='__main__':unittest.main()
