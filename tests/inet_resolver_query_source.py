"""Source/metadata guard tests; no native or game execution."""
from pathlib import Path
import copy
import importlib.util
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('resolver_query_source_tests',ROOT/'scripts/inet-resolver-query-source.py')
F=importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class ResolverQuerySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.records={}
        for i,name in enumerate([F.POLICY]+[owner for owner,_ in F.DECLARATIONS],1):
            host=dict(id=i,name=name,method_ids=[] if i==1 else [i*100],origin=dict(loader='bootstrap',source_id='jdk:java.base',java_class_major=65,sha256='a'*64))
            fields=[dict(name=flag,descriptor='I',access=0x19,constant_value=j+1)for j,flag in enumerate(F.FLAGS)]if i==1 else []
            methods=[]if i==1 else [dict(name='lookupAllHostAddr',descriptor=F.DECLARATIONS[i-2][1],access=0x102)]
            raw=SimpleNamespace(name=name,fields=fields,methods=methods,cp=[None]+[(3,(1<<j).to_bytes(4,'big'))for j in range(4)],code=lambda method:None)
            self.records[name]=(host,raw)
        self.references={}
        for name,digest in F.REFERENCES.items():
            path=Path(self.temp.name)/name;path.write_text('controlled reference placeholder')
            self.references[name]=dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))

    def qualify(self):
        records=self.records
        class Sources:
            summary={}
            def lookup(self,loader,name):return records[name][0]if loader=='bootstrap'and name in records else None
            def raw(self,host):return records[host['name']][1]
        with patch.object(F.A,'checked',lambda ref:Path(ref['path'])),patch.object(F.A,'original_class',return_value=(b'',[])):
            return F.qualify(Sources(),self.references)

    def test_complete_source_model(self):
        p=self.qualify()
        self.assertEqual(p['policy']['flags'],dict(zip(F.FLAGS,[1,2,4,8])))
        self.assertEqual([r['method']for r in p['declarations']],[200,300])
        self.assertFalse(p['Java_native_entries_bound'])
        self.assertIn('DNSQ_IPV6_FIRST EQU 8',F.assembly(p))
        self.assertNotIn('PUBLIC boom_m',F.assembly(p))

    def test_reference_set(self):
        del self.references['net_util.c']
        with self.assertRaises(ValueError):self.qualify()

    def test_reference_digest(self):
        self.references['net_util.c']['digest']['sha256']='0'*64
        with self.assertRaises(ValueError):self.qualify()

    def test_missing_class(self):
        del self.records[F.POLICY]
        with self.assertRaises(ValueError):self.qualify()

    def test_original_identity(self):
        origin=self.records[F.POLICY][0]['origin']
        for key,value in [('loader','application'),('source_id','changed'),('java_class_major',64),('generated',True),('transformed',True)]:
            with self.subTest(key=key):
                old=copy.deepcopy(origin);origin[key]=value
                with self.assertRaises(ValueError):self.qualify()
                origin.clear();origin.update(old)

    def test_complete_method_order(self):
        self.records[F.DECLARATIONS[0][0]][0]['method_ids'].append(201)
        with self.assertRaises(ValueError):self.qualify()

    def test_wrong_raw_owner(self):
        self.records[F.POLICY][1].name='wrong'
        with self.assertRaises(ValueError):self.qualify()

    def test_unique_policy_field(self):
        raw=self.records[F.POLICY][1];raw.fields.append(dict(raw.fields[0]))
        with self.assertRaises(ValueError):self.qualify()

    def test_policy_declaration(self):
        field=self.records[F.POLICY][1].fields[0]
        for key,value in [('descriptor','J'),('access',0x18),('constant_value',None),('constant_value',100)]:
            with self.subTest(key=key,value=value):
                old=dict(field);field[key]=value
                with self.assertRaises(ValueError):self.qualify()
                field.clear();field.update(old)

    def test_constant_tag_and_width(self):
        raw=self.records[F.POLICY][1]
        for value in [(4,b'\0'*4),(3,b'\0'*8)]:
            raw.cp[1]=value
            with self.assertRaises(ValueError):self.qualify()

    def test_disjoint_single_bits(self):
        raw=self.records[F.POLICY][1]
        for value in (0,2,3,0x80000000):
            raw.cp[1]=(3,value.to_bytes(4,'big'))
            with self.assertRaises(ValueError):self.qualify()

    def test_unique_native_declaration(self):
        host,raw=self.records[F.DECLARATIONS[0][0]]
        raw.methods.append(dict(raw.methods[0]));host['method_ids'].append(201)
        with self.assertRaises(ValueError):self.qualify()

    def test_native_access(self):
        self.records[F.DECLARATIONS[0][0]][1].methods[0]['access']=0x101
        with self.assertRaises(ValueError):self.qualify()

    def test_native_code_absent(self):
        self.records[F.DECLARATIONS[1][0]][1].code=lambda method:dict(bytes=b'\xb1')
        with self.assertRaises(ValueError):self.qualify()

    def test_native_descriptor(self):
        self.records[F.DECLARATIONS[1][0]][1].methods[0]['descriptor']='()V'
        with self.assertRaises(ValueError):self.qualify()

    def test_emission_requires_unbound_core(self):
        p=self.qualify();p['Java_native_entries_bound']=True
        with self.assertRaises(ValueError):F.assembly(p)

    def test_emission_rejects_changed_bits(self):
        for flags in [dict(IPV4=1),dict(zip(F.FLAGS,[1,2,4,4])),dict(zip(F.FLAGS,[1,2,4,7]))]:
            p=self.qualify();p['policy']['flags']=flags
            with self.assertRaises(ValueError):F.assembly(p)


if __name__=='__main__':unittest.main()
