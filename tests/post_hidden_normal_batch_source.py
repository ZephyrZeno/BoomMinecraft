"""Controlled Source fixtures for a batch over interleaved ordinary/HCD IDs.

All tiny identities below are synthetic; no actual candidate IDs are reserved.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.dont_write_bytecode=True
ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())
candidate=Path(__file__).resolve().parents[1]/'scripts/post-hidden-normal-batch-runtime-source.py'
if not candidate.is_file():candidate=ROOT/'scripts/post-hidden-normal-batch-runtime-source.py'
spec=importlib.util.spec_from_file_location('normal669_batch_tests_API',candidate)
A=importlib.util.module_from_spec(spec);sys.modules[spec.name]=A;spec.loader.exec_module(A)


class MovedPrefix(unittest.TestCase):
    old = r'C:\work\original'
    current = r'F:\moved'
    ref = dict(path=current + r'\.boom\generated\prefix.json')

    def prefix(self, root):
        return dict(base=dict(batch=root + r'\.boom\batch', plan=root + r'\.boom\plan'),
                    generated=[dict(type_id=11, class_file=dict(path=root + r'\.boom\generated\0.class',
                                                                digest=dict(size=12, sha256='a' * 64)))],
                    script=dict(path=root + r'\scripts\generator.py', digest={'size': 7}),
                    external=dict(path=r'D:\Dev\compiler.exe', digest={'size': 8}),
                    literal=dict(path=self.old + r'\.boom\not-a-reference'))

    def check(self, original, supplied):
        raw = json.dumps(original).encode()
        with patch.object(A, 'checked') as read:
            read.return_value.read_bytes.return_value = raw
            A.checked_prefix(self.ref, supplied)
            read.assert_called_once_with(self.ref)

    def test_exact_move_including_nested_references(self):
        supplied = self.prefix(self.current)
        self.check(self.prefix(self.old), supplied)
        self.assertEqual(supplied, self.prefix(self.current))

    def test_reject_wrong_destination_or_partial_move(self):
        original = self.prefix(self.old)
        moved = self.prefix(self.current)
        moved['base']['plan'] = original['base']['plan']
        for value in (self.prefix(r'F:\other'), moved):
            with self.assertRaises(ValueError):
                self.check(original, value)

    def test_reject_substitution_of_identity_digest_or_file(self):
        for field in ('id', 'digest', 'class', 'tool', 'literal'):
            value = self.prefix(self.current)
            row = value['generated'][0]
            if field == 'id':
                row['type_id'] += 1
            elif field == 'digest':
                row['class_file']['digest']['size'] += 1
            elif field == 'class':
                row['class_file']['path'] += '.other'
            elif field == 'tool':
                value['external']['path'] = self.current + r'\compiler.exe'
            else:
                value['literal']['path'] = self.current + r'\.boom\not-a-reference'
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(self.prefix(self.old), value)

    def test_reject_noncanonical_source_and_root_prefix_collision(self):
        for suffix in (r'\.boom\..\different', r'\.boom\.\different', r'2\.boom\same-prefix'):
            original, supplied = self.prefix(self.old), self.prefix(self.current)
            original['script']['path'] = self.old + suffix
            supplied['script']['path'] = self.current + suffix
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                self.check(original, supplied)

    def test_original_prefix_still_requires_its_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'prefix.json'
            data = json.dumps(self.prefix(self.old)).encode()
            path.write_bytes(data)
            ref = dict(path=str(path), digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))
            A.checked_prefix(ref, self.prefix(self.old))
            path.write_bytes(data + b' ')
            with self.assertRaises(ValueError):
                A.checked_prefix(ref, self.prefix(self.old))


class BatchSource(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.prepare(Path(self.temp.name).resolve())

    def prepare(self,directory):
        """Materialize controlled Source inputs in an explicit existing directory."""
        self.directory=Path(directory).resolve()
        self.counter=0
        self.prefix=dict(original_ranges=dict(types=10,methods=40,fields=20),
            appended_ranges=dict(types=[10,12],methods=[40,46],fields=[20,20]),
            generated=[self.record(10,40,20),self.record(11,43,20)])
        self.prefix_ref=self.write('prefix.json',self.prefix)
        h1=self.hidden(12,46,20);h2=self.hidden(14,51,22)
        n1=self.record(13,48,21,kind='consumer',capture=True);n2=self.record(15,53,23)
        self.prior=dict(base_prefix=self.prefix_ref,all_slots=[h1,h2],templates=[dict(index=0),dict(index=1)],
            normal_additions=[n1,n2],definition_capacity=2,definition_type_base=12,type_capacity=16,method_capacity=56,
            field_capacity=23,name_units=10,runtime_rows=16,total_definition_root_cells=4)
        self.prior_ref=self.write('prior.json',self.prior)
        self.parent=dict(linked=True,inputs_before_after_equal=True,root_spans=5)
        self.parent_ref=self.write('parent.json',self.parent)
        self.records=[];uid,fid=56,23
        for i,kind in enumerate(('function','function','predicate','consumer','function','consumer')):
            g=self.record(16+i,uid,fid,kind=kind,capture=(i==3),host=5 if i<3 else 6)
            self.records.append(dict(record_ref=self.write('new'+str(i)+'.json',g),record=g,
                class_bytes=Path(g['class_file']['path']).read_bytes()))
            uid+=3;fid+=len(g['layout']['fields'])
        self.root_plan=self.roots(self.records)

    def tearDown(self):self.temp.cleanup()

    def write(self,name,value):
        self.counter+=1;path=self.directory/(str(self.counter)+'-'+name)
        blob=value if isinstance(value,bytes)else value.encode()if isinstance(value,str)else(json.dumps(value,indent=2)+'\n').encode()
        path.write_bytes(blob)
        return dict(path=str(path),digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()))

    def record(self,cid,uid,fid,*,kind='function',capture=False,host=5):
        iface={'function':2,'predicate':3,'consumer':4}[kind]
        name,descriptor={'function':('apply','(Ljava/lang/Object;)Ljava/lang/Object;'),
            'predicate':('test','(Ljava/lang/Object;)Z'),'consumer':('accept','(Ljava/lang/Object;)V')}[kind]
        caps=['Lfixture/Receiver;']if capture else[]
        impl_name='put'if capture else'boolValue'if kind=='predicate'else'objectValue'if kind=='function'else'touch'
        impl_desc='(Ljava/lang/Object;)Z'if capture else'()Z'if kind=='predicate'else'()Ljava/lang/Object;'if kind=='function'else'()V'
        result='Z'if capture or kind=='predicate'else'Ljava/lang/Object;'if kind=='function'else'V'
        dynamic_args=['Ljava/lang/Object;']if capture else['Lfixture/Receiver;']
        dynamic_result='V'if kind=='consumer'else'Z'if kind=='predicate'else'Ljava/lang/Object;'
        host_origin=dict(loader='vanilla-application',source_id='controlled:fixture',sha256=hashlib.sha256(('host'+str(host)).encode()).hexdigest())
        instruction=dict(method=1,name='fixture',descriptor='()V',pc=cid,code_sha256=hashlib.sha256(('Code'+str(cid)).encode()).hexdigest())
        plan=dict(schema=1,rule=A.V.X.BASE.RULE,host=dict(class_id=host,name='fixture/Host'+str(host),origin=host_origin),
            constant=cid,binding_label=f'boom_batch_call_{host}_{cid}_186',source_instruction=instruction,
            generated_name='fixture/Host'+str(host)+'$$BoomNormalLambda$'+format(cid,'04x'),
            interface=dict(class_id=iface,name='fixture/'+kind.title()),captures=caps,
            factory_descriptor='('+''.join(caps)+')Lfixture/'+kind.title()+';',
            sam_name=name,sam_descriptor=descriptor,sam_arguments=['Ljava/lang/Object;'],sam_result=dynamic_result,
            instantiated_arguments=dynamic_args,instantiated_result=dynamic_result,
            implementation=dict(reference_kind=5,owner='fixture/Receiver',name=impl_name,descriptor=impl_desc,interface=False),
            implementation_result=result)
        blob=A.V.X.generated_class(plan);raw=A.V.I.Source(blob);class_ref=self.write('Class'+str(cid)+'.class',blob)
        fs=[dict(id=fid+i,index=i,name='c'+str(i),descriptor=t,offset=8*i,reference=True,storage_bytes=8)for i,t in enumerate(caps)]
        generated=dict(generator=plan['rule'],host_sha256=host_origin['sha256'],host_class=plan['host']['name'],
            host_source_id=host_origin['source_id'],**A.V.X.instruction_origin(plan))
        return dict(type_id=cid,class_id=cid,contract=plan,class_file=class_ref,
            methods=[dict(id=uid+i,class_id=cid,name=m['name'],descriptor=m['descriptor'],access=m['access'],
                code_length=len(raw.code(m)['bytes']),code_sha256=hashlib.sha256(raw.code(m)['bytes']).hexdigest(),
                frame_flags=20|int(i==0),original=False)for i,m in enumerate(raw.methods)],
            layout=dict(abi=2,payload_bytes=8*len(fs),reference_prefix=len(fs),fields=fs),
            runtime_class_name=A.V.C.runtime_class_name(plan,cid),
            origin=dict(loader=host_origin['loader'],sha256=class_ref['digest']['sha256'],generated=generated),
            object_constructor=dict(class_id=1,method=0),
            class_mirror=dict(type_id=cid,raw_access=0x1030,major=65,superclass=1,component=None,flags=2,loader=2,module=4),
            type=dict(id=cid,kind=1,marker_flags=0,parent_component=1,ancestors=[1,iface],
                defining_loader=host_origin['loader'],name=plan['generated_name'],source_sha256=class_ref['digest']['sha256']),
            new_arrays=[],array_of_generated_class_supported=False,additional_instance_roots=False)

    def hidden(self,cid,uid,fid):
        return dict(type_id=cid,class_id=cid,source_sha256='1'*64,definition_profile='controlled_static_HCD',
            runtime_class_name='fixture.HCD/0x'+format(cid,'016x'),initializer='controlled_initializer',
            methods=[dict(id=uid+i,class_id=cid)for i in range(2)],
            class_mirror=dict(type_id=cid,component=None,superclass=1,loader=0,module=0,flags=3,raw_access=0x30,major=65),
            static_field=dict(id=fid,index=0,name='_D_0',descriptor='Ljava/lang/Object;',access=0x18))

    def roots(self,inputs,*,contiguous=False):
        ids=[r['record']['type_id']for r in inputs]
        if contiguous:
            symbol='controlled_batch_failure_roots'
            text='.data?\nPUBLIC '+symbol+'\n'+symbol+' QWORD '+str(len(ids))+' DUP(?)\n'
            text+=''.join(f'PUBLIC boom_lambda_failure_root{i}\nboom_lambda_failure_root{i} EQU {symbol}+{8*n}\n'for n,i in enumerate(ids))
            return dict(mode='contiguous',spans=[dict(symbol=symbol,count=len(ids),type_ids=ids,assembly=self.write('roots.asm',text+'END\n'))])
        text='.data?\n'+''.join(f'PUBLIC boom_lambda_failure_root{i}\nboom_lambda_failure_root{i} QWORD 1 DUP(?)\n'for i in ids)+'END\n'
        ref=self.write('roots.asm',text)
        return dict(mode='individual',spans=[dict(symbol='boom_lambda_failure_root'+str(i),count=1,type_ids=[i],assembly=ref)for i in ids])

    def project(self,**changes):
        args=dict(parent_ref=self.parent_ref,parent=self.parent,prior_ref=self.prior_ref,prior=self.prior,
            prefix_ref=self.prefix_ref,prefix=self.prefix,record_inputs=self.records,root_storage_plan=self.root_plan)
        args.update(changes);return A.namespace(**args)

    def metadata(self):return A.metadata_records([r['record']for r in self.records],[r['class_bytes']for r in self.records])

    def proof(self):
        return dict(per_record={str(g['type_id']):dict(host_type_id=g['contract']['host']['class_id'],
            interface_type_id=g['contract']['interface']['class_id'],type_ids={'Ljava/lang/Object;':1,'Lfixture/Receiver;':7})
            for g in self.metadata()})

    def editor(self,role,text):return A.R.Edit(dict(role=role,assembly=self.write('unit.asm',text),object=self.write('dummy-object',b'controlled Source only')))

    def archive(self,name,members):
        path=self.directory/name
        with zipfile.ZipFile(path,'w')as stream:
            for key,value in members.items():
                stream.writestr(key,('\n'.join(map(json.dumps,value))+('\n'if value else''))if key.endswith('.jsonl')else json.dumps(value))
        return A.R.artifact(path)

    def original_declaration(self,name,method,descriptor,abstract):
        p=A.V.X.BASE.Pool();this=p.cls(name);parent=0 if name=='java/lang/Object'else p.cls('java/lang/Object')
        n,d,cn=(p.utf(s)for s in(method,descriptor,'Code'))
        blob=bytearray.fromhex('cafebabe00000041')+struct.pack('>H',len(p.entries)+1)+b''.join(p.entries)
        blob+=struct.pack('>7H',0x601 if abstract else 0x21,this,parent,0,0,1,0x401 if abstract else 1)
        blob+=struct.pack('>3H',n,d,0 if abstract else 1)
        if not abstract:
            code=bytes([1,0xb0]);blob+=struct.pack('>HIHHI',cn,14,1,1,len(code))+code+b'\0\0\0\0'
        return bytes(blob)+b'\0\0'

    def full_runtime_fixture(self):
        """Small controlled input formats, using the real metadata renderers.

        These Source-only declarations are not a machine/current-game graph.
        """
        prior=copy.deepcopy(self.prior);prior['name_units']=11
        prior_ref=self.write('complete-prior.json',prior)
        shape=dict(class_id=8,name_offset=8,loader_offset=24,module_offset=16,component_offset=0,
            loader_type=8,module_type=9,module_loader_offset=0)
        string=dict(class_id=9,value_offset=0,coder_offset=12,hash_offset=8,hash_is_zero_offset=13)
        mirrors=[dict(type_id=i,component=None,superclass=None if i==1 else 1,loader=0,module=0,
            flags=1,raw_access=0x21,major=65)for i in range(10)]
        originals=[dict(id=i,class_id=1,class_sha256='0'*64,field_index=i,name='x',descriptor='Ljava/lang/Object;',
            access=1,kind=9,storage_bytes=8,reference=True,name_offset=0,name_units=1,address_map=None)for i in range(20)]
        summary=dict(class_literals=dict(source_shape=shape,index=self.archive('classes.zip',
            {'types.jsonl':mirrors,'names.jsonl':[],'canonical_names.jsonl':[]}),
            loader_keys=['bootstrap','fixture1','fixture2'],modules=[dict(id=i,loader=0 if i==0 else 2)for i in range(5)],reverse_slots=64),
            string_literals=dict(source_layout=string),unsafe_bootstrap=dict(class_id=8,constants_class_id=9,
                index=self.archive('unsafe.zip',{'scales.json':[0]*10,'methods.jsonl':[]})),
            unsafe_fields=dict(class_id=8,index=self.archive('fields.zip',{'fields.jsonl':originals,'names.json':[120],
                'ranges.json':[[0,20]if i==1 else[0,0]for i in range(10)]})))
        declarations=[(1,'java/lang/Object','toString','()Ljava/lang/String;',False),
            (2,'fixture/Function','apply','(Ljava/lang/Object;)Ljava/lang/Object;',True),
            (3,'fixture/Predicate','test','(Ljava/lang/Object;)Z',True),
            (4,'fixture/Consumer','accept','(Ljava/lang/Object;)V',True)]
        proof=self.proof();proof['original_classes']=[dict(type_id=i,name=name,
            class_file=self.write('original'+str(i)+'.class',self.original_declaration(name,m,d,abstract)))
            for i,name,m,d,abstract in declarations]
        methodranges='mhmm_class_method_ranges LABEL DWORD\n'+''.join(
            f' DWORD {i-1},1\n'if 1<=i<=4 else' DWORD 0,0\n'for i in range(10))+'ALIGN 4\nmhmm_method_facts LABEL BYTE\n'
        mhrm=dict(role='mhn-method-pool-and-original-services',assembly=self.write('method-facts.asm',methodranges))
        metadata_ref=self.write('metadata.json',dict(units=[mhrm]))
        parent=dict(self.parent,metadata_candidate=metadata_ref);parent_ref=self.write('complete-parent.json',parent)
        namespace=A.namespace(parent_ref,parent,prior_ref,prior,self.prefix_ref,self.prefix,self.records,self.root_plan)
        tables=[dict(id=100+i,resolved_method=i-1)for i in range(1,5)]
        summary['dispatch']=dict(index=self.archive('dispatch.zip',{'tables.jsonl':tables}))
        effective=copy.deepcopy(self.prefix)
        effective['generated'].extend(g for _,g in A.retained_after_prefix(prior));effective['appended_ranges']['types'][1]=16
        J=A.R.module('verify-batch-classes');U=A.R.module('verify-batch-unsafe')
        jcls=A.R.jcls_body(summary,effective,J)[0]
        rows=copy.deepcopy(originals);arena=[120];ranges=[[0,20]if i==1 else[0,0]for i in range(10)]+[[0,0],[0,0]]
        for hidden,g in A.retained_after_prefix(prior):
            if hidden:A.D._append_static_fields(rows,arena,ranges,[g])
            else:A.append_normal_fields(rows,arena,ranges,[g])
        self.assertEqual(len(arena),11)
        ctor=' DWORD 1,0,1,0\n QWORD 0,0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n'
        csites='boom_provider_constructor_selected_sites LABEL QWORD\n QWORD OFFSET provider_cinvoke_site0,0\nALIGN 8\nprovider_cinvoke_site0 DWORD 0564E4943h,1,1,0,0,0\n QWORD 0,0,0,0\n DWORD 0,0\n'
        dispatch='boom_java_class_initialization_map LABEL QWORD\n'+' QWORD 0,0\n'*16+'\n.const\n'
        for t in tables:
            dispatch+=f'boom_batch_vtable{t["id"]} DWORD 056445350h,1,0,0\n QWORD OFFSET boom_batch_vrows{t["id"]},0\n DWORD 0,0\nboom_batch_vrows{t["id"]} LABEL BYTE\n'
        source={
            'runtime-globals':'boom_runtime_type_map DWORD 052545950h,2,16,16\nboom_batch_type_descriptors LABEL QWORD\n'+' QWORD 0\n'*16+'PUBLIC boom_batch_field_records\nboom_batch_field_records LABEL QWORD\n'+' QWORD 0\n'*23+'.data?\nALIGN 8\nboom_batch_runtime_slots QWORD 16 DUP(?)\n',
            'runtime-rows':'.const\n',
            'Class-identities-and-names':jcls,
            'Unsafe-array-scales':U.data(8,9,[0]*16,[]),
            'Unsafe-field-class-ranges':A.R.names_body(arena)+A.R.ranges_body(ranges)+A.R.pages_body(1),
            'Unsafe-field-pool':A.R.field_page(rows,0)+'boom_java_unsafe_field_pool DWORD 055464D50h,2,16,23\n DWORD 11,1,0,12,8,64\n',
            'Class-forName-capacity':'boom_java_class_lookup_pool DWORD 04A43464Eh,1,16,0\n',
            'selected-dispatch':dispatch+csites,
            'contiguous-frames':'boom_trace_method0 DWORD 0,0\n QWORD 0\n DWORD 0,1\n QWORD 0\n DWORD 1,0\n QWORD OFFSET boom_trace_methods,0,0\n.data\nALIGN 8\nPUBLIC boom_trace_pool\n',
            'class-flags-v1':'boom_provider_class_flags_pool DWORD 04A434647h,1,16,16\nprovider_class_flags_rows LABEL BYTE\n'+' DWORD 0,0,0,0\n'*16+'.code\n',
            'normal-unsafe-class-initialization-v1':'boom_provider_unsafe_class_init_pool DWORD 05543494Eh,1,16,0\n',
            'G-builtin-capacity':'boom_class_lookup_loader_config DWORD 0474C434Ah,1\n DWORD 0,0,0,0,0,16,0,0,0,0\n\nALIGN 8\n',
            'normal-Constructors-capacity':'boom_provider_constructor_pool DWORD 04E435452h,1,16,1\nprovider_ctor_ranges LABEL BYTE\n'+' DWORD 0,0,1,0\n'*16+'ALIGN 8\nprovider_ctor_rows LABEL BYTE\n'+ctor+'.code\n',
            'normal-ConstructorInvoke-capacity':'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,16,1\nprovider_cinvoke_records LABEL BYTE\n DWORD 1,0,0,1,0,1\n QWORD 0\n.code\n',
            'Array-capacity-and-range':' DWORD 16,0\n'+' QWORD 0\n DWORD 0,0\n'*16+(A.ROOT/'native/providers/reflection_array_normal.asm.inc').read_text(),
            'generated-access-context':' DWORD 0,8,48,49,16,16\n DWORD 56,0\n.data\nALIGN 4\nPUBLIC boom_provider_access_domain_bound\nboom_provider_access_domain_bound LABEL DWORD\n DWORD '+','.join(['0']*16)+'\n.data?\nALIGN 8\nboom_provider_access_domain_roots QWORD 16 DUP(?)\nboom_provider_access_domain_root_count QWORD 16\nprovider_access_domain_aliases LABEL DWORD\n DWORD '+','.join(map(str,range(16)))+'\n.code\n',
        }
        for role,p in [('nio-registry-derived-UFMP-capacity','WNID'),('raf-ids-registry-derived-UFMP-capacity','RFID'),('inflater-ids-registry-derived-UFMP-capacity','INID')]:
            source[role]=''.join(f'{p}_UFMP_{k} EQU {v}\n'for k,v in [('TYPES',16),('FIELDS',23),('NAME_UNITS',11),('PAGES',1)])
        units={role:dict(role=role,assembly=self.write(role+'.asm','option casemap:none\n'+text+'\n\nEND\n'),
            object=self.write(role+'.source-only-object',b'Not compiled: controlled Source fixture'))for role,text in source.items()}
        return summary,prior,namespace,proof,units

    def test_interleaved_global_ledger_retains_prefix_HCD_and_prior_ordinary(self):
        view=A.ledger(self.prefix,self.prior)
        self.assertEqual([(r['kind'],r['type_id'])for r in view['ordered_after_prefix']],
            [('HCD',12),('prior_ordinary',13),('HCD',14),('prior_ordinary',15)])
        ns=self.project();self.assertEqual((ns['type_capacity'],ns['method_capacity'],ns['field_capacity']),(22,74,24))
        self.assertEqual(ns['all_slots'],self.prior['all_slots']);self.assertEqual(ns['templates'],self.prior['templates'])
        self.assertEqual(ns['all_normal_additions'][:2],self.prior['normal_additions']);self.assertEqual(ns['slots'],[])
        self.assertEqual((ns['new_ordinary_classes'],ns['new_ordinary_methods'],ns['new_reference_fields']),(6,18,1))

    def test_changed_prior_record_or_source_identity_rejected(self):
        bad=copy.deepcopy(self.prior);bad['normal_additions'][0]['origin']['sha256']='0'*64
        with self.assertRaises(ValueError):self.project(prior=bad)
        bad=copy.deepcopy(self.prefix);bad['generated'][0]['methods'][0]['id']+=1
        with self.assertRaises(ValueError):self.project(prefix=bad)
        bad=dict(self.parent,root_spans=4)
        with self.assertRaises(ValueError):self.project(parent=bad)

    def test_cap_understatement_or_ID_overlap_rejected(self):
        bad=copy.deepcopy(self.prior);bad['method_capacity']-=1
        with self.assertRaises(ValueError):A.ledger(self.prefix,bad)
        bad=copy.deepcopy(self.prior);bad['normal_additions'][0]['type_id']=12
        with self.assertRaises(ValueError):A.ledger(self.prefix,bad)

    def test_wrong_new_tail_UID_or_field_rejected(self):
        for kind in('type','method','field'):
            values=copy.deepcopy(self.records)
            if kind=='type':values[0]['record']['type_id']-=1
            elif kind=='method':values[1]['record']['methods'][0]['id']-=1
            else:values[3]['record']['layout']['fields'][0]['id']-=1
            for value in values:value['record_ref']=self.write('mutated.json',value['record'])
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.project(record_inputs=values)

    def test_class_Code_and_original_occurrence_origin_rejected_on_change(self):
        for key in('Code','origin'):
            values=copy.deepcopy(self.records)
            if key=='Code':values[0]['record']['methods'][2]['code_sha256']='0'*64
            else:values[0]['record']['origin']['generated']['pc']+=1
            values[0]['record_ref']=self.write('bad.json',values[0]['record'])
            with self.subTest(key=key),self.assertRaises(ValueError):self.project(record_inputs=values)

    def test_root_spans_individual_or_explicit_array_alias_proof(self):
        separate=self.project();self.assertEqual(separate['planned_root_spans'],11)
        combined=self.project(root_storage_plan=self.roots(self.records,contiguous=True))
        self.assertEqual(combined['planned_root_spans'],6)
        self.assertTrue(combined['new_failure_root_spans'][0]['physical_and_consumer_wiring_proof_required'])
        bad=self.roots(self.records,contiguous=True);ref=bad['spans'][0]['assembly']
        text=Path(ref['path']).read_text().replace('roots+8','roots+0',1)
        bad['spans'][0]['assembly']=self.write('wrong-alias.asm',text)
        with self.assertRaises(ValueError):self.project(root_storage_plan=bad)

    def test_missing_root_or_alias_to_old_symbol_rejected(self):
        bad=copy.deepcopy(self.root_plan);bad['spans'].pop()
        with self.assertRaises(ValueError):self.project(root_storage_plan=bad)
        bad=copy.deepcopy(self.root_plan);bad['spans'][0]['symbol']='boom_lambda_failure_root13'
        with self.assertRaises(ValueError):self.project(root_storage_plan=bad)

    def test_UFMP_prior_rebuild_interleaves_hcd_and_normal_by_type(self):
        rows=[dict(id=i)for i in range(20)];arena=[];ranges=[[0,0]for _ in range(12)]
        for hidden,g in A.retained_after_prefix(self.prior):
            if hidden:A.D._append_static_fields(rows,arena,ranges,[g])
            else:A.append_normal_fields(rows,arena,ranges,[g])
        self.assertEqual([r['id']for r in rows],list(range(23)))
        self.assertEqual([rows[i]['class_id']for i in range(20,23)],[12,13,14])
        self.assertEqual(len(ranges),16)
        A.append_normal_fields(rows,arena,ranges,self.metadata());self.assertEqual(len(rows),24);self.assertEqual(len(ranges),22)

    def test_heterogeneous_dispatch_appends_only_real_descendants_and_preserves_old_rows(self):
        declarations={1:dict(UID=1,holder=1,name='toString',descriptor='()Ljava/lang/String;',access=1),
            2:dict(UID=2,holder=2,name='apply',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',access=0x401),
            3:dict(UID=3,holder=3,name='test',descriptor='(Ljava/lang/Object;)Z',access=0x401),
            4:dict(UID=4,holder=4,name='accept',descriptor='(Ljava/lang/Object;)V',access=0x401)}
        tables=[dict(id=100+i,resolved_method=i)for i in declarations]
        oldrows=' DWORD 10,0\n QWORD OFFSET boom_m40\n DWORD 11,0\n QWORD OFFSET boom_m43\n'
        text='option casemap:none\n.const\n'+''.join(f'boom_batch_vtable{t["id"]} DWORD 056445350h,1,2,0\n QWORD OFFSET boom_batch_vrows{t["id"]},0\n DWORD 0,0\nboom_batch_vrows{t["id"]} LABEL BYTE\n'+oldrows for t in tables)+'END\n'
        edit=self.editor('selected-dispatch',text)
        changed=A.append_dispatch_rows(edit,self.metadata(),declarations,tables,self.proof())
        byuid={r['resolved_method']:r for r in changed}
        self.assertEqual(byuid[1]['appended_receiver_types'],[16,17,18,19,20,21])
        self.assertEqual(byuid[2]['appended_receiver_types'],[16,17,20])
        self.assertEqual(byuid[3]['appended_receiver_types'],[18]);self.assertEqual(byuid[4]['appended_receiver_types'],[19,21])
        self.assertEqual(edit.text.count(oldrows),4);self.assertTrue(edit.plan()['exact_complete_source_inverse'])

    def test_zero_and_one_parameter_constructor_outputs_are_real_ABI_and_no_empty_DWORD(self):
        oldrow=' DWORD 1,0,1,0\n QWORD 0,0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n'
        text='option casemap:none\n.const\nboom_provider_constructor_pool DWORD 04E435452h,1,16,1\nprovider_ctor_ranges LABEL BYTE\n'+' DWORD 0,0,1,0\n'*16+'ALIGN 8\nprovider_ctor_rows LABEL BYTE\n'+oldrow+'.code\nEND\n'
        e=self.editor('normal-Constructors-capacity',text)
        self.assertEqual(A.append_constructors(e,{},self.metadata(),16,22,None,self.proof()),(1,7))
        self.assertEqual(e.text.count(oldrow),1)
        self.assertIn(' DWORD 16,0,4098,0\n QWORD 0,0\n',e.text)
        self.assertIn(' DWORD 19,0,4098,1\n QWORD OFFSET normal_batch_ctor_params19,0\n',e.text)
        self.assertIn('normal_batch_ctor_params19 DWORD 7\n',e.text)
        self.assertIsNone(re.search(r'(?m)^.*\bDWORD\s*$',e.text));self.assertTrue(e.plan()['exact_complete_source_inverse'])
        sites='option casemap:none\n.const\nboom_provider_constructor_selected_sites LABEL QWORD\n QWORD OFFSET provider_cinvoke_site0,0\nALIGN 8\nprovider_cinvoke_site0 DWORD 0564E4943h,1,1,0,0,0\n QWORD 0,0,0,0\n DWORD 0,0\nEND\n'
        s=self.editor('selected-dispatch',sites);A.append_constructor_sites(s,self.metadata(),1,None,self.proof())
        self.assertIn(' QWORD OFFSET boom_layout16,OFFSET boom_class16,OFFSET boom_m56,0\n',s.text)
        self.assertIn('provider_cinvoke_params4 LABEL BYTE\n DWORD 8,7\n QWORD OFFSET boom_t7\n',s.text)
        self.assertNotIn('provider_cinvoke_params1 LABEL BYTE',s.text)
        self.assertTrue(s.plan()['exact_complete_source_inverse'])

    def test_access_aliases_are_per_record_host_and_nest_not_assumed(self):
        self.assertEqual(A.access_aliases(self.metadata()),[5,5,5,6,6,6])
        ns=self.project();self.assertEqual(ns['lookup_types'],[5,5,5,6,6,6]);self.assertNotIn('lookup_type',ns)
        self.assertTrue(ns['original_Source_contract_reverification_by_caller_required'])

    def test_superinterface_default_is_not_guessed_from_ancestry(self):
        records=self.metadata();records[0]['type']['ancestors'].append(9)
        declarations={9:dict(UID=90,holder=9,name='extraDefault',descriptor='()V',access=1)}
        text='option casemap:none\n.const\nboom_batch_vtable90 DWORD 056445350h,1,0,0\n QWORD OFFSET boom_batch_vrows90,0\n DWORD 0,0\nboom_batch_vrows90 LABEL BYTE\nEND\n'
        with self.assertRaisesRegex(ValueError,'Inherited non-SAM default'):
            A.append_dispatch_rows(self.editor('selected-dispatch',text),records,declarations,
                [dict(id=90,resolved_method=9)],self.proof())

    def test_runtime_projector_is_one19role_source_clone_with_complete_inverse(self):
        text,proof=A.runtime_source()
        self.assertTrue(proof['complete_old_projector_source_inverse']);self.assertEqual(proof['projector_invocations'],1)
        self.assertEqual(len(A.ROLES),19);self.assertIn('ACCESS_ALIASES(slots)',text)
        self.assertNotIn('C.fmap_assembly(slots)',text)

    def test_one_full19_projection_over_controlled_current_sources(self):
        summary,prior,namespace,proof,units=self.full_runtime_fixture();progress=[]
        plans,model=A.project_units(summary,self.prefix,prior,namespace,[r['class_bytes']for r in self.records],units,proof,
            raw_reader=A.V.I,progress=progress.append)
        self.assertEqual(tuple(p['role']for p in plans),A.ROLES);self.assertEqual(progress,list(A.ROLES))
        self.assertTrue(all(p['exact_complete_source_inverse']for p in plans))
        self.assertEqual((model['new_ordinary_classes'],model['new_ordinary_methods'],namespace['new_reference_fields']),(6,18,1))
        self.assertEqual((model['field_capacity'],model['type_capacity'],model['method_capacity']),(24,22,74))
        self.assertEqual(model['projector_invocations'],1);self.assertFalse(model['native_or_Java_Code_emitted'])
        byrole={p['role']:p for p in plans};globals=byrole['runtime-globals']['text']
        self.assertIn('EXTERN boom_batch_field_record23:BYTE',globals);self.assertIn(' QWORD OFFSET boom_batch_field_record23\n',globals)
        self.assertNotIn('boom_field_map23 PROC',globals)
        self.assertEqual([r['appended_receiver_types']for r in byrole['selected-dispatch']['detail']['dispatch_tables']],
            [[16,17,18,19,20,21],[16,17,20],[18],[19,21]])
        self.assertIn(' DWORD 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n DWORD 5,5,5,6,6,6\n',byrole['generated-access-context']['text'])

    def test_projection_uses_explicit_current_member_owner(self):
        summary,prior,namespace,proof,units=self.full_runtime_fixture()
        parent=json.loads(Path(namespace['parent']['path']).read_bytes())
        metadata=json.loads(Path(parent['metadata_candidate']['path']).read_bytes())
        owner,=[row for row in metadata['units']if row['role']=='mhn-method-pool-and-original-services']
        units=dict(units,**{'mhn-method-pool-and-original-services':owner})
        # A stale parent metadata reference must not override supplied owners.
        stale=self.write('stale-parent.json',dict(metadata_candidate=self.write('not-metadata',b'not JSON')))
        namespace=dict(namespace,parent=stale)
        plans,model=A.project_units(summary,self.prefix,prior,namespace,[r['class_bytes']for r in self.records],units,proof,
            raw_reader=A.V.I)
        self.assertEqual(tuple(plan['role']for plan in plans),A.ROLES)
        self.assertEqual(model['new_ordinary_classes'],6)


if __name__=='__main__':unittest.main()
