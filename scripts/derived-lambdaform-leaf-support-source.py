"""LF integer-getter support through the maintained ClassData publisher.

The extra domain has one four-byte original instance field and no signature
polymorphic call sites. All old support producers keep their source and output.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('LF_leaf_support_contract','derived-lambdaform-leaf-source.py')
B=load('LF_leaf_maintained_support','derived-hidden-support-source.py')
H=load('LF_leaf_local_projection','normal-lambda-initializer-source.py')
require=F.require


def entry_types(descriptor):
    require(descriptor=='(Ljava/lang/Object;)I','One original Object parameter and exact int result required')
    return [4591]


_validate,VALIDATOR_INVERSE=H.project(B._validated_slots,[
    ("_mh_mixed_descriptor(invoke['descriptor'])","entry_types(invoke['descriptor'])"),
    ("all(b['storage_bytes'] == 8 for b in groups.get('InstanceField', []))",
     "all(b['storage_bytes'] == 4 for b in groups.get('InstanceField', []))"),
    ('"Primitive instance fields are outside this support domain"','"Only the source-qualified four-byte int field is in this leaf domain"'),
    ('isinstance(sites, list) and sites','isinstance(sites, list) and not sites'),
    ('"Explicit compiler call sites are required"','"This source-qualified leaf has no polymorphic call site"')],dict(entry_types=entry_types))


def validate(sources,namespace,compiler_slots,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,
        'Complete current original leaf source required')
    require(compiler_slots['profile']==F.PROFILE and F.N.read(compiler_slots['namespace'])==namespace,
        'Exact leaf compiler profile and namespace required')
    rows=compiler_slots['slots'];require(len(rows)==len(namespace['slots']),'Complete reserved leaf carrier required')
    field=proof['field_binding']
    for slot,reserved in zip(rows,namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id']and not slot['call_sites']and
            not slot.get('retained_arrays',[])and not slot.get('ordinary_static_calls',[]),'Exact leaf carrier/empty extra operations required')
        bindings=slot['bindings'];groups={}
        for binding in bindings:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','InstanceField','OwnStaticField','NormalStatic'}and all(len(v)==1 for v in groups.values()),
            'Exactly the original getter and ClassData bindings required')
        bound=groups['InstanceField'][0]
        require(bound['constant']==proof['getter_constant']and all(bound[k]==field[k]for k in('holder','declared_slot','field_id','offset','storage_bytes')),
            'Compiler int field differs from actual original metadata')
        meta=F.N.read(bound['metadata']);pointer=bound['metadata_pointer'];require(pointer.startswith('/rows/')and pointer[len('/rows/'):].isdigit(),'Exact int field source row pointer required')
        require(meta['rows'][int(pointer[len('/rows/'):])]==field,'Complete four-byte non-reference original field row required')
        require(slot['methods'][0]['descriptor']=='(Ljava/lang/Object;)I'and
            slot['methods'][0]['code_sha256']==proof['entry_Code_SHA256']and slot['methods'][1]['code_sha256']==proof['initializer_Code_SHA256'],
            'Original leaf and initializer Code required')
        maps={row['pc']:row for row in slot['methods'][0]['reference_maps']}
        require(maps[0]['local_slots']==[0]and maps[7]['operand_values']==[],
            'Int return must never be an operand GC reference')
    return _validate(namespace,compiler_slots,compilation_profile=F.PROFILE)


def assembly(sources,namespace,compiler_slots,definition_source,epoch,token,root_symbol):
    def checked(ns,slots,*,compilation_profile):
        require(ns is namespace and slots is compiler_slots and compilation_profile==F.PROFILE,'Only this checked leaf carrier')
        return validate(sources,ns,slots,definition_source)
    render,inverse=H.project(B.definition_assembly,[],dict(_validated_slots=checked))
    text=render(namespace,compiler_slots,epoch,token,root_symbol,compilation_profile=F.PROFILE)
    original=text;initializer_edits=[]
    # The new wrappers propagate pending-only failures as well as kind errors.
    for slot in namespace['slots']:
        cid=slot['type_id'];name='boom_derived_initialize'+str(cid);start=text.index(name+' PROC PRIVATE FRAME\n');end=text.index(name+' ENDP\n',start)+len(name+' ENDP\n');before=text[start:end];after=before
        anchor=' mov rbx,rcx\n';require(after.count(anchor)==1,'One leaf initializer Context seam')
        after=after.replace(anchor,anchor+f' test rbx,rbx\n jz {name}_null\n cmp DWORD PTR [rbx],0\n jne {name}_done\n cmp QWORD PTR [rbx+16],0\n jne {name}_done\n',1)
        for call in ('boom_class_ensure32',f'boom_m{slot["methods"][1]["id"]}_body'):
            seam=' call '+call+'\n';require(after.count(seam)==1,'One actual leaf initializer call')
            after=after.replace(seam,seam+f' cmp DWORD PTR [rbx],0\n jne {name}_done\n cmp QWORD PTR [rbx+16],0\n jne {name}_done\n',1)
        seam=f' test eax,eax\n jnz {name}_done\n';require(after.count(seam)==1,'One Object initializer status seam')
        after=after.replace(seam,f' test eax,eax\n jnz {name}_return\n',1)
        seam=f'{name}_done:\n mov eax,DWORD PTR [rbx]\n'
        replacement=f'''{name}_done:
 mov eax,DWORD PTR [rbx]
 test eax,eax
 jnz {name}_return
 cmp QWORD PTR [rbx+16],0
 setne al
 jmp {name}_return
{name}_null:
 mov eax,1
{name}_return:
'''
        require(after.count(seam)==1,'One leaf initializer result seam');after=after.replace(seam,replacement,1);text=text[:start]+after+text[end:]
        initializer_edits.append(dict(type_id=cid,before=before,after=after))
    inverse_text=text
    for edit in reversed(initializer_edits):
        require(inverse_text.count(edit['after'])==1,'Unique initializer Source inverse');inverse_text=inverse_text.replace(edit['after'],edit['before'],1)
    require(inverse_text==original,'Complete maintained initializer Source inverse')
    return dict(assembly=text,validator_Source_inverse=VALIDATOR_INVERSE,renderer_Source_inverse=inverse,
        initializer_Source_inverse=dict(verified=True,whole_original_output_inverse=True,edits=initializer_edits),
        no_polymorphic_call_sites=True,int_result_is_GC_reference=False,normal_ClassData_initializer_preserved=True,
        new_initializer_kind_and_pending_checked=True,Object_initializer_failure_status_preserved=True,Native_executed=False,full_game_ready=False)
