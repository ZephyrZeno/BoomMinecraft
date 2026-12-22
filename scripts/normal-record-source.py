"""Original ObjectMethods sites with direct reference and int component getters.

This is a build-time expansion contract. Display names remain separate from
field identity; every original Code occurrence and the locked JDK strategy are
retained. No generated Class, Java body substitution or execution is claimed.
"""
import hashlib
import importlib.util
from pathlib import Path
import zipfile
import json

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


C=load('record_original_Class','normal-lambda-source.py')
A=load('record_original_artifacts','original-source-delta.py')
require=C.require
RULE='normal-record-direct-reference-components-v1'
INT_RULE='normal-record-direct-int-components-v1'
OWNER='java/lang/runtime/ObjectMethods'
DESCRIPTOR=('(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/TypeDescriptor;'
    'Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/invoke/MethodHandle;)Ljava/lang/Object;')
PROFILE={
    'bootstrap':(DESCRIPTOR,'c7c8b3654699331ffa680e4e53a3aeb0bbe73b9f7a41749f842a92fff375c4e6'),
    'makeEquals':('(Ljava/lang/Class;Ljava/util/List;)Ljava/lang/invoke/MethodHandle;',
        '7f4bf5d0269e00e0feccbba86202afab4af51d01be98879c12271f3a1e03bb71'),
    'makeHashCode':('(Ljava/lang/Class;Ljava/util/List;)Ljava/lang/invoke/MethodHandle;',
        'c1ed5b33aa4385e25ea0be83a0f77281d70ab00d77bd0a4daf7f0e5005ea55e4'),
    'makeToString':('(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;[Ljava/lang/invoke/MethodHandle;Ljava/util/List;)Ljava/lang/invoke/MethodHandle;',
        '1d359d57391efa7446524df5977b5efef0c05403431228486983c89ecd1d5bce')}


def components(raw):
    attrs=[body for name,body in raw.attrs if name=='Record'];require(len(attrs)==1,'One original Record attribute required')
    reader=C.I.Reader(attrs[0]);result=[]
    for _ in range(reader.u2()):
        name,descriptor=raw.text(reader.u2()),raw.text(reader.u2());nested=[]
        for _ in range(reader.u2()):
            key=raw.text(reader.u2());nested.append(dict(name=key,bytes=reader.take(reader.u4()).hex()))
        result.append(dict(name=name,descriptor=descriptor,attributes=nested))
    require(reader.position==len(attrs[0]),'Complete original Record attribute required')
    return result


def simple_name(raw):
    result=raw.name.rsplit('/',1)[-1];matches=[]
    for name,body in raw.attrs:
        if name!='InnerClasses':continue
        reader=C.I.Reader(body)
        for _ in range(reader.u2()):
            inner,outer,display,flags=[reader.u2()for _ in range(4)]
            if inner and raw.class_name(inner)==raw.name:
                require(display!=0,'Anonymous record simple name deferred');matches.append(raw.text(display))
        require(reader.position==len(body),'Complete InnerClasses attribute required')
    require(len(matches)<=1,'Unique own InnerClasses entry required')
    return matches[0]if matches else result


def field_maps(sources):
    ref=sources.summary['runtime_metadata']['index'];key=(ref['path'],ref['digest']['sha256'])
    cache=getattr(sources,'_normal_record_field_cache',None)
    if cache is None or cache[0]!=key:
        with zipfile.ZipFile(A.checked(ref))as archive:
            rows=[json.loads(line)for line in archive.open('fields.jsonl')]
        values={(row['declaring_class'],row['declaring_field']):row for row in rows}
        require(len(values)==len(rows),'Unique original field-map declarations required')
        cache=(key,values);sources._normal_record_field_cache=cache
    return cache[1]


def component_layout(declared):
    """Field maps pack references before 32-bit ints. Getter order remains the Record order."""
    require(0 < len(declared) <= 20 and all(C.reference(f['descriptor']) or f['descriptor'] == 'I'
            for f in declared), 'Expected one to twenty reference or int record components')
    ref_offset = 0
    int_offset = sum(C.reference(f['descriptor']) for f in declared) * 8
    result = []
    for field in declared:
        if field['descriptor'] == 'I':
            result.append((False, 4, int_offset))
            int_offset += 4
        else:
            result.append((True, 8, ref_offset))
            ref_offset += 8
    return result


def site(sources,cls,constant):
    require(not cls['origin'].get('generated'),'Original record host required')
    raw=sources.raw(cls);require(raw.access&0x610==0x10 and raw.parent=='java/lang/Record','Final concrete Record subclass required')
    symbol=raw.symbol(constant);require(set(symbol)=={'InvokeDynamic'},'Original invokedynamic entry required');source=symbol['InvokeDynamic']
    bsm=source['bootstrap'];require(bsm==dict(owner=OWNER,name='bootstrap',descriptor=DESCRIPTOR,interface=False,reference_kind=6),'Exact ObjectMethods bootstrap required')
    name=source['name'];expected={'toString':f'(L{raw.name};)Ljava/lang/String;','hashCode':f'(L{raw.name};)I','equals':f'(L{raw.name};Ljava/lang/Object;)Z'}
    require(name in expected and source['descriptor']==expected[name],'Original ObjectMethods method type required')
    declared=components(raw);layout=component_layout(declared)
    args=source['arguments'];require(len(args)==len(declared)+2 and raw.symbol(args[0])=={'Class':raw.name},'Original component/getter arity and host identity required')
    value=raw.symbol(args[1]);require(set(value)=={'StringUtf16'},'Static component display names required');names=value['StringUtf16']
    display=[]
    if name=='toString':
        # Java String.split(";") drops trailing empty parts.
        parts=[];part=[]
        for unit in names:
            if unit==59:parts.append(part);part=[]
            else:part.append(unit)
        parts.append(part)
        while parts and not parts[-1]:parts.pop()
        require(len(parts)==len(declared),'Display-name/getter arity required');display=parts
    fields=[];maps=field_maps(sources)
    for index,(component,cp)in enumerate(zip(declared,args[2:])):
        handle=C.handle(raw,cp)
        require(handle==dict(reference_kind=1,owner=raw.name,name=component['name'],descriptor=component['descriptor']),
            'Ordered direct component field getters required')
        matches=[(i,f)for i,f in enumerate(raw.fields)if(f['name'],f['descriptor'])==(component['name'],component['descriptor'])]
        require(len(matches)==1,'Unique original component field required');slot,field=matches[0]
        require(field['access']&0x18==0x10,'Final instance component field required')
        mapping=maps[cls['id'],slot]
        reference,width,offset=layout[index]
        require(type(mapping['id']) is int and mapping['id'] >= 0 and mapping['storage_bytes']==width
                and mapping['reference'] is reference and mapping['rows']==[dict(receiver_class=cls['id'],offset=offset)],
                'Record field map must match the final receiver, offset, width and reference prefix')
        fields.append(dict(component,field_index=slot,field_id=mapping['id'],mapping=mapping,getter_constant=cp,getter=handle))
    require(len({f['field_id'] for f in fields}) == len(fields), 'Duplicate record field identity')
    occurrences=[]
    for uid,m in zip(cls['method_ids'],raw.methods):
        code=raw.code(m)
        if code is None:continue
        for op in C.I.stream(code['bytes']):
            if op['opcode']==186 and op['operand']['Constant']==constant:
                occurrences.append(dict(method=uid,name=m['name'],descriptor=m['descriptor'],pc=op['pc'],code_sha256=hashlib.sha256(code['bytes']).hexdigest()))
    require(occurrences,'At least one original Code occurrence required')
    bootstrap=sources.lookup('bootstrap',OWNER);require(bootstrap and bootstrap['origin']['source_id']=='jdk:java.base'and not bootstrap['origin'].get('generated'),'Original bootstrap java.base strategy required')
    strategy={}
    for method,(descriptor,sha)in PROFILE.items():
        member=C.source_member(sources,bootstrap,method,descriptor);require(member['code_sha256']==sha,'Unqualified ObjectMethods implementation profile: '+method);strategy[method]=member
    targets={}
    for key,owner,method,descriptor in[
        ('equals','java/util/Objects','equals','(Ljava/lang/Object;Ljava/lang/Object;)Z'),
        ('hashCode','java/util/Objects','hashCode','(Ljava/lang/Object;)I'),
        ('toString','java/lang/String','valueOf','(Ljava/lang/Object;)Ljava/lang/String;')]:
        target=sources.lookup('bootstrap',owner);member=C.source_member(sources,target,method,descriptor)
        require(target['origin']['source_id']=='jdk:java.base'and member['access']&0x109==9 and member['code_sha256'],'Concrete original reference operation required');targets[key]=member
    simple=simple_name(raw);encoded=simple.encode('utf-16-le',errors='surrogatepass');units=[int.from_bytes(encoded[i:i+2],'little')for i in range(0,len(encoded),2)]
    require(all(u not in(1,2)for u in units+sum(display,[])),'Concat marker in display text deferred')
    recipe=units+[91]
    for i,label in enumerate(display):
        if i:recipe +=[44,32]
        recipe +=label+[61,1]
    recipe +=[93]
    rule=INT_RULE if any(f['descriptor']=='I' for f in fields) else RULE
    return dict(schema=1,rule=rule,host=dict(class_id=cls['id'],name=cls['name'],origin=cls['origin']),constant=constant,source=source,name=name,
        binding_label=f'boom_batch_call_{cls["id"]}_{constant}_186',source_instructions=occurrences,components=fields,display_names_utf16=display,simple_name_utf16=units,
        recipe_utf16=recipe if name=='toString'else None,bootstrap_member=strategy['bootstrap'],locked_strategy=strategy,reference_targets=targets,
        component_order='reverse'if name=='equals'else'forward',equals_same_reference_shortcut=True,hash_multiplier=31,field_accessors_invoked=False,
        new_Java_classes=0,new_Java_IDs=0,original_Java_Code_modified=False,original_ObjectMethods_Java_body_executed=False,full_game_ready=False)


def verify_contract(sources,plan):
    require(plan==site(sources,sources.classes[plan['host']['class_id']],plan['constant']),'Complete original record contract differs')
    return True
