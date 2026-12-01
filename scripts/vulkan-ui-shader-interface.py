"""Finite SPIR-V interface reflection for the seven source-bound UI programs.

This checks complete entry/global resource/interface/type/layout agreement with
an already-replayed original Source model. It is not a SPIR-V validator or a
proof of GPU coordinate/pipeline equivalence; Root runs SPIRV-Tools separately.
"""
import struct

def check(value,message):
    if not value:raise ValueError(message)

def reflect_spirv(raw,stage,model):
    check(stage in ('vertex','fragment') and type(raw)is bytes and 20<=len(raw)<=2*1024*1024 and len(raw)%4==0,'bounded complete SPIR-V module')
    w=struct.unpack('<'+'I'*(len(raw)//4),raw)
    check(w[0]==0x07230203 and w[1] in (0x10000,0x10100,0x10200,0x10300,0x10400,0x10500) and 1<w[3]<=1048576 and w[4]==0,'Vulkan1.2 SPIR-V header')
    names={};member_names={};dec={};members={};types={};variables={};functions={};entries=[];constants={};capabilities=[];modes=[];memory=[]
    at=5;count_instructions=0;inside=False
    def ident(i):check(0<i<w[3],'SPIR-V ID within declared bound')
    def string(a):
        b=struct.pack('<'+'I'*len(a),*a);end=b.find(b'\0');check(end>=0,'terminated SPIR-V literal');count=(end+4)//4
        check(not any(b[end:count*4]),'literal padding zero');return b[:end].decode('utf-8'),count
    def ty(i):ident(i);check(i in types,'defined SPIR-V type');return types[i]
    while at<len(w):
        count,op=w[at]>>16,w[at]&65535;check(count>0 and at+count<=len(w),'complete nonzero SPIR-V instruction');a=w[at+1:at+count]
        if op==5:
            check(len(a)>=2,'complete OpName');ident(a[0]);s,n=string(a[1:]);check(n==len(a)-1 and a[0] not in names,'unique complete OpName');names[a[0]]=s
        elif op==6:
            check(len(a)>=3,'complete OpMemberName');ident(a[0]);s,n=string(a[2:]);check(n==len(a)-2 and (a[0],a[1]) not in member_names,'unique complete member name');member_names[a[0],a[1]]=s
        elif op==14:check(len(a)==2,'complete memory model');memory.append(a)
        elif op==15:
            check(len(a)>=3,'complete entry');ident(a[1]);s,n=string(a[2:]);ids=a[2+n:];check(len(set(ids))==len(ids),'unique entry interface IDs');entries.append(dict(model=a[0],function=a[1],name=s,interfaces=ids))
        elif op==16:check(len(a)>=2,'complete execution mode');modes.append(a)
        elif op==17:check(len(a)==1,'complete capability');capabilities.append(a[0])
        elif op==71:
            check(len(a)>=2,'complete decoration');ident(a[0]);d=dec.setdefault(a[0],{});check(a[1] not in d,'unique decoration');d[a[1]]=a[2:]
        elif op==72:
            check(len(a)>=3,'complete member decoration');ident(a[0]);d=members.setdefault(a[0],{}).setdefault(a[1],{});check(a[2] not in d,'unique member decoration');d[a[2]]=a[3:]
        elif op in (19,20,21,22,23,24,25,26,27,28,29,30,32,33):
            minimum={19:1,20:1,21:3,22:2,23:3,24:3,25:8,26:1,27:2,28:3,29:2,30:1,32:3,33:2}[op]
            check(len(a)>=minimum,'complete type declaration');ident(a[0]);check(a[0] not in types,'unique type ID');types[a[0]]=(op,a[1:])
        elif op==43:
            check(len(a)>=3,'complete constant');ident(a[1]);check(a[1] not in constants,'unique constant ID');constants[a[1]]=(a[0],a[2:])
        elif op==54:
            check(len(a)==4 and not inside,'complete unnested function');ident(a[1]);check(a[1] not in functions,'unique function ID');functions[a[1]]=(a[0],a[3]);inside=True
        elif op==56:check(not a and inside,'matching function end');inside=False
        elif op==59:
            check(len(a) in (3,4),'complete variable');ident(a[1]);check(a[1] not in variables,'unique variable ID');variables[a[1]]=(a[0],a[2],not inside)
        count_instructions+=1;at+=count
    check(not inside and len(entries)==1,'complete module with one source entry');entry=entries[0]
    check((entry['model'],entry['name'])==(0 if stage=='vertex' else 4,'main') and entry['function'] in functions,'exact source stage/main')
    ret,signature=functions[entry['function']];check(ty(ret)==(19,()) and ty(signature)==(33,(ret,)),'void parameterless main')
    check(memory==[(0,1)] and capabilities==[1],'logical GLSL450 memory and Shader capability only')
    check(modes==([(entry['function'],7)] if stage=='fragment' else []),'source execution mode; fragment upper-left only, no synthetic depth mode')
    globals_={i:v for i,v in variables.items() if v[2]}
    expected_entry={i for i,v in globals_.items() if w[1]>=0x10400 or v[1] in (1,3)}
    check(set(entry['interfaces'])==expected_entry,'complete entry global interface ID list')
    def source_type(i):
        op,a=ty(i)
        if (op,a)==(22,(32,)):return 'float'
        if (op,a)==(21,(32,1)):return 'int'
        if op==23 and len(a)==2 and a[1] in (2,3,4):
            scalar=source_type(a[0]);check(scalar in ('float','int'),'closed vector scalar');return ('vec' if scalar=='float' else 'ivec')+str(a[1])
        if op==24 and len(a)==2 and a[1]==4 and source_type(a[0])=='vec4':return 'mat4'
        raise ValueError('unsupported original UI SPIR-V source type')
    locations=[];samplers=[];blocks=[];builtins=[]
    for i,(pointer,storage,_) in globals_.items():
        op,args=ty(pointer);check(op==32 and len(args)==2 and args[0]==storage,'pointer variable storage agreement');target=args[1];d=dec.get(i,{})
        if storage in (1,3) and 30 in d:
            check(set(d)=={30} and len(d[30])==1,'plain original smooth location only')
            locations.append(dict(name=names.get(i),type=source_type(target),qualifier='in' if storage==1 else 'out',location=d[30][0],interpolation='smooth'))
        elif storage==0:
            check(set(d)=={33,34} and len(d[33])==len(d[34])==1,'explicit combined sampler set/binding')
            op,a=ty(target);check(op==27 and len(a)==1,'combined sampled image');op,a=ty(a[0])
            check(op==25 and len(a)==7 and ty(a[0])==(22,(32,)) and a[1:]==(1,0,0,0,1,0),'float32 nondepth nonarray single-sample 2D sampled image')
            samplers.append(dict(name=names.get(i),set=d[34][0],binding=d[33][0],type='sampler2D'))
        elif storage==2:
            check(set(d)=={33,34} and len(d[33])==len(d[34])==1 and dec.get(target)=={2:()},'explicit UBO descriptor and Block struct')
            op,a=ty(target);expected=model['uniform_block'];check(op==30 and len(a)==len(expected['members']),'full original uniform member count')
            check(names.get(target)==expected['name'],'uniform block source type name')
            md=members.get(target,{});check(set(md)==set(range(len(a))),'complete member layout decoration set');actual=[]
            for j,(type_id,e) in enumerate(zip(a,expected['members'])):
                ds=md[j];want={35:(e['offset'],)}
                if e['type']=='mat4':want.update({5:(),7:(16,)})
                check(ds==want and member_names.get((target,j))==e['name'] and source_type(type_id)==e['type'],'exact std140 member name/type/offset/column-major/stride')
                actual.append(dict(name=e['name'],type=e['type'],offset=e['offset'],matrix_stride=e['matrix_stride'],column_major=e['column_major']))
            blocks.append(dict(name=names[target],set=d[34][0],binding=d[33][0],size=expected['size'],members=actual))
        else:
            check(stage=='vertex' and storage==3 and not d and dec.get(target)=={2:()},'only original vertex builtin block remains')
            op,a=ty(target);check(op==30 and len(a)==4 and members.get(target)=={j:{11:(v,)} for j,v in enumerate((0,1,3,4))},'exact vertex builtin block')
            check(source_type(a[0])=='vec4' and source_type(a[1])=='float','Position/PointSize builtin types')
            for array_id in a[2:]:
                op,array=ty(array_id);check(op==28 and len(array)==2 and source_type(array[0])=='float','float builtin arrays')
                c=constants.get(array[1]);check(c is not None and c[1]==(1,) and ty(c[0])[0]==21 and ty(c[0])[1][0]==32,'one-element builtin arrays')
            builtins.append(dict(storage='out',members=['Position','PointSize','ClipDistance[1]','CullDistance[1]']))
    key=lambda r:(r['qualifier'],r['location'],r['name'])
    expected_locations=model['stages'][stage]['interface'];check(sorted(locations,key=key)==sorted(expected_locations,key=key),'full user input/output source interface')
    expected_samplers=[dict(name=s['name'],set=s['set'],binding=s['binding'],type=s['type']) for s in model['samplers'] if stage in s['stages']]
    check(sorted(samplers,key=lambda s:s['name'])==sorted(expected_samplers,key=lambda s:s['name']),'all original sampler resource descriptors')
    u=model['uniform_block'];check(len(blocks)==1 and (blocks[0]['set'],blocks[0]['binding'])==(u['set'],u['binding']),'one exact shared UBO descriptor')
    check(len(builtins)==(1 if stage=='vertex' else 0),'only one expected vertex builtin block')
    return dict(source_interface_closed=True,structurally_checked=True,independent_validation=False,stage=stage,version=w[1],bound=w[3],instructions=count_instructions,
        entry=entry,locations=sorted(locations,key=key),samplers=samplers,uniform_blocks=blocks,builtins=builtins,
        arithmetic_execution_verified=False,coordinate_or_pipeline_equivalence_verified=False)
