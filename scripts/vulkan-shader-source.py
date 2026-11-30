"""Source-bound original blit shader translation/build tool; no game runtime.

The initial profile accepts the original two-stage blit_screen interface. It
changes version/interface declarations, keeps main bodies token-identical and
derives the quad/vertex layout/index order from supplied original Classfiles.
It neither creates an OpenGL capability nor implements a Vulkan draw provider.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,struct,subprocess,zipfile

ROOT=Path(__file__).resolve().parents[1]
PROFILE='minecraft-core-blit-screen-v1'
RS='com/mojang/blaze3d/systems/RenderSystem'
GM='com/mojang/blaze3d/platform/GlStateManager'
def check(v,message):
    if not v:raise ValueError(message)
def digest(b):return dict(size=len(b),sha256=hashlib.sha256(b).hexdigest())
def artifact(p):
    p=Path(p).resolve();return dict(path=str(p),digest=digest(p.read_bytes()))
def parser():
    s=importlib.util.spec_from_file_location('vulkan_shader_original_Class_parser',ROOT/'scripts/verify-translation-ir.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def tokens(text):
    """Finite source profile, not a general GLSL preprocessor/compiler."""
    check(type(text)is str and '\0'not in text,'GLSL text required')
    text=re.sub(r'/\*.*?\*/|//[^\n]*',' ',text,flags=re.S)
    return re.findall(r'[A-Za-z_]\w*|\d+(?:\.\d+)?|[^\s]',text)
def main_tokens(text):
    m=re.search(r'\bvoid\s+main\s*\(\s*\)\s*\{',text)
    check(m is not None,'Unique source main required')
    body=text[m.start():];check(tokens(body).count('main')==1,'Unique source main required');return tokens(body)
def translate_stages(vertex,fragment):
    """Only qualifier/version changes; source expressions are never replaced."""
    check(type(vertex)is bytes and type(fragment)is bytes,'Original GLSL bytes required')
    v,f=vertex.decode('utf-8'),fragment.decode('utf-8')
    expected_v='void main(){vec2 screenPos=Position.xy*2.0-1.0;gl_Position=vec4(screenPos.x,screenPos.y,1.0,1.0);texCoord=Position.xy;}'
    expected_f='void main(){fragColor=texture(DiffuseSampler,texCoord);}'
    check(main_tokens(v)==tokens(expected_v)and main_tokens(f)==tokens(expected_f),'Unsupported blit arithmetic/depth/sample profile')
    specifications=[(v,[('in vec3 Position;', 'layout(location = 0) in vec3 Position;'),
                       ('out vec2 texCoord;', 'layout(location = 0) out vec2 texCoord;')]),
                    (f,[('uniform sampler2D DiffuseSampler;', 'layout(set = 0, binding = 0) uniform sampler2D DiffuseSampler;'),
                       ('in vec2 texCoord;', 'layout(location = 0) in vec2 texCoord;'),
                       ('out vec4 fragColor;', 'layout(location = 0) out vec4 fragColor;')])]
    result=[]
    for original,declarations in specifications:
        expected=['#','version','150']+sum((tokens(a)for a,_ in declarations),[])+main_tokens(original)
        check(tokens(original)==expected,'Unsupported GLSL directive/declaration/interface')
        out,n=re.subn(r'(?m)^\s*#\s*version\s+150\s*$', '#version 450',original)
        check(n==1,'Unique source version directive required')
        for a,b in declarations:
            pattern=r'\b'+r'\s+'.join(a.rstrip(';').split())+r'\s*;'
            out,n=re.subn(pattern,b,out);check(n==1,'Unique source declaration required')
        check(main_tokens(out)==main_tokens(original),'Source main changed')
        result.append(out)
    return dict(vertex=result[0],fragment=result[1])
def _int(op,source):
    code=op['opcode'];operand=op['operand']
    if 2<=code<=8:return code-3
    if code in(16,17):return operand['Immediate']
    if code in(18,19):
        value=source.symbol(operand['Constant']);check('Int'in value,'Original integer required');return value['Int']
    raise ValueError('Original integral constant required')
def _string(op,source):
    check(op['opcode']in(18,19),'Original string required');v=source.symbol(op['operand']['Constant'])
    check('StringUtf16'in v,'Original string required');return ''.join(chr(n)for n in v['StringUtf16'])
def _method(source,slot,IR):
    check(type(slot)is int and 0<=slot<len(source.methods),'Original method slot required')
    m=source.methods[slot];b=source.code(m);check(b is not None,'Original Java Code required')
    return m,b,list(IR.stream(b['bytes']))
def _clinit(source,IR):
    slots=[i for i,m in enumerate(source.methods)if m['name']=='<clinit>'and m['descriptor']=='()V']
    check(len(slots)==1,'Original class initializer required');return _method(source,slots[0],IR)
def draw_contract(draw_raw,draw_slot,format_raw,element_raw,type_raw,render_system_raw,mode_raw):
    """Read original Class/Code/CP, not caller-supplied ready/selected flags."""
    IR=parser();draw,formats,elements,types,rs,modes=[IR.Source(raw)for raw in(draw_raw,format_raw,element_raw,type_raw,render_system_raw,mode_raw)]
    check(rs.name==RS,'Original RenderSystem source required')
    method,body,ops=_method(draw,draw_slot,IR)
    check(method['access']==2 and method['descriptor']=='(IIZ)V','Original private blit method signature required')
    vertices=[];vertex_pcs=[]
    for i,o in enumerate(ops):
        if o['opcode']==182:
            member=draw.member(o['operand']['Constant'])
            if member['descriptor'].startswith('(FFF)L'):
                previous=ops[i-3:i];check(len(previous)==3 and all(11<=x['opcode']<=13 for x in previous),'Original constant quad vertices required')
                vertices.append([float(x['opcode']-11)for x in previous]);vertex_pcs.append(o['pc'])
    check(vertices==[[0.,0.,0.],[1.,0.,0.],[1.,1.,0.],[0.,1.,0.]],'Original source quad order changed')
    begin=[]
    for i,o in enumerate(ops):
        if o['opcode']!=182 or i<2:continue
        prev=ops[i-2:i]
        if all(x['opcode']==178 for x in prev):
            fields=[draw.member(x['operand']['Constant'])for x in prev]
            if fields[1]['owner']==formats.name:begin.append((o,fields))
    check(len(begin)==1,'Source quad format binding required');begin_op,fields=begin[0];format_field=fields[1]['name']
    check(fields[0]['owner']==modes.name,'Original source topology Class differs')
    _,_,mode_ops=_clinit(modes,IR);quad=None
    for i,o in enumerate(mode_ops):
        if o['opcode']==183 and modes.member(o['operand']['Constant'])['owner']==modes.name:
            a=mode_ops[i-6:i]
            if len(a)==6 and _string(a[0],modes)=='QUADS':
                check(mode_ops[i+1]['opcode']==179,'Original mode publication required')
                quad=dict(field=modes.member(mode_ops[i+1]['operand']['Constant'])['name'],values=[_int(v,modes)for v in a[1:]])
    check(quad is not None and fields[0]['name']==quad['field']and quad['values'][1:]==[4,4,4,0],'Original QUADS source mode required')
    # Read the original element type enum's byte size and GL numeric type.
    _,_,enum_ops=_clinit(types,IR);numeric={}
    for i,o in enumerate(enum_ops):
        if o['opcode']==183 and types.member(o['operand']['Constant'])['owner']==types.name:
            a=enum_ops[i-5:i];check(len(a)==5,'Source numeric enum constructor required')
            next_op=enum_ops[i+1];check(next_op['opcode']==179,'Source numeric enum publication required')
            numeric[types.member(next_op['operand']['Constant'])['name']]=dict(name=_string(a[0],types),bytes=_int(a[2],types),GL_type=_int(a[4],types))
    _,_,element_ops=_clinit(elements,IR);element_rows={}
    for i,o in enumerate(element_ops):
        if o['opcode']==184 and elements.member(o['operand']['Constant'])['descriptor'].endswith(')L'+elements.name+';'):
            a=element_ops[i-5:i];check(len(a)==5 and a[2]['opcode']==a[3]['opcode']==178,'Source element registration required')
            ty=elements.member(a[2]['operand']['Constant']);check(ty['owner']==types.name and ty['name']in numeric,'Element numeric type source differs')
            next_op=element_ops[i+1];check(next_op['opcode']==179,'Element source field publication required')
            element_rows[elements.member(next_op['operand']['Constant'])['name']]=dict(numeric[ty['name']],components=_int(a[4],elements),declaration_PC=o['pc'])
    _,_,format_ops=_clinit(formats,IR);attributes=[];pending_name=None;found=None
    for i,o in enumerate(format_ops):
        if o['opcode']==184:attributes=[];pending_name=None
        elif o['opcode']in(18,19):pending_name=_string(o,formats)
        elif o['opcode']==178:
            field=formats.member(o['operand']['Constant'])
            if field['owner']==elements.name:
                check(pending_name is not None and field['name']in element_rows,'Format element source required')
                attributes.append(dict(element_rows[field['name']],attribute=pending_name,offset=sum(a['bytes']*a['components']for a in attributes)))
                pending_name=None
        elif o['opcode']==179 and formats.member(o['operand']['Constant'])['name']==format_field:
            found=list(attributes);break
    check(found is not None and len(found)==1 and found[0]['attribute']=='Position'and found[0]['name']=='FLOAT'and
          found[0]['bytes']==4 and found[0]['components']==3 and found[0]['GL_type']==5126,'Original POSITION float3 format required')
    # Bind sharedSequentialQuad's actual bootstrap implementation, then read
    # the six original IntConsumer offsets, preserving the quad diagonal.
    _,_,rsops=_clinit(rs,IR);dynamic=None
    for i,o in enumerate(rsops):
        if o['opcode']==179 and rs.member(o['operand']['Constant'])['name']=='sharedSequentialQuad':
            candidates=[x for x in rsops[max(0,i-7):i]if x['opcode']==186];check(len(candidates)==1,'Original quad index bootstrap required');dynamic=candidates[0]
    check(dynamic is not None,'Original shared quad index source required')
    site=rs.symbol(dynamic['operand']['Constant'])['InvokeDynamic'];handles=[]
    for arg in site['arguments']:
        if rs.cp[arg][0]==15:handles.append(rs.symbol(arg)['Handle'])
    check(len(handles)==1 and handles[0]['owner']==rs.name,'Original quad index implementation required')
    h=handles[0];slots=[i for i,m in enumerate(rs.methods)if(m['name'],m['descriptor'])==(h['name'],h['descriptor'])]
    check(len(slots)==1,'Unique original quad index implementation required');_,index_body,index_ops=_method(rs,slots[0],IR);indices=[]
    signature=IR.descriptor(h['descriptor'])
    check(len(signature['parameters'])==2 and signature['parameters'][1]=='Int'and signature['result']=='Void'and
          'Object'in signature['parameters'][0],'Original index-consumer descriptor required')
    consumer=signature['parameters'][0]['Object']
    for i,o in enumerate(index_ops):
        if o['opcode']==185:
            t=rs.member(o['operand']['Interface']['constant']);check(t==dict(owner=consumer,name='accept',descriptor='(I)V',interface=True),'Original index consumer required')
            check(index_ops[i-1]['opcode']==96,'Original base+offset index expression required');indices.append(_int(index_ops[i-2],rs))
    check(indices==[0,1,2,2,3,0],'Original quad index order changed')
    class_bytes=dict(draw=draw_raw,formats=format_raw,elements=element_raw,numeric_types=type_raw,render_system=render_system_raw,topology_modes=mode_raw)
    return dict(schema='original_blit_draw_contract_v1',classes={k:digest(v)for k,v in class_bytes.items()},original_Class=draw.name,
        declared_slot=draw_slot,original_name=method['name'],descriptor=method['descriptor'],Code=digest(body['bytes']),
        vertices=vertices,vertex_call_PCs=vertex_pcs,indices=indices,index_Code=digest(index_body['bytes']),
        format_class=formats.name,format_field=format_field,attributes=found,stride=12,source_topology_field=fields[0],source_QUADS=quad,
        Vulkan_topology='VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST',Vulkan_format='VK_FORMAT_R32G32B32_SFLOAT',
        original_draw_or_shader_execution=False)
def project(program_json,vertex,fragment,contract):
    def unique(pairs):
        value={}
        for k,v in pairs:check(k not in value,'Duplicate source JSON key');value[k]=v
        return value
    p=json.loads(program_json,object_pairs_hook=unique)
    check(p==dict(vertex='blit_screen',fragment='blit_screen',samplers=[dict(name='DiffuseSampler')],uniforms=[]),'Unsupported source program JSON/profile')
    check(contract['schema']=='original_blit_draw_contract_v1'and contract['stride']==12 and contract['indices']==[0,1,2,2,3,0],'Original draw source contract required')
    stages=translate_stages(vertex,fragment)
    return dict(schema='vulkan_original_shader_source_v1',profile=PROFILE,original_program='blit_screen',source=dict(program=digest(program_json),vertex=digest(vertex),fragment=digest(fragment)),
        draw=contract,stages=stages,descriptors=[dict(set=0,binding=0,name='DiffuseSampler',kind='combined_image_sampler',stages=['fragment'])],
        vertex_attributes=[dict(location=0,binding=0,offset=0,format='VK_FORMAT_R32G32B32_SFLOAT',stride=12)],
        uniforms=[],push_constants=[],target_env='vulkan1.2',main_arithmetic_token_equal=True,
        depth_policy='Original blit emits z=w=1; no general GL depth conversion claimed',
        Y_policy='No shader Y edit. Rendered-frame owner must explicitly map original logical framebuffer rows to surface viewport; no global blind flip',
        state_source_required=True,Java_adapter_installed=False,Vulkan_draw_provider_implemented=False,game_frame_completed=False)
def _spv_string(words):return struct.pack('<'+'I'*len(words),*words).split(b'\0',1)[0].decode('utf-8')
def reflect_spirv(raw,stage):
    """Close this finite source interface; NOT a general SPIR-V validator."""
    check(stage in('vertex','fragment'),'Supported shader stage required')
    check(len(raw)>=20 and len(raw)%4==0,'SPIR-V complete DWORD stream required');w=struct.unpack('<'+'I'*(len(raw)//4),raw)
    check(w[0]==0x07230203 and w[1]in(0x10000,0x10100,0x10200,0x10300,0x10400,0x10500)and 1<w[3]<=1048576 and w[4]==0,'SPIR-V Vulkan1.2 header required')
    names={};dec={};members={};types={};variables={};constants={};functions={};entries=[];at=5;instructions=0;inside=False
    def ident(i):check(0<i<w[3],'SPIR-V ID outside declared bound')
    def literal(a):
        b=struct.pack('<'+'I'*len(a),*a);end=b.find(b'\0');check(end>=0,'Terminated SPIR-V literal string required')
        count=(end+4)//4;check(not any(b[end:count*4]),'SPIR-V string padding must be zero')
        return b[:end].decode('utf-8'),count
    def typename(i):ident(i);check(i in types,'Defined SPIR-V type required');return types[i]
    def vec(ty,count):
        t=typename(ty);return t[0]==23 and len(t[1])==2 and t[1][1]==count and typename(t[1][0])==(22,(32,))
    while at<len(w):
        count,op=w[at]>>16,w[at]&65535;check(count>0 and at+count<=len(w),'Truncated/zero SPIR-V instruction')
        a=w[at+1:at+count]
        if op==5:
            check(len(a)>=2,'Complete OpName required');ident(a[0]);name,n=literal(a[1:]);check(n==len(a)-1,'OpName trailing data');names[a[0]]=name
        elif op==15:
            check(len(a)>=3,'Complete OpEntryPoint required');ident(a[1]);name,n=literal(a[2:]);ids=a[2+n:]
            check(len(set(ids))==len(ids),'Duplicate entry interface ID');entries.append(dict(model=a[0],function=a[1],name=name,interfaces=ids))
        elif op==71:
            check(len(a)>=2,'Complete OpDecorate required');ident(a[0]);d=dec.setdefault(a[0],{})
            check(a[1]not in d,'Duplicate SPIR-V decoration');d[a[1]]=a[2:]
        elif op==72:
            check(len(a)>=3,'Complete OpMemberDecorate required');ident(a[0]);d=members.setdefault(a[0],{}).setdefault(a[1],{})
            check(a[2]not in d,'Duplicate SPIR-V member decoration');d[a[2]]=a[3:]
        elif op in(19,21,22,23,25,27,28,30,32,33):
            minimum={19:1,21:3,22:2,23:3,25:8,27:2,28:3,30:1,32:3,33:2}[op]
            check(len(a)>=minimum,'Complete SPIR-V type declaration required');ident(a[0]);check(a[0]not in types,'Duplicate SPIR-V type ID');types[a[0]]=(op,a[1:])
        elif op==43:
            check(len(a)>=3,'Complete OpConstant required');ident(a[1]);constants[a[1]]=(a[0],a[2:])
        elif op==54:
            check(len(a)==4 and not inside,'Complete unnested OpFunction required');ident(a[1]);check(a[1]not in functions,'Duplicate function ID')
            functions[a[1]]=(a[0],a[3]);inside=True
        elif op==56:
            check(not a and inside,'Matching OpFunctionEnd required');inside=False
        elif op==59:
            check(len(a)in(3,4),'Complete OpVariable required');ident(a[1]);check(a[1]not in variables,'Duplicate variable ID')
            variables[a[1]]=(a[0],a[2],not inside)
        instructions+=1;at+=count
    check(not inside and len(entries)==1 and (entries[0]['model'],entries[0]['name'])==(0 if stage=='vertex'else 4,'main'),'SPIR-V stage/entry point changed')
    entry=entries[0];check(entry['function']in functions,'Entry must identify an actual function')
    ret,fn=functions[entry['function']]
    check(typename(ret)==(19,())and typename(fn)==(33,(ret,)),'Source main must be a void function without parameters')
    globals_={i:v for i,v in variables.items()if v[2]};expected_ids={i for i,v in globals_.items()if w[1]>=0x10400 or v[1]in(1,3)}
    check(set(entry['interfaces'])==expected_ids,'Entry interface ID list differs from source globals')
    for i in entry['interfaces']:ident(i);check(i in globals_,'Entry interface must name a global OpVariable')
    located={};resources={};builtins=[]
    for variable,(ty,storage,_)in globals_.items():
        d=dec.get(variable,{});ptr=typename(ty)
        check(ptr[0]==32 and ptr[1][0]==storage,'Variable pointer storage class differs');target=typename(ptr[1][1])
        if 30 in d:
            check(set(d)=={30}and len(d[30])==1 and storage in(1,3)and target[0]==23,'Expected source user interface decorations')
            check(vec(ptr[1][1],target[1][1]),'Expected source float32 interface');key=(storage,names.get(variable));check(key not in located,'Duplicate source user interface')
            located[key]=(d[30][0],target[1][1])
        elif storage==0:
            check(set(d)=={33,34}and len(d[33])==len(d[34])==1 and target[0]==27 and len(target[1])==1,'Source combined sampler required')
            image=typename(target[1][0])
            check(image[0]==25 and len(image[1])==7 and image[1][1:]==(1,0,0,0,1,0)and typename(image[1][0])==(22,(32,)),
                  'Source sampler must be float32 non-depth non-array single-sample 2D sampled image')
            name=names.get(variable);check(name not in resources,'Duplicate source sampler');resources[name]=(d[34][0],d[33][0])
        else:
            check(stage=='vertex'and storage==3 and not d and target[0]==30 and len(target[1])==4 and
                  dec.get(ptr[1][1])=={2:()},'Only the original vertex builtin block is admitted')
            md=members.get(ptr[1][1],{});check(md=={i:{11:(b,)}for i,b in enumerate((0,1,3,4))},'Source vertex BuiltIn member list differs')
            check(vec(target[1][0],4)and typename(target[1][1])==(22,(32,)),'Source Position/PointSize builtin types differ')
            for array_id in target[1][2:]:
                array=typename(array_id);check(array[0]==28 and len(array[1])==2 and typename(array[1][0])==(22,(32,)),'Source builtin float array required')
                c=constants.get(array[1][1]);check(c is not None and c[1]==(1,)and typename(c[0])[0]==21 and typename(c[0])[1][0]==32,'Source builtin array length must be one')
            builtins.append(dict(variable_id=variable,members=['Position','PointSize','ClipDistance[1]','CullDistance[1]']))
    expected={(1,'Position'):(0,3),(3,'texCoord'):(0,2)}if stage=='vertex'else{(1,'texCoord'):(0,2),(3,'fragColor'):(0,4)}
    check(located==expected and resources==({}if stage=='vertex'else{'DiffuseSampler':(0,0)})and len(builtins)==(1 if stage=='vertex'else 0),'SPIR-V source interface/descriptor mismatch')
    return dict(structurally_checked=True,independent_validation=False,version=w[1],bound=w[3],instructions=instructions,
        source_interface_closed=True,entry=dict(entry,interfaces=list(entry['interfaces'])),builtins=builtins,
        locations=[dict(storage=k[0],name=k[1],location=v[0],components=v[1])for k,v in sorted(located.items())],resources=resources)
def build(*,jar,expected_jar_sha256,draw_class,draw_slot,format_class,element_class,type_class,mode_class,compiler,output,validator=None):
    """Explicit CLI build tool, suitable for later automatic startup use."""
    jar,compiler=Path(jar).resolve(),Path(compiler).resolve();output=Path(output).resolve()
    check(any(output.is_relative_to(ROOT/d)for d in('.boom','target','dist'))and not output.exists(),'Fresh ignored project output required')
    check(artifact(jar)['digest']['sha256']==expected_jar_sha256,'Locked original client jar changed')
    for n in(draw_class,format_class,element_class,type_class,mode_class):check(re.fullmatch(r'[A-Za-z_$/][A-Za-z_0-9$/]*',n),'Original class name required')
    before=[artifact(p)for p in(__file__,ROOT/'scripts/verify-translation-ir.py',jar,compiler)]
    if validator:before.append(artifact(validator))
    with zipfile.ZipFile(jar)as z:
        contract=draw_contract(*[z.read(n+'.class')for n in(draw_class,)],draw_slot,*[z.read(n+'.class')for n in(format_class,element_class,type_class,RS,mode_class)])
        entry='assets/minecraft/shaders/core/blit_screen.'
        model=project(z.read(entry+'json'),z.read(entry+'vsh'),z.read(entry+'fsh'),contract)
    output.mkdir(parents=True)
    def save(p,x):
        with p.open('x',encoding='utf-8',newline='\n')as f:f.write(x if isinstance(x,str)else json.dumps(x,indent=2)+'\n')
        return artifact(p)
    save(output/'source-model.json',model);units=[]
    for stage,ext in(('vertex','vert'),('fragment','frag')):
        binaries=[];reflections=[]
        for mode in('actual','canonical'):
            p=output/(mode+'-'+stage);p.mkdir();source=p/('blit_screen.'+ext);spv=p/'shader.spv';save(source,model['stages'][stage])
            command=[str(compiler),'-V','--target-env','vulkan1.2','--spirv-val','-S',ext,'-e','main','-o',str(spv),str(source)]
            save(p/'command.json',command)
            with(p/'compiler.log').open('xb')as log:r=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
            check(r.returncode==0,'Original shader compile failed: '+str(p/'compiler.log'))
            binaries.append(spv.read_bytes());reflections.append(reflect_spirv(binaries[-1],stage))
            if validator:
                cmd=[str(Path(validator).resolve()),'--target-env','vulkan1.2',str(spv)]
                save(p/'validator-command.json',cmd)
                with(p/'validator.log').open('xb')as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
                check(r.returncode==0,'Independent SPIR-V validation failed')
        check(binaries[0]==binaries[1]and reflections[0]==reflections[1],'Original shader pair differs')
        units.append(dict(stage=stage,source=artifact(output/('actual-'+stage)/('blit_screen.'+ext)),SPIRV=artifact(output/('actual-'+stage)/'shader.spv'),
            canonical_SPIRV=artifact(output/('canonical-'+stage)/'shader.spv'),reflection=reflections[0],integrated_glslang_SPIRV_Tools_validation=True,independent_SPIRV_validation=bool(validator)))
    check(before==[artifact(r['path'])for r in before],'Shader build input changed')
    cache_key=hashlib.sha256(json.dumps(dict(model=model,compiler=artifact(compiler),source_API=before[0],target_env='vulkan1.2'),sort_keys=True).encode()).hexdigest()
    manifest=save(output/'manifest.json',dict(schema='vulkan_original_shader_build_v1',verified=True,profile=PROFILE,units=units,source_model=artifact(output/'source-model.json'),
        inputs=before,cache_key=cache_key,complete_actual_canonical_SPIRV_equal=True,main_tokens_preserved=True,
        integrated_glslang_SPIRV_Tools_validation=True,independent_SPIRV_validation=bool(validator),GLSL_compiler_not_game_runtime=True,startup_automatic_integration=False,
        Vulkan_pipeline_or_native_draw_executed=False,original_Java_draw_executed=False,full_game_ready=False))
    return manifest
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('jar','compiler','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--expected-jar-sha256',required=True);p.add_argument('--validator',type=Path)
    for name in('draw-class','format-class','element-class','type-class','mode-class'):p.add_argument('--'+name,required=True)
    p.add_argument('--draw-slot',type=int,required=True)
    a=p.parse_args();print(json.dumps(build(**vars(a))))
