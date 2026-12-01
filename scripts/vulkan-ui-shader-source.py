"""Source-bound original1.21.1 seven-UI-program Vulkan GLSL projection.

Build tooling only. Parses original archive Class/Code, resource JSON, GLSL and
includes, retaining all function tokens. It emits no game/native runtime and
does not enable a Java uniform/resource/state adapter or a completed GUI draw.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import math
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'scripts/verify-translation-ir.py').exists())
PROFILE='minecraft-1.21.1-original-seven-UI-shaders-v1'
PROGRAMS=('rendertype_gui','rendertype_gui_overlay','position','position_color','position_tex','position_tex_color','rendertype_text')
CLIENT_JAR_SHA256='499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99'
CLIENT_INPUT='b3f1a34097ddbff273a5e504066309fb8e2afe17a65d74a159a47350f4913fef'
CLIENT_CLASSES='6df5b371a7e78fff642322cb171d1a7ac8cac2e0af2134e8bcdeb331281effd3'
CLIENT_NAMESPACE_SHA256='a38a63547b853f48c1984dab955732903e75e6b5bb6bb44d9db1303fbfc2123a'
CLASS_NAMES=('ges','gfn','gfn$1','fbg','fbo','fbo$a','fbo$b','fbn$a','faz','fap','com/mojang/blaze3d/systems/RenderSystem')
RS='com/mojang/blaze3d/systems/RenderSystem'
RESOURCE_PREFIX='assets/minecraft/shaders/'
# Original byte identities are appended by the ignored input-seal helper below;
# the final formal module contains only identities, never copied game resources.
ORIGINAL_IDENTITIES = {'classes': {'com/mojang/blaze3d/systems/RenderSystem': {'sha256': '9cc9c832a9d4b5aa71515a31583853f6b9e9ffc0f4258bd1d7568bb7178325dc',
                                                         'size': 26319},
             'fap': {'sha256': '1316ca822e8837f695aa59e905d1b1bcc6d017db8ea0c654b429e174afab8681', 'size': 5930},
             'faz': {'sha256': '4094806c8974a036e0a4ac98653d4c5835f8ba04fd3153b23a3308d5a80ec35b', 'size': 10992},
             'fbg': {'sha256': 'a5fbadd93e10e7ed2b163d9648a958de503363efcb536421226f5fc13d890ac9', 'size': 1626},
             'fbn$a': {'sha256': '7d807c9eb0e5d88c0cdbf2e45a1819518db96277bef1c053f08a85b7b9ddd508', 'size': 2244},
             'fbo': {'sha256': 'ab333f6acd47305b6d80b68860b73e3469835350e60cbb770552c59dcca6f6a9', 'size': 5048},
             'fbo$a': {'sha256': '2610ffa0e68353e1f4e406e1935d38d7d8f96e8f097186d94f3fa8f3dc81be83', 'size': 1860},
             'fbo$b': {'sha256': '18e28785f63e047a8918f91a18f2b934b9d10b1394e3cd7567e007c8a627b355', 'size': 2923},
             'ges': {'sha256': '6d06ac777222679cec672db3eccbcbe8815bcd357f98920c6892e16a850d0076', 'size': 42340},
             'gfn': {'sha256': '78fea0067c9dc2c431ab51b8da2b4bda3b16c95f414274ec0c3b27ea30a81e77', 'size': 13865},
             'gfn$1': {'sha256': '340edab14d266f4925b8a906c7e6f225f3bbc4e24e461128bd84748b2637a0e0', 'size': 2464}},
 'resources': {'assets/minecraft/shaders/core/position.fsh': {'sha256': '525ffe083a2dee3f1a6e10e902a7b2b8007ad69ab2dbd199e4471e878262ec7f',
                                                              'size': 288},
               'assets/minecraft/shaders/core/position.json': {'sha256': '7922d4dbb4e3295bc87ec5930efc78c68ffaf2e68a4aa3faa3e5041b230947c1',
                                                               'size': 859},
               'assets/minecraft/shaders/core/position.vsh': {'sha256': '46f7ac69cae536b57eb5a7983cba795343b1d1a8410cea8ea7d80073047463d4',
                                                              'size': 292},
               'assets/minecraft/shaders/core/position_color.fsh': {'sha256': '173beea081a2a539cf78d3fc69f3bfaf294fa7887153dcf38868e021070dc26a',
                                                                    'size': 222},
               'assets/minecraft/shaders/core/position_color.json': {'sha256': 'b97d7efd437c67cc3021aa091cd1960149a943135064e61b01a7cae068e26b61',
                                                                     'size': 542},
               'assets/minecraft/shaders/core/position_color.vsh': {'sha256': '06bbdee533b943002342c17dd598ea804f083efe6a8c90873e211107f886a1a5',
                                                                    'size': 227},
               'assets/minecraft/shaders/core/position_tex.fsh': {'sha256': '07a6a1508ff305cdaf34f03b1e186ac4dfc12fff8fe9f97677e2eeffb36cef22',
                                                                  'size': 266},
               'assets/minecraft/shaders/core/position_tex.json': {'sha256': '73fbf0a3178514907520e9e380cd1e1cf6d3c75272f45a0128c777ad181c3183',
                                                                   'size': 569},
               'assets/minecraft/shaders/core/position_tex.vsh': {'sha256': '9a029736938d0e93ae8178acd911ac04dba796f0c27ae29d0bb110ece0af745d',
                                                                  'size': 219},
               'assets/minecraft/shaders/core/position_tex_color.fsh': {'sha256': 'b13d5eb9a77ccc8edd4e42300edec4da941c234fb10b8f4979e141420ac44f47',
                                                                        'size': 300},
               'assets/minecraft/shaders/core/position_tex_color.json': {'sha256': 'f4dab32e282ba813e5af00c9a9bf1cbd4699761c3cd7165a6b300606e1ee457b',
                                                                         'size': 581},
               'assets/minecraft/shaders/core/position_tex_color.vsh': {'sha256': 'f49ef060bb74ae5339219382ffa33baa56aad6603ad6b9e18618181665ed992a',
                                                                        'size': 281},
               'assets/minecraft/shaders/core/rendertype_gui.fsh': {'sha256': '173beea081a2a539cf78d3fc69f3bfaf294fa7887153dcf38868e021070dc26a',
                                                                    'size': 222},
               'assets/minecraft/shaders/core/rendertype_gui.json': {'sha256': '0260d7e5b559769d525774703f2dc42cbe8b6132001a1ef610c9ddebfe59ab55',
                                                                     'size': 542},
               'assets/minecraft/shaders/core/rendertype_gui.vsh': {'sha256': '06bbdee533b943002342c17dd598ea804f083efe6a8c90873e211107f886a1a5',
                                                                    'size': 227},
               'assets/minecraft/shaders/core/rendertype_gui_overlay.fsh': {'sha256': '173beea081a2a539cf78d3fc69f3bfaf294fa7887153dcf38868e021070dc26a',
                                                                            'size': 222},
               'assets/minecraft/shaders/core/rendertype_gui_overlay.json': {'sha256': '8363fd5237d1218eef13ede99713011584d21b2f3c1cdebd66e1ad5c3c879106',
                                                                             'size': 558},
               'assets/minecraft/shaders/core/rendertype_gui_overlay.vsh': {'sha256': '06bbdee533b943002342c17dd598ea804f083efe6a8c90873e211107f886a1a5',
                                                                            'size': 227},
               'assets/minecraft/shaders/core/rendertype_text.fsh': {'sha256': 'e2cbff6fe05ec9f845370ec53293d726f299220fae7d678431d3142ecfb63c2e',
                                                                     'size': 474},
               'assets/minecraft/shaders/core/rendertype_text.json': {'sha256': '0dcb36ef9c1840e523aed585c08b6f3858d504a16a9e99ffc72ce880f6cfabad',
                                                                      'size': 936},
               'assets/minecraft/shaders/core/rendertype_text.vsh': {'sha256': '43c638c9fe9654e9cb0114619d6e895f42b07724e4a216b8a04d022808de814a',
                                                                     'size': 487},
               'assets/minecraft/shaders/include/fog.glsl': {'sha256': 'a3c0f5e59aea2eaae919792b3f5c7fba3c12fbd78317da479e0fb6a25d2d4fd1',
                                                             'size': 852}}}

def check(value,message):
    if not value:raise ValueError(message)

def digest(raw):return dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def canonical(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
def artifact(path):
    p=Path(path).resolve();return dict(path=str(p),digest=digest(p.read_bytes()))
def checked(ref):
    p=Path(ref['path']).resolve();actual=artifact(p)
    check(all(actual['digest'][k]==ref['digest'][k] for k in ('size','sha256')),'changed direct Source input: '+str(p));return p
def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n') as f:f.write(value if isinstance(value,str) else json.dumps(value,indent=2)+'\n')
    return artifact(path)
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def unique_json(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:check(k not in out,'duplicate source JSON key: '+k);out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda s:(_ for _ in ()).throw(ValueError('non-finite JSON constant')))
def tokens(text):
    check(type(text)is str and '\0' not in text,'bounded GLSL text required')
    text=re.sub(r'/\*.*?\*/|//[^\n]*',' ',text,flags=re.S)
    return re.findall(r'[A-Za-z_]\w*|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?[uUfF]?|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[^\s]',text)

def _source_reader():return module('UI_shader_original_Class_reader',ROOT/'scripts/verify-translation-ir.py')
IR=_source_reader()
def _int(op,s):
    if 2<=op['opcode']<=8:return op['opcode']-3
    if op['opcode'] in (16,17):return op['operand']['Immediate']
    check(op['opcode'] in (18,19),'original integer bytecode required');x=s.symbol(op['operand']['Constant']);check('Int' in x,'original integral CP constant');return x['Int']
def _str(op,s):
    check(op['opcode'] in (18,19),'original string bytecode required');x=s.symbol(op['operand']['Constant']);check('StringUtf16' in x,'original UTF16 CP string');return ''.join(chr(c) for c in x['StringUtf16'])
def _body(s,slot,I):
    check(0<=slot<len(s.methods),'original declared method slot');m=s.methods[slot];c=s.code(m);check(c is not None,'original Code required');return m,c,list(I.stream(c['bytes']))
def _clinit(s,I):
    slots=[i for i,m in enumerate(s.methods) if (m['name'],m['descriptor'])==('<clinit>','()V')];check(len(slots)==1,'unique original class initializer');return slots[0],_body(s,slots[0],I)
def _method_record(s,slot,I):
    m,c,ops=_body(s,slot,I);calls=[]
    for o in ops:
        if o['opcode'] in (182,183,184,185):
            cp=o['operand']['Interface']['constant'] if o['opcode']==185 else o['operand']['Constant']
            calls.append(dict(PC=o['pc'],opcode=o['opcode'],CP=cp,member=s.member(cp)))
    return dict(owner=s.name,declared_slot=slot,name=m['name'],descriptor=m['descriptor'],access=m['access'],Code=digest(c['bytes']),calls=calls,
                actual_receiver_or_execution_admitted=False)

def java_contract(raw_classes):
    """Read preload/string/format/element/normalization/uniform source bytecode."""
    check(set(raw_classes)==set(CLASS_NAMES),'complete explicit original Class bundle')
    I=IR;sources={}
    for n,b in raw_classes.items():
        check(digest(b)==ORIGINAL_IDENTITIES['classes'][n],'original Class identity changed: '+n)
        s=I.Source(b);check(s.name==n,'Class declaration/archive entry differs');sources[n]=s
    game=sources['ges'];m,c,ops=_body(game,13,I)
    check((m['name'],m['descriptor'])==('a','(Lauh;)V'),'original UI preload signature')
    preloads={}
    for i,o in enumerate(ops):
        if o['opcode'] not in (18,19):continue
        name=_str(o,game)
        if name not in PROGRAMS:continue
        following=ops[i+1:i+4];check([x['opcode'] for x in following]==[178,182,179],'original preload format/helper/publication sequence')
        fmt,helper,publish=[game.member(x['operand']['Constant']) for x in following]
        check(fmt['owner']=='fbg' and fmt['descriptor']=='Lfbn;' and helper==dict(owner='ges',name='a',descriptor='(Lauh;Ljava/lang/String;Lfbn;)Lgfn;',interface=False),'original shader helper/format source')
        check(name not in preloads,'unique original program preload')
        preloads[name]=dict(program=name,string_PC=o['pc'],string_CP=o['operand']['Constant'],format_PC=following[0]['pc'],format_field=fmt,
            helper_PC=following[1]['pc'],helper=helper,publish_PC=following[2]['pc'],publication_field=publish)
    check(set(preloads)==set(PROGRAMS),'all seven original preload calls required')
    helper=_body(game,14,I)
    check(any(o['opcode']==183 and game.member(o['operand']['Constant'])==dict(owner='gfn',name='<init>',descriptor='(Lauh;Ljava/lang/String;Lfbn;)V',interface=False) for o in helper[2]),'actual original shader constructor call')
    numeric=sources['fbo$a'];_,(_,_,numops)=_clinit(numeric,I);types={}
    for i,o in enumerate(numops):
        if o['opcode']!=183 or numeric.member(o['operand']['Constant'])['owner']!=numeric.name:continue
        a=numops[i-5:i];check(len(a)==5 and numops[i+1]['opcode']==179,'numeric enum constructor/publication')
        f=numeric.member(numops[i+1]['operand']['Constant'])['name'];types[f]=dict(name=_str(a[0],numeric),bytes=_int(a[2],numeric),GL_type=_int(a[4],numeric),PC=o['pc'])
    usage=sources['fbo$b'];_,(_,_,uops)=_clinit(usage,I);usages={}
    for i,o in enumerate(uops):
        if o['opcode']!=183 or usage.member(o['operand']['Constant'])['owner']!=usage.name:continue
        a=uops[i-4:i];check(len(a)==4 and a[3]['opcode']==186 and uops[i+1]['opcode']==179,'usage enum original bootstrap/publication')
        site=usage.symbol(a[3]['operand']['Constant'])['InvokeDynamic'];handles=[usage.symbol(v)['Handle'] for v in site['arguments'] if usage.cp[v][0]==15]
        check(len(handles)==1 and handles[0]['owner']==usage.name,'actual usage callback handle')
        h=handles[0];slot=next(j for j,m in enumerate(usage.methods) if (m['name'],m['descriptor'])==(h['name'],h['descriptor']))
        name=_str(a[0],usage);calls=_method_record(usage,slot,I)['calls'];usages[usage.member(uops[i+1]['operand']['Constant'])['name']]=dict(name=name,setup_handle=h,setup_method=_method_record(usage,slot,I))
        if name=='COLOR':
            _,_,body=_body(usage,slot,I);ptr=[j for j,p in enumerate(body) if p['opcode']==184 and usage.member(p['operand']['Constant'])['name']=='_vertexAttribPointer']
            check(len(ptr)==1 and _int(body[ptr[0]-3],usage)==1,'original COLOR normalization must be true')
        if name=='UV':check(any(x['member']['name']=='_vertexAttribIPointer' for x in calls),'original integer UV source path')
    elements=sources['fbo'];_,(_,_,eops)=_clinit(elements,I);el={}
    for i,o in enumerate(eops):
        if o['opcode']!=184 or not elements.member(o['operand']['Constant'])['descriptor'].endswith(')Lfbo;'):continue
        a=eops[i-5:i];check(len(a)==5 and a[2]['opcode']==a[3]['opcode']==178 and eops[i+1]['opcode']==179,'actual element registration')
        ty=elements.member(a[2]['operand']['Constant']);use=elements.member(a[3]['operand']['Constant']);check(ty['owner']==numeric.name and use['owner']==usage.name,'element numeric/usage source domain')
        el[elements.member(eops[i+1]['operand']['Constant'])['name']]=dict(types[ty['name']],usage=usages[use['name']]['name'],components=_int(a[4],elements),index=_int(a[1],elements),registration_PC=o['pc'])
    formats=sources['fbg'];_,(_,_,fops)=_clinit(formats,I);rows={};attrs=[];pending=None;offset=0
    for i,o in enumerate(fops):
        if o['opcode']==184 and formats.member(o['operand']['Constant'])['descriptor']=='()Lfbn$a;':attrs=[];pending=None;offset=0
        elif o['opcode'] in (18,19):pending=_str(o,formats)
        elif o['opcode']==178:
            f=formats.member(o['operand']['Constant']);check(f['owner']=='fbo' and f['name'] in el and pending is not None,'actual format element/name')
            r=dict(el[f['name']],attribute=pending,offset=offset,source_field=f);attrs.append(r);offset+=r['bytes']*r['components'];pending=None
        elif o['opcode']==182 and formats.member(o['operand']['Constant'])['descriptor']=='(I)Lfbn$a;':offset+=_int(fops[i-1],formats)
        elif o['opcode']==179:
            f=formats.member(o['operand']['Constant']);rows[f['name']]=dict(attributes=copy.deepcopy(attrs),stride=offset,publication_PC=o['pc'])
    selected={}
    known_formats={('FLOAT',3,'POSITION'):('vec3','VK_FORMAT_R32G32B32_SFLOAT',106),('UBYTE',4,'COLOR'):('vec4','VK_FORMAT_R8G8B8A8_UNORM',37),
                   ('FLOAT',2,'UV'):('vec2','VK_FORMAT_R32G32_SFLOAT',103),('SHORT',2,'UV'):('ivec2','VK_FORMAT_R16G16_SINT',82)}
    for n,p in preloads.items():
        f=rows[p['format_field']['name']];attributes=[]
        for loc,a in enumerate(f['attributes']):
            k=(a['name'],a['components'],a['usage']);check(k in known_formats,'unsupported actual UI vertex element '+str(k));ty,vk,vki=known_formats[k]
            attributes.append(dict(a,location=loc,binding=0,glsl_type=ty,Vulkan_format=vk,Vulkan_format_value=vki,normalized=a['usage']=='COLOR'))
        selected[n]=dict(preload=p,stride=f['stride'],attributes=attributes,format_publication_PC=f['publication_PC'])
    # Bind original JSON-name -> Uniform field -> per-draw value supplier PCs.
    shader=sources['gfn'];_,_,ctor=_body(shader,0,I);uniform_fields={}
    for i,o in enumerate(ctor):
        if o['opcode'] not in (18,19):continue
        name=_str(o,shader)
        if name not in ('ModelViewMat','ProjMat','ColorModulator','FogStart','FogEnd','FogColor','FogShape'):continue
        a=ctor[i+1:i+3];check(len(a)==2 and a[0]['opcode']==182 and a[1]['opcode']==181,'actual original uniform-name field binding')
        uniform_fields[name]=dict(name_PC=o['pc'],lookup=shader.member(a[0]['operand']['Constant']),field=shader.member(a[1]['operand']['Constant']))
    _,_,defaultops=_body(shader,18,I);suppliers={}
    for name,entry in uniform_fields.items():
        matches=[i for i,o in enumerate(defaultops) if o['opcode']==180 and shader.member(o['operand']['Constant'])==entry['field']]
        check(matches,'actual original dynamic uniform field reads');start=matches[-1];following=defaultops[start+1:]
        setter=next(i for i,o in enumerate(following) if o['opcode']==182 and shader.member(o['operand']['Constant'])['owner']=='faz')
        window=following[:setter+1];suppliers[name]=dict(entry,field_read_PC=defaultops[start]['pc'],setter_PC=window[-1]['pc'],setter=shader.member(window[-1]['operand']['Constant']),
            value_calls=[dict(PC=o['pc'],member=shader.member(o['operand']['Constant'])) for o in window if o['opcode'] in (182,184)],
            local_operands=[dict(PC=o['pc'],opcode=o['opcode'],local=o['operand']['Local']) for o in window if isinstance(o['operand'],dict) and 'Local' in o['operand']],runtime_uniform_writer_implemented=False)
    selection={'ges':[13,14],'gfn':[0,1,4,9,10,11,18],'gfn$1':None,'fbg':None,'fbo':[6,17],'fbo$a':[7],
               'fbo$b':[5,6,8,10],'fbn$a':[1,2,3],'faz':[7,23,33,38],'fap':None,RS:[]}
    for j,m in enumerate(sources[RS].methods):
        if m['name'] in ('getShaderTexture','getShaderColor','getShaderFogStart','getShaderFogEnd','getShaderFogColor','getShaderFogShape'):selection[RS].append(j)
    records=[]
    for n,slots in selection.items():
        s=sources[n]
        for j in range(len(s.methods)) if slots is None else slots:
            if s.code(s.methods[j]) is not None:records.append(_method_record(s,j,I))
    return dict(schema='original_UI_shader_Java_contract_v1',classes={n:dict(Class=digest(raw_classes[n]),archive_entry=n+'.class',source_archive_SHA256=CLIENT_JAR_SHA256) for n in CLASS_NAMES},
        methods=records,preload_method=_method_record(game,13,I),programs=selected,uniform_suppliers=suppliers,
        matrix_source=dict(setter=_method_record(sources['faz'],33,I),upload=_method_record(sources['faz'],38,I),shader_multiplication_unmodified=True),
        numeric_types=types,element_usages=usages,Java_methods_executed=False,runtime_ID_or_entry_admitted=False)

def expand(entry,resources):
    """Closed original include expansion; no general macro implementation."""
    seen=set();edges=[];units=[]
    def one(path,stack):
        check(path in resources,'missing original shader/include resource: '+path)
        check(path not in stack,'cyclic shader include')
        if path in seen:return ''
        seen.add(path);raw=resources[path];text=raw.decode('utf-8');check('\0' not in text and len(raw)<=65536,'bounded UTF8 shader resource')
        text=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:'\n'*m[0].count('\n'),text,flags=re.S)
        units.append(dict(entry=path,source=digest(raw)));out=[];versions=0
        for line_no,line in enumerate(text.splitlines(keepends=True),1):
            if re.fullmatch(r'\s*#\s*version\s+150\s*',line):versions+=1;out.append('\n');continue
            m=re.fullmatch(r'\s*#moj_import\s+(?:<([^>]+)>|"([^"]+)")\s*',line)
            if m:
                name=m[1] or m[2];check(re.fullmatch(r'[a-z0-9_/]+\.glsl',name) and all(x not in ('','..','.') for x in name.split('/')),'canonical finite import name')
                target=RESOURCE_PREFIX+'include/'+name if m[1] else path.rsplit('/',1)[0]+'/'+name
                edges.append(dict(parent=path,line=line_no,include=target,angle=bool(m[1]),expanded_once=target not in seen))
                out.append(one(target,stack+(path,)));continue
            check(not line.lstrip().startswith('#'),'unsupported shader directive: '+line.strip());out.append(line)
        check(versions==1,'one original150 version per resource unit');return ''.join(out)
    result=one(entry,())
    return result,dict(root=entry,units=units,include_edges=edges,original_version=150,generated_version=450,macros_evaluated=False)

def parse_glsl(text):
    declarations=[];functions=[];at=0
    while at<len(text):
        m=re.match(r'\s+',text[at:])
        if m:at+=m.end();continue
        d=re.match(r'(in|out|uniform)\s+(\w+)\s+(\w+)\s*;',text[at:])
        if d:
            declarations.append(dict(qualifier=d[1],type=d[2],name=d[3],start=at,end=at+d.end(),original=d[0]));at+=d.end();continue
        f=re.match(r'(\w+)\s+(\w+)\s*\(([^;{}()]*)\)\s*\{',text[at:])
        check(f is not None,'unsupported top-level GLSL at: '+text[at:at+80]);depth=1;end=at+f.end()
        while depth and end<len(text):
            if text[end]=='{':depth+=1
            elif text[end]=='}':depth-=1
            end+=1
        check(depth==0,'complete source function body');body=text[at:end]
        functions.append(dict(name=f[2],return_type=f[1],parameters=f[3],tokens=tokens(body),token_SHA256=canonical(tokens(body))));at=end
    check(len({d['name'] for d in declarations})==len(declarations),'unique top-level interface names')
    check(len({f['name'] for f in functions})==len(functions) and sum(f['name']=='main' for f in functions)==1,'unique original main and functions')
    check(next(f for f in functions if f['name']=='main')['return_type']=='void','original void main')
    return declarations,functions

def generated_functions(text):
    """Extract top-level functions after Vulkan interface/block declarations."""
    found=[]
    for m in re.finditer(r'(?m)^\s*(\w+)\s+(\w+)\s*\(([^;{}()]*)\)\s*\{',text):
        # UBO layout declarations are not functions. A source function starts
        # at global brace depth0, including after the generated uniform block.
        if text[:m.start()].count('{')!=text[:m.start()].count('}'):continue
        depth=1;end=m.end()
        while depth and end<len(text):
            if text[end]=='{':depth+=1
            elif text[end]=='}':depth-=1
            end+=1
        check(depth==0,'complete generated function body')
        found.append(dict(name=m[2],return_type=m[1],parameters=m[3],tokens=tokens(text[m.start():end]),token_SHA256=canonical(tokens(text[m.start():end]))))
    return found

def uniform_layout(program,stages):
    rows=program['uniforms'];check(type(rows)is list and 0<len(rows)<=32,'bounded JSON uniform declarations')
    mapping={};off=0;result=[]
    for r in rows:
        check(type(r)is dict and set(r)=={'name','type','count','values'} and re.fullmatch(r'[A-Za-z_]\w*',r['name']),'exact JSON uniform fields/name')
        check(r['name'] not in mapping,'unique JSON uniform name');count=r['count'];values=r['values']
        check(type(count)is int and type(values)is list and len(values)==count and count>0,'exact original uniform defaults/count')
        if r['type']=='matrix4x4':check(count==16,'mat4 JSON count16');ty,align,size='mat4',16,64
        elif r['type']=='float':
            check(count in (1,2,3,4),'closed scalar/vector float count');ty='float' if count==1 else 'vec'+str(count);align=4 if count==1 else 8 if count==2 else 16;size=count*4
        else:check(r['type']=='int' and count==1,'closed signed scalar integer');ty,align,size='int',4,4
        check(all(type(v) in (int,float) and math.isfinite(v) for v in values),'finite numeric original defaults')
        if ty=='int':check(all(type(v)is int and -(1<<31)<=v<(1<<31) for v in values),'signed32 int defaults')
        off=(off+align-1)//align*align
        row=dict(name=r['name'],type=ty,offset=off,size=size,alignment=align,count=count,values=list(values),JSON_type=r['type'],
                 matrix_stride=16 if ty=='mat4' else None,column_major=True if ty=='mat4' else None,stages=[])
        mapping[r['name']]=row;result.append(row);off+=size
    for stage,decls in stages.items():
        for d in decls:
            if d['qualifier']!='uniform' or d['type'].startswith('sampler'):continue
            check(d['name'] in mapping and d['type']==mapping[d['name']]['type'],'JSON/GLSL uniform type closure');mapping[d['name']]['stages'].append(stage)
    check(all(r['stages'] for r in result),'JSON uniform must be declared in at least one source stage')
    return dict(set=0,binding=0,name='BoomUIUniforms',layout='std140',column_major=True,size=(off+15)//16*16,members=result)

def pack_uniforms(layout,values=None):
    values={r['name']:r['values'] for r in layout['members']} if values is None else values
    check(type(values)is dict and set(values)=={r['name'] for r in layout['members']},'complete explicit uniform snapshot, no partial defaults')
    output=bytearray(layout['size'])
    for r in layout['members']:
        v=values[r['name']];check(type(v) in (tuple,list) and len(v)==r['count'],'exact scalar component count')
        if r['type']=='int':check(all(type(x)is int and -(1<<31)<=x<(1<<31) for x in v),'signed32 source uniform values');fmt='i'
        else:check(all(type(x) in (int,float) and math.isfinite(x) for x in v),'finite float source uniform values');fmt='f'
        try:b=struct.pack('<'+fmt*len(v),*v)
        except (OverflowError,struct.error) as e:raise ValueError('uniform component outside finite32 contract') from e
        check(all(math.isfinite(x) for x in struct.unpack('<'+'f'*len(v),b)) if fmt=='f' else True,'finite32 uniform bytes')
        output[r['offset']:r['offset']+len(b)]=b
    return bytes(output)

def _apply_edits(original,edits):
    cursor=0;after=0;pieces=[];inverse=[]
    for start,end,replacement in sorted(edits,key=lambda e:(e[0],e[1])):
        check(cursor<=start<=end<=len(original),'non-overlapping source edits')
        unchanged=original[cursor:start];pieces.extend((unchanged,replacement));after+=len(unchanged)
        inverse.append(dict(before_start=start,before_end=end,after_start=after,after_end=after+len(replacement),before=original[start:end],after=replacement));after+=len(replacement);cursor=end
    pieces.append(original[cursor:]);text=''.join(pieces);restored=text
    for e in reversed(inverse):
        check(restored[e['after_start']:e['after_end']]==e['after'],'exact source inverse replacement');restored=restored[:e['after_start']]+e['before']+restored[e['after_end']:]
    check(restored==original,'complete expanded GLSL source inverse');return text,inverse

def project(resources,raw_classes,source_context,*,resource_epoch='original-pack',transform_chain=()):
    """Pure finite projection from explicit original bytes. No I/O/tool execution."""
    check(ORIGINAL_IDENTITIES is not None,'sealed finite original identity catalogue')
    check(set(resources)==set(ORIGINAL_IDENTITIES['resources']),'exact original resource/include bundle')
    for n,b in resources.items():check(type(b)is bytes and digest(b)==ORIGINAL_IDENTITIES['resources'][n],'original resource identity changed: '+n)
    check(canonical(source_context)==CLIENT_NAMESPACE_SHA256,'exact locked client source namespace/IDs/capacities')
    check(type(resource_epoch)is str and 0<len(resource_epoch)<=256 and '\0' not in resource_epoch,'explicit resource reload/priority epoch')
    check(type(transform_chain) in (list,tuple) and len(transform_chain)<=128,'bounded ordered transform chain')
    transforms=[]
    for t in transform_chain:
        check(type(t)is dict and set(t)=={'id','version','input_SHA256','output_SHA256'} and all(type(t[k])is str and 0<len(t[k])<=256 for k in t),'complete explicit transformer identity')
        check(t['input_SHA256']==t['output_SHA256']==canonical(ORIGINAL_IDENTITIES['classes']),'finite original profile admits identity transforms of this exact Class bundle only');transforms.append(dict(t))
    java=java_contract(raw_classes);programs={}
    for name in PROGRAMS:
        entry=RESOURCE_PREFIX+'core/'+name;raw=resources[entry+'.json'];p=unique_json(raw)
        check(type(p)is dict and set(p)=={'vertex','fragment','samplers','uniforms'} and p['vertex']==p['fragment']==name,'closed original two-stage program JSON')
        expanded={};models={};decls={};functions={}
        for stage,ext in (('vertex','vsh'),('fragment','fsh')):
            expanded[stage],models[stage]=expand(entry+'.'+ext,resources);decls[stage],functions[stage]=parse_glsl(expanded[stage])
        attrs=java['programs'][name]['attributes'];vin=[d for d in decls['vertex'] if d['qualifier']=='in']
        check([(d['name'],d['type']) for d in vin]==[(a['attribute'],a['glsl_type']) for a in attrs],'original Java format order and GLSL input interface agree')
        vout=[d for d in decls['vertex'] if d['qualifier']=='out'];fin=[d for d in decls['fragment'] if d['qualifier']=='in']
        check([(d['name'],d['type']) for d in vout]==[(d['name'],d['type']) for d in fin],'complete vertex/fragment varying agreement')
        fout=[d for d in decls['fragment'] if d['qualifier']=='out'];check([(d['name'],d['type']) for d in fout]==[('fragColor','vec4')],'one original RGBA fragment output')
        samplers=p['samplers'];check(type(samplers)is list and all(type(s)is dict and set(s)=={'name'} for s in samplers),'original explicit sampler JSON')
        check(len({s['name'] for s in samplers})==len(samplers),'unique original sampler names');desc=[]
        for index,s in enumerate(samplers):
            stage_names=[]
            for stage,ds in decls.items():
                matches=[d for d in ds if d['qualifier']=='uniform' and d['name']==s['name']];check(len(matches)<=1,'unique source sampler declaration')
                if matches:check(matches[0]['type']=='sampler2D','closed float combined 2D sampler');stage_names.append(stage)
            check(stage_names,'JSON sampler must be declared by actual shader')
            desc.append(dict(name=s['name'],set=1,binding=index,kind='combined_image_sampler',type='sampler2D',stages=stage_names,
                original_JSON_ordinal=index,logical_texture_name=s['name'],runtime_resource_issuer_implemented=False))
        check({d['name'] for ds in decls.values() for d in ds if d['qualifier']=='uniform' and d['type'].startswith('sampler')}=={s['name'] for s in samplers},'no undeclared sampler interface')
        ubo=uniform_layout(p,decls);block='layout(std140, column_major, set = 0, binding = 0) uniform BoomUIUniforms {\n'
        block+=''.join('    layout(offset = '+str(u['offset'])+') '+u['type']+' '+u['name']+';\n' for u in ubo['members'])+'};\n'
        stages={};loc_vary={d['name']:j for j,d in enumerate(vout)};loc_attr={a['attribute']:a['location'] for a in attrs};sam_by={d['name']:d for d in desc}
        for stage in ('vertex','fragment'):
            edits=[(0,0,'#version 450\n'+block)]
            interface=[]
            for d in decls[stage]:
                if d['qualifier']=='uniform':
                    replacement='layout(set = 1, binding = '+str(sam_by[d['name']]['binding'])+') uniform '+d['type']+' '+d['name']+';' if d['type']=='sampler2D' else ''
                else:
                    location=(loc_attr[d['name']] if stage=='vertex' and d['qualifier']=='in' else 0 if stage=='fragment' and d['qualifier']=='out' else loc_vary[d['name']])
                    replacement='layout(location = '+str(location)+') '+d['qualifier']+' '+d['type']+' '+d['name']+';'
                    interface.append(dict(name=d['name'],type=d['type'],qualifier=d['qualifier'],location=location,interpolation='smooth'))
                edits.append((d['start'],d['end'],replacement))
            text,inverse=_apply_edits(expanded[stage],edits)
            # Declaration/layout edits cannot touch any original function token.
            for f in functions[stage]:
                matches=re.findall(r'\b'+re.escape(f['return_type'])+r'\s+'+re.escape(f['name'])+r'\s*\([^;{}()]*\)\s*\{',text)
                check(len(matches)==1,'function preserved exactly once')
            check(generated_functions(text)==functions[stage],'complete original main/helper arithmetic tokens')
            main=next(f for f in functions[stage] if f['name']=='main')
            check('gl_Position . y' not in text and '--invert-y' not in text,'no synthetic shader coordinate edit')
            stages[stage]=dict(source=text,source_SHA256=digest(text.encode()),interface=interface,expanded_original=expanded[stage],source_units=models[stage],
                functions=functions[stage],main_token_SHA256=main['token_SHA256'],complete_function_tokens_preserved=True,complete_expanded_source_inverse=True,source_inverse=inverse)
        defaults=pack_uniforms(ubo)
        programs[name]=dict(original_program=name,JSON=digest(raw),original_JSON=p,vertex_format=java['programs'][name],uniform_block=ubo,
            default_uniform_bytes_hex=defaults.hex(),samplers=desc,stages=stages,
            shader_Source_interface_closed=True,source_translation_complete=True,SPIRV_compiled=False,runtime_admitted=False,
            runtime_blockers=['ASM immutable per-draw std140 uniform snapshot/update issuer','source-bound original textures/sampler lifetime',
                'original blend/depth/color-mask/scissor/pipeline-state coordinator','source-bound projection/viewport/clip-depth adaptation',
                'original Java call/frame integration'],original_Java_adapter=False,original_GUI_equivalence=False)
    cache=dict(profile=PROFILE,client_namespace=source_context,original_resources=ORIGINAL_IDENTITIES['resources'],original_Classes=ORIGINAL_IDENTITIES['classes'],
               Java_contract=canonical(java),transform_chain=transforms,resource_epoch=resource_epoch,descriptor_policy='UBO set0binding0; samplers set1 JSON ordinal',
               uniform_layout='std140 column-major explicit offsets',coordinate_policy='all original shader math unchanged; runtime mapping unadmitted')
    return dict(schema='vulkan_original_seven_UI_shader_source_v1',profile=PROFILE,source_context=copy.deepcopy(source_context),
        original_client_jar_SHA256=CLIENT_JAR_SHA256,resource_pack_epoch=resource_epoch,transform_chain=transforms,Java_source=java,programs=programs,
        cache_key=canonical(cache),cache_contract=cache,cache_invalidation=['Class/Code/namespace changes','ordered transformer id/version/output changes',
            'resource-pack priority/reload epoch or JSON/GLSL/include bytes','descriptor/UBO/interface/source-conversion policy','compiler/validator/version/target options in separate build key'],
        Y_policy='No shader Y edit; source-bound viewport/row policy required before rendering',
        depth_policy='No shader Z remap. Original GL clip range and Vulkan depth convention require separate source-bound runtime admission',
        source_only=True,compiler_executed=False,SPIRV_validated=False,Vulkan_draw_executed=False,original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False)

def load_inputs(client_lock,source_subset):
    lock=unique_json(Path(client_lock).read_bytes());subset=unique_json(Path(source_subset).read_bytes())
    check(lock['game_version']=='1.21.1' and lock['side']=='client','locked original1.21.1 client only')
    jar_ref=next(r for r in lock['files'] if r['id']=='client-game');jar=checked(jar_ref);check(artifact(jar)['digest']['sha256']==CLIENT_JAR_SHA256,'original client archive identity')
    context=copy.deepcopy(subset['namespace']);check(canonical(context)==CLIENT_NAMESPACE_SHA256,'retained exact client catalogue source authority')
    with zipfile.ZipFile(jar) as z:
        check(len(z.namelist())==len(set(z.namelist())),'unique original archive entry names')
        resources={n:z.read(n) for n in ORIGINAL_IDENTITIES['resources']};classes={n:z.read(n+'.class') for n in CLASS_NAMES}
    return resources,classes,context,[artifact(p) for p in (client_lock,source_subset,jar)]

def build_source(output,client_lock,source_subset,resource_epoch='original-pack',transform_chain=()):
    out=Path(output).resolve();check(any(out.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not out.exists(),'fresh ignored project Source output')
    resources,classes,context,inputs=load_inputs(client_lock,source_subset);inputs += [artifact(__file__),artifact(ROOT/'scripts/verify-translation-ir.py')]
    model=project(resources,classes,context,resource_epoch=resource_epoch,transform_chain=transform_chain)
    out.mkdir(parents=True);ref=save(out/'source-model.json',model);units=[]
    for n,p in model['programs'].items():
        for stage,ext in (('vertex','vert'),('fragment','frag')):
            src=save(out/(n+'.'+ext),p['stages'][stage]['source']);units.append(dict(program=n,stage=stage,source=src,interface=p['stages'][stage]['interface']))
    for r in inputs:checked(r)
    proof=save(out/'verification.json',dict(verified=True,source_only=True,profile=PROFILE,source_model=ref,inputs=inputs,units=units,
        programs=list(PROGRAMS),complete_main_and_include_function_tokens_preserved=True,complete_expanded_source_inverse=True,
        original_Java_Class_Code_and_preload_derived=True,inputs_before_after_equal=True,compiler_executed=False,SPIRV_validated=False,
        Vulkan_draw_executed=False,original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False))
    return dict(source_model=ref,verification=proof)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('output','client-lock','source-subset'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--resource-epoch',default='original-pack');a=p.parse_args();print(json.dumps(build_source(**vars(a))))
