"""Execute the finite query kernel against owned ABI fixtures, not Minecraft.

The fixture keeps opaque heap/mirror tokens permitted by the existing Core
ABI. Actual Source-family qualification and unchanged-EXE observations are
separate checks. Importing this module does not load or build native code.
"""
from pathlib import Path
import ctypes as C,importlib.util,json,os,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m
T=load('image_query_existing_Core_fixture',ROOT/'tests/class_loading.py')
S=load('image_query_formal_Source',ROOT/'scripts/runtime-image-class-query-source.py')
R=load('image_query_test_IO',ROOT/'scripts/stage-jdk-runtime-resources.py')
U,Q,P=T.U,T.Q,T.P
class Fixture(T.Fixture):
    def __init__(self,native,image):
        super().__init__(native,coverage=(0,0,0))
        target=(C.c_ubyte*128).in_dll(image,'boom_class_loading_pool')
        C.memmove(C.addressof(target),C.addressof(self.pool),128);self.pool=target
        self.definition=(C.c_ubyte*64).in_dll(image,'boom_class_definition_pool')
        C.memset(C.addressof(self.definition),0,64)
        self.states=C.create_string_buffer(self.NAME_CAP*self.LOADER_COUNT*32);self.defcontrol=C.create_string_buffer(32)
        self.modules=(U*2)(0,1);T.put32(self.jcls,88,2);T.put64(self.jcls,128,T.address(self.modules))
        for cid in(1,3):T.put32(self.rows,cid*48+8,0xffffffff);T.put32(self.rows,cid*48+20,1)
        for offset,value in((0,0x4a434446),(4,1),(8,64),(12,self.NAME_CAP*self.LOADER_COUNT)):T.put32(self.definition,offset,value)
        for offset,value in((16,T.address(self.pool)),(24,T.address(self.states)),(32,T.address(self.defcontrol)),(40,self.EPOCH)):T.put64(self.definition,offset,value)
        self.fallback=U.in_dll(image,'fixture_archive_calls');self.fallback.value=0
        self.query=image.boom_class_runtime_image_find;self.query.argtypes=[P,P,U,U];self.query.restype=P
        self.reserve=image.boom_class_definition_reserve;self.reserve.argtypes=[P,P,P];self.reserve.restype=U
        self.abort=image.boom_class_definition_abort;self.abort.argtypes=[P,P,P];self.abort.restype=U
        self.attached()
    def call(self,ctx=None,loader=1,name=1):
        ctx=T.context()if ctx is None else ctx;return int(self.query(ctx,self.pool,loader,name)or 0),ctx
    def row(self):return (1*self.NAME_CAP+1)*32
    def bound(self):
        for offset,value in((0,1),(8,self.HEAP),(16,self.COOKIE)):T.put64(self.defcontrol,offset,value)
        return self
    def request(self):
        req=C.create_string_buffer(96)
        for offset,value in((0,3),(4,1),(8,1)):T.put32(req,offset,value)
        for offset,value in((24,self.HEAP),(32,self.EPOCH),(40,self.COOKIE),(56,T.address(req))):T.put64(req,offset,value)
        return req
    def snapshot(self):return tuple(bytes(x)for x in(self.entries,self.coverage,self.states,self.defcontrol,self.mirrors,self.loader_roots))

def build(output,ml64,linker,kernel32):
    output=Path(output).resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir(parents=True)
    query,inverse=S.project_core((ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8'))
    model=dict(verified=True,Source_only=True,rows=[dict(loader=1,name_id=1,class_id=3,module=1,flags=1)],
        Source_epoch=T.Fixture.EPOCH,type_capacity=8,name_capacity=6,loader_count=3,module_count=2)
    stub='''option casemap:none
.data?
PUBLIC boom_class_loading_pool
boom_class_loading_pool BYTE 128 DUP(?)
PUBLIC boom_class_definition_pool
boom_class_definition_pool BYTE 64 DUP(?)
PUBLIC fixture_archive_calls
fixture_archive_calls DWORD ?
.code
PUBLIC boom_class_shared_archive_find
boom_class_shared_archive_find PROC
 inc DWORD PTR [fixture_archive_calls]
 test rcx,rcx
 jz fixture_archive_done
 cmp DWORD PTR [rcx],0
 jne fixture_archive_done
 cmp QWORD PTR [rcx+16],0
 jne fixture_archive_done
 mov DWORD PTR [rcx],20
fixture_archive_done:
 xor eax,eax
 ret
boom_class_shared_archive_find ENDP
END
'''
    files=[];logs=[]
    for name,text in [('query',query),('data',S.data_assembly(model)),('stub',stub),
                      ('Core',(ROOT/'native/runtime/class_loading.asm').read_text(encoding='utf8')),
                      ('definition',(ROOT/'native/runtime/class_definition.asm').read_text(encoding='utf8'))]:
        asm=output/(name+'.asm');asm.write_text(text,encoding='utf8',newline='\n');obj=output/(name+'.obj');log=output/(name+'-ml64.log')
        with log.open('xb')as stream:r=subprocess.run([str(ml64),'/nologo','/c','/Fo'+str(obj),str(asm)],cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
        assert r.returncode==0,(name,log);files.append(obj);logs.append(R.artifact(log))
    dll=output/'finite-query.dll';exports=[S.EXPORT,'boom_class_loading_attach','boom_class_loading_publish','boom_class_loading_find','boom_class_definition_reserve','boom_class_definition_abort',
        'boom_class_loading_pool,DATA','boom_class_definition_pool,DATA','fixture_archive_calls,DATA']
    with(output/'link.log').open('xb')as stream:
        r=subprocess.run([str(linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),
            *map(str,files),str(kernel32),*['/EXPORT:'+name for name in exports]],cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
    assert r.returncode==0,output/'link.log'
    return dll,dict(Source_inverse=inverse,inputs=[R.artifact(p)for p in(__file__,S.__file__,S.KERNEL,ROOT/'native/runtime/class_loading.asm',ROOT/'native/runtime/class_definition.asm')],objects=[R.artifact(p)for p in files],logs=logs)

def run(dll):
    image=C.CDLL(str(Path(dll).resolve()));native=T.NativeRegistry(dll);passed=[]
    def case(name,action):
        f=Fixture(native,image);action(f);passed.append(name)
    def good(f):
        before=f.snapshot();ctx=T.context();original=bytes(ctx);value,_=f.call(ctx)
        assert value==0 and bytes(ctx)==original and f.snapshot()==before and f.fallback.value==0
    def rejects(f,change,kind=7):
        change(f);before=f.snapshot();ctx=T.context();prior=tuple(ctx);value,_=f.call(ctx)
        assert value==0 and f.snapshot()==before;T.error_context_only(ctx,prior,kind);assert f.fallback.value==0
    case('qualified no record, all-zero unbound definition bank',good)
    case('qualified no record, already bound actual lifetime',lambda f:good(f.bound()))
    case('raw mirror absent is still not a loaded predicate',lambda f:(f.mirrors.__setitem__(3,0),good(f)))
    def uncached(f):
        good(f);f.entries[f.NAME_CAP+1]=4
        value,ctx=f.call();assert value==f.mirrors[3]and T.context_kind(ctx)==0
    case('a later actual record is returned, no negative cache',uncached)
    def reserved(f):
        req=f.request();ctx=T.context();assert f.reserve(ctx,f.definition,req)==0
        before=f.snapshot();value,error=f.call();assert value==0 and T.context_kind(error)==20 and f.snapshot()==before
        assert f.abort(error,f.definition,req)==0 and T.context_kind(error)==20
        good(f)
    case('real ASM reservation blocks null; abort restores empty state',reserved)
    case('phase0 token dirt',lambda f:rejects(f.bound(),lambda x:T.put64(x.states,x.row(),9)))
    case('phase0 owner dirt',lambda f:rejects(f.bound(),lambda x:T.put64(x.states,x.row()+8,9)))
    case('phase0 ClassID dirt',lambda f:rejects(f.bound(),lambda x:T.put32(x.states,x.row()+16,3)))
    case('phase0 mirror dirt',lambda f:rejects(f.bound(),lambda x:T.put64(x.states,x.row()+24,9)))
    case('phase2 without Core entry inconsistent',lambda f:rejects(f.bound(),lambda x:T.put32(x.states,x.row()+20,2)))
    case('phase1 without issued token invalid',lambda f:rejects(f.bound(),lambda x:T.put32(x.states,x.row()+20,1)))
    case('unbound control requires every bank cell zero',lambda f:rejects(f,lambda x:T.put64(x.states,0,99)))
    case('partial definition lifetime binding invalid',lambda f:rejects(f,lambda x:T.put64(x.defcontrol,16,x.COOKIE)))
    case('wrong bound heap',lambda f:rejects(f.bound(),lambda x:T.put64(x.defcontrol,8,x.HEAP+1)))
    case('wrong bound cookie',lambda f:rejects(f.bound(),lambda x:T.put64(x.defcontrol,16,x.COOKIE+1)))
    case('bound definition control without token sequence invalid',lambda f:rejects(f.bound(),lambda x:T.put64(x.defcontrol,0,0)))
    for field,value in((4,2),(8,32),(12,17),(40,T.Fixture.EPOCH+1),(48,1),(56,1)):
        case('definition schema mismatch at '+str(field),lambda f,o=field,v=value:rejects(f,lambda x:(T.put32 if o<16 else T.put64)(x.definition,o,v)))
    case('wrong definition Core',lambda f:rejects(f,lambda x:T.put64(x.definition,16,T.address(x.pool)+8)))
    case('nonempty component on scalar JCLS provider',lambda f:rejects(f,lambda x:T.put32(x.rows,3*48+8,1)))
    case('wrong JCLS module',lambda f:rejects(f,lambda x:T.put32(x.rows,3*48+20,0)))
    case('hidden JCLS target',lambda f:rejects(f,lambda x:T.put32(x.rows,3*48+24,2)))
    case('wrong module definer map',lambda f:rejects(f,lambda x:x.modules.__setitem__(1,0)))
    case('TYPE kind array incompatible with original scalar provider',lambda f:rejects(f,lambda x:T.put32(x.types[3],8,3)))
    case('actual platform loader unbound',lambda f:rejects(f,lambda x:x.loader_roots.__setitem__(1,0),20))
    for kind,pending in((20,0),(7,0),(0,1<<63),(0,0x123456789)):
        def incoming(f,k=kind,p=pending):
            ctx=T.context(k,p);before=bytes(ctx);state=f.snapshot();value,_=f.call(ctx)
            assert value==0 and bytes(ctx)==before and f.snapshot()==state and f.fallback.value==0
        case('complete incoming error preserved '+str((kind,pending)),incoming)
    def fallback(f,loader,name):
        before=f.snapshot();value,ctx=f.call(loader=loader,name=name)
        assert value==0 and T.context_kind(ctx)==20 and f.fallback.value==1 and f.snapshot()==before
    case('unqualified platform name retains archive route',lambda f:fallback(f,1,0))
    case('application loader retains archive route',lambda f:fallback(f,2,1))
    case('coverage remains immutable even for a qualified null',lambda f:(f.coverage.__setitem__(1,1),good(f)))
    return dict(verified=True,passed=passed,executed_native_cases=len(passed),actual_assembly_executed=True,
        fixture_uses_opaque_Core_heap_and_mirror_tokens=True,real_ClassLoader_Source_or_game_executed=False,
        real_reserve_and_abort_ASM_executed=True,whole_Context_and_state_preservation_checked=True)
