"""Run the actual TimeZone ASM with controlled Java peers and read-only Win32.

Mapping IO and heap buffers use real Windows APIs. Native OS snapshots and
registry failure paths can be controlled in ASM; no OS time-zone setting is
changed. The Java String factory/trace/heap-membership peers are fixtures, not
evidence of a complete game, GC, or original Java timezone-rule execution.
"""
from pathlib import Path
import argparse,ctypes as T,importlib.util,json,subprocess,struct,concurrent.futures,winreg
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('timezone_native_test_API',ROOT/'scripts/windows-timezone-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F);A=F.A
U64=T.c_uint64

class Context(T.Structure):
    _fields_=[('kind',T.c_uint32),('pc',T.c_uint32),('uid',T.c_uint32),('depth',T.c_uint32),('pending',U64),('opaque',U64)]

def run(args):
    inputs=[]
    def pin(ref):
        A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    mr=A.artifact(args.machine);machine=json.loads(pin(mr).read_bytes());source=json.loads(pin(machine['source']).read_bytes());proof=json.loads(pin(source['definition']).read_bytes());unit=next(u for u in machine['units']if u['role']=='windows-timezone-native')
    assert machine['verified']and unit['complete_COFF_equal']and pin(unit['assembly']).read_text(encoding='utf8')==F.assembly(proof)
    for key in('object','canonical_assembly','canonical_object'):pin(unit[key])
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    sdk=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64');tool=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    mocked=sorted(F.FOREIGN-{'GetProcessHeap','CreateFileW','ReadFile'})
    declarations='option casemap:none\n.data\nALIGN 8\n'+''.join('PUBLIC __imp_'+name+'\n__imp_'+name+' QWORD 0\n'for name in mocked)
    declarations+='PUBLIC boom_heap_ptr\nPUBLIC boom_java_properties_string_pool\nPUBLIC boom_trace_pool\nboom_heap_ptr QWORD 1234h\nboom_java_properties_string_pool BYTE 80 DUP(0)\nboom_trace_pool BYTE 48 DUP(0)\n'
    shape=proof['source_String_shape'];declarations+=f'PUBLIC boom_layout{shape["class_id"]}\nboom_layout{shape["class_id"]} BYTE 32 DUP(0)\n'
    for row in proof['methods']:
        uid,cid=row['method'],row['class_id']
        if row['operation']==0:declarations+=f'PUBLIC boom_class{cid}\nboom_class{cid} BYTE 64 DUP(0)\n'
        declarations+=f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},32\n QWORD 0\n DWORD 0,{cid}\n QWORD 0\n'
    fixture=ROOT/'tests/fixtures/windows_timezone_peers.asm';text=declarations+fixture.read_text(encoding='utf8')+'\nEND\n';asm=out/'peers.asm';asm.write_text(text,encoding='ascii',newline='\n');obj=out/'peers.obj';dllpath=out/'timezone.dll'
    test_names=['host','dynamic_fail','geo_fail','locale_fail','registry_fail','active_fail','bias','disabled','enum_count','alloc_fail','factory_kind','factory_pending','leave_kind','leave_pending','enter_kind','enter_pending','ensure_kind','reg_close_fail','file_close_fail','heap_free_fail','factories','enters','leaves','trace_bad','input_string','input_array','result_length','result','dynamic','legacy','registry_standard','windows_key','region','tzi']
    exports=unit['exports']+['test_'+n for n in test_names]+['__imp_'+n for n in mocked];commands=[]
    for label,argv in [('assemble',[str(tool/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),('link',[str(tool/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(unit['object'])),str(sdk/'kernel32.lib'),str(sdk/'advapi32.lib')]+['/EXPORT:'+n for n in exports])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True))
    dll=T.WinDLL(str(dllpath));kernel32=T.WinDLL('kernel32.dll');advapi32=T.WinDLL('advapi32.dll')
    for name in mocked:U64.in_dll(dll,'__imp_'+name).value=T.cast(getattr(advapi32 if name.startswith('Reg')else kernel32,name),T.c_void_p).value
    scalars=test_names[:27];g={n:U64.in_dll(dll,'test_'+n)for n in scalars};buffers={n:(T.c_ubyte*length).in_dll(dll,'test_'+n)for n,length in [('dynamic',432),('legacy',172),('registry_standard',512),('windows_key',512),('region',8),('tzi',44),('result',2048)]}
    owned=[U64.in_dll(dll,name)for name in ['boom_windows_timezone_owned_buffers','boom_windows_timezone_owned_handles']]
    def write(name,text,offset=0):
        raw=text.encode('utf-16-le')+b'\0\0';assert offset+len(raw)<=T.sizeof(buffers[name]);T.memmove(T.addressof(buffers[name])+offset,raw,len(raw))
    def dword(name,offset,value):T.c_uint32.from_address(T.addressof(buffers[name])+offset).value=value&0xffffffff
    def reset():
        for scalar in g.values():scalar.value=0
        for buffer in buffers.values():T.memset(T.addressof(buffer),0,T.sizeof(buffer))
        for cell in owned:cell.value=0
        dword('dynamic',0,-480);write('dynamic','China Standard Time',172);dword('legacy',0,-480);g['bias'].value=(-480)&((1<<64)-1);write('region','CN');write('windows_key','China Standard Time');write('registry_standard','China Standard Name');g['enum_count'].value=1
    keep=[]
    def home(value,coder=None):
        if coder is None:coder=0 if all(ord(c)<=255 for c in value)else 1
        data=value.encode('latin1'if coder==0 else'utf-16-le');array=T.create_string_buffer(32+len(data)+16);ap=T.addressof(array)+32;struct.pack_into('<QIIQQ',array,0,(32+len(data)+15)//16*16,0xb00b0001,0,len(data),264);T.memmove(ap,data,len(data))
        string=T.create_string_buffer(64);sp=T.addressof(string)+32;struct.pack_into('<QIIQQ',string,0,48,0xb00b0001,1,14,0x12340000);U64.from_address(sp+shape['value_offset']).value=ap;T.c_ubyte.from_address(sp+shape['coder_offset']).value=coder;g['input_string'].value=sp;g['input_array'].value=ap;keep[:]=[array,string];return sp
    uid0,uid1=[r['method']for r in proof['methods']];cases=[]
    def context():return Context(0,101,202,3,0,0x1122334455667788)
    def invoke(operation=0,*,ctx=None,arg=None,entry=True):
        ctx=context()if ctx is None else ctx;argv=(U64*1)(g['input_string'].value if arg is None else arg);name='boom_m'+str(uid0 if operation==0 else uid1)+(''if entry else'_native');fn=getattr(dll,name);fn.restype=U64;fn.argtypes=[T.POINTER(Context),T.POINTER(U64)];value=fn(T.byref(ctx),argv);length=g['result_length'].value;assert length<=1023;result=bytes(buffers['result'])[:length*2].decode('utf-16-le')if value else None;return value,result,ctx
    def check(label,ok,*,clean=True):
        assert ok,(label,{n:g[n].value for n in g if n not in('input_string','input_array')},[c.value for c in owned]);assert not g['trace_bad'].value,label
        if clean:assert all(cell.value==0 for cell in owned),(label,'owned native resources leaked')
        cases.append(dict(case=label,owned_buffers=owned[0].value,owned_handles=owned[1].value))
    root=out/'home';(root/'lib').mkdir(parents=True);mapping=root/'lib/tzmappings'
    reset();home(str(root));mapping.write_bytes(b'China Standard Time:CN:Asia/Shanghai:\r\nChina Standard Time:001:Asia/Shanghai:\n');value,text,ctx=invoke();check('real mapping IO and source-shaped compact String',bool(value)and text=='Asia/Shanghai'and(ctx.kind,ctx.pending,ctx.depth)==(0,0,3))
    for name,data,region,expected in [
        ('country entry',b'China Standard Time:TW:Asia/Taipei:\nChina Standard Time:CN:Asia/Shanghai:\nChina Standard Time:001:Etc/UTC:\n','CN','Asia/Shanghai'),
        ('world fallback',b'China Standard Time:TW:Asia/Taipei:\nChina Standard Time:001:Asia/Shanghai:\n','XX','Asia/Shanghai'),
        ('file order retained',b'China Standard Time:001:Etc/UTC:\nChina Standard Time:CN:Asia/Shanghai:\n','CN','Etc/UTC'),
        ('legacy four fields',b'China Standard Time:0,0:CN:Asia/Shanghai:\n','CN','Asia/Shanghai'),
        ('chunk crossing',b'#'+b'x'*1000+b'\n'+b'#blank\n'*700+b'China Standard Time:001:Asia/Shanghai:\n','CN','Asia/Shanghai'),
        ('malformed before match',b'broken\nChina Standard Time:CN:Asia/Shanghai:\n','CN','GMT+08:00'),
        ('NUL in row',b'China\0 Standard Time:CN:Asia/Shanghai:\n','CN','GMT+08:00'),
        ('unterminated final row',b'China Standard Time:CN:Asia/Shanghai:','CN','GMT+08:00'),
        ('overlong row',b'#'+b'x'*1024+b'\nChina Standard Time:CN:Asia/Shanghai:\n','CN','GMT+08:00')]:
        reset();home(str(root));mapping.write_bytes(data);write('region',region);value,text,ctx=invoke();check(name,bool(value)and text==expected and ctx.kind==ctx.pending==0 and ctx.depth==3)
    reset();home(str(root/'missing'));value,text,ctx=invoke();check('missing file uses active GMT offset',bool(value)and text=='GMT+08:00')
    reset();home(str(root));mapping.write_bytes(b'China Standard Time:CN:Asia/Shanghai:\n');g['geo_fail'].value=1;value,text,ctx=invoke();check('locale fallback',bool(value)and text=='Asia/Shanghai')
    reset();home(str(root));g['geo_fail'].value=g['locale_fail'].value=1;mapping.write_bytes(b'China Standard Time:001:Asia/Shanghai:\n');value,text,ctx=invoke();check('world with unavailable region',bool(value)and text=='Asia/Shanghai')
    unicode=out/'时区输入';(unicode/'lib').mkdir(parents=True);(unicode/'lib/tzmappings').write_bytes(b'China Standard Time:001:Asia/Shanghai:\n');reset();home(str(unicode));value,text,ctx=invoke();check('UTF16 java.home',bool(value)and text=='Asia/Shanghai')
    for bias in [0,1,-1,60,-60,330,-345,840,-720,2147483647,-2147483648]:
        reset();g['bias'].value=bias&((1<<64)-1);magnitude=abs(bias);expected='GMT'if not magnitude else'GMT'+('-'if bias>0 else'+')+f'{magnitude//60:02d}:{magnitude%60:02d}';value,text,ctx=invoke(1);check('signed active bias '+str(bias),bool(value)and text==expected and ctx.kind==ctx.pending==0)
    reset();home(str(root));dword('dynamic',428,1);dword('dynamic',0,-345);value,text,ctx=invoke();check('disabled DST uses base bias',bool(value)and text=='GMT+05:45')
    reset();g['active_fail'].value=1;dword('legacy',0,90);value,text,ctx=invoke(1);check('active registry miss uses TZI Bias',bool(value)and text=='GMT-01:30')
    reset();home(str(root));g['dynamic_fail'].value=1;value,text,ctx=invoke();check('unknown OS timezone returns NULL',not value and ctx.kind==ctx.pending==0 and not g['factories'].value)
    reset();home(str(root));T.memset(T.addressof(buffers['dynamic'])+172,0,256);mapping.write_bytes(b'China Standard Time:001:Asia/Shanghai:\n');value,text,ctx=invoke();check('empty API key uses registry key',bool(value)and text=='Asia/Shanghai')
    for mismatch in [False,True]:
        reset();home(str(root));T.memset(T.addressof(buffers['dynamic'])+172,0,256);write('dynamic','China Standard Name',4);write('legacy','China Standard Name',4);dword('tzi',0,-480 if not mismatch else 99);mapping.write_bytes(b'China Standard Time:001:Asia/Shanghai:\n');value,text,ctx=invoke();check('legacy standard and transition matching '+str(mismatch),(not value if mismatch else bool(value)and text=='Asia/Shanghai')and ctx.kind==ctx.pending==0)
    for field,value in [('kind',23),('pending',0xDEADBEEF)]:
        reset();home(str(root));ctx=context();setattr(ctx,field,value);before=bytes(ctx);ret,text,ctx=invoke(ctx=ctx);check('incoming '+field,ret==0 and bytes(ctx)==before and not g['enters'].value and not g['factories'].value)
    reset();home(str(root));ctx=context();ctx.depth=128;ret,text,ctx=invoke(ctx=ctx);check('depth limit',ret==0 and ctx.kind==10 and ctx.depth==128 and not g['enters'].value)
    reset();home(str(root));ret,text,ctx=invoke(arg=0);check('null java.home',ret==0 and ctx.kind==ctx.pending==0 and ctx.depth==3)
    reset();home(str(root));g['alloc_fail'].value=1;ret,text,ctx=invoke();check('work allocation failure',ret==0 and ctx.kind==ctx.pending==0)
    for field,value in [('factory_kind',23),('factory_pending',0xCAFEBEEF),('enter_kind',19),('enter_pending',0xABCDEF)]:
        reset();home(str(root));g[field].value=value;g['leave_kind'].value=27;g['leave_pending'].value=0xDEAD;ret,text,ctx=invoke(1);pending=value if field.endswith('pending')else 0;kind=value if field.endswith('kind')else 0;check('first failure across cleanup '+field,ret==0 and(ctx.kind,ctx.pending,ctx.pc,ctx.uid,ctx.depth,ctx.opaque)==(kind,pending,9001,9002,3,0x12345678))
    for field in ['heap_free_fail','reg_close_fail','file_close_fail']:
        reset();home(str(root));mapping.write_bytes(b'China Standard Time:CN:Asia/Shanghai:\n');g[field].value=5 if field=='reg_close_fail'else 1;ret,text,ctx=invoke(1 if field=='reg_close_fail'else 0);check('cleanup error is visible '+field,ret==0 and ctx.kind==20 and any(v.value for v in owned),clean=False)
    reset();g['host'].value=1
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SYSTEM\CurrentControlSet\Control\TimeZoneInformation')as key:actual_bias=T.c_int32(winreg.QueryValueEx(key,'ActiveTimeBias')[0]).value
    except OSError:
        tzi=(T.c_ubyte*172)();kernel32.GetTimeZoneInformation(T.byref(tzi));actual_bias=struct.unpack_from('<i',tzi)[0]
    magnitude=abs(actual_bias);expected='GMT'if not magnitude else'GMT'+('-'if actual_bias>0 else'+')+f'{magnitude//60:02d}:{magnitude%60:02d}'
    ret,text,ctx=invoke(1);check('real read-only Windows offset API',bool(ret)and text==expected and ctx.kind==ctx.pending==0 and ctx.depth==3)
    # Resolve an independently queried real OS key/region through an unchanged
    # installed JDK mapping file; the JDK is input data, never a game fallback.
    jdk=Path('D:/Dev/Java/jdk-21');mapping_input=jdk/'lib/tzmappings';snapshot=(T.c_ubyte*432)();kernel32.GetDynamicTimeZoneInformation.argtypes=[T.c_void_p];snapshot_state=kernel32.GetDynamicTimeZoneInformation(T.byref(snapshot));native_key=bytes(snapshot)[172:428].decode('utf-16-le').split('\0',1)[0];region=(T.c_uint16*4)();geo=kernel32.GetUserGeoID(16);region_result=kernel32.GetGeoInfoW(geo,4,T.byref(region),4,0)
    if region_result==0:region_result=kernel32.GetLocaleInfoW(kernel32.GetUserDefaultLCID(),0x5a,T.byref(region),4)
    actual_region=bytes(region).decode('utf-16-le').split('\0',1)[0]if region_result else'';mapped=None
    if snapshot_state!=-1 and native_key and not snapshot[428]:
        for line in mapping_input.read_text(encoding='ascii').splitlines():
            if not line or line.startswith('#'):continue
            parts=line.split(':');windows,area,java=parts[0],parts[-3],parts[-2]
            if windows==native_key and area in(actual_region,'001'):mapped=java;break
    if snapshot[428]:
        bias=struct.unpack_from('<i',snapshot)[0];magnitude=abs(bias);mapped='GMT'if not magnitude else'GMT'+('-'if bias>0 else'+')+f'{magnitude//60:02d}:{magnitude%60:02d}'
    reset();g['host'].value=1;home(str(jdk));ret,text,ctx=invoke();check('real OS key and real JDK mapping input',bool(ret)and text==(mapped or expected)and ctx.kind==ctx.pending==0)
    pin(A.artifact(mapping_input))
    for operation in(0,1):
        reset();home(str(root));fn=getattr(dll,'boom_m'+str(uid0 if operation==0 else uid1));fn.restype=U64;fn.argtypes=[T.POINTER(Context),T.POINTER(U64)];argv=(U64*1)(g['input_string'].value)
        check('null Context op '+str(operation),fn(None,argv)==0 and not g['enters'].value)
    reset();home(str(root));fn=getattr(dll,'boom_m'+str(uid0));fn.restype=U64;fn.argtypes=[T.POINTER(Context),T.POINTER(U64)];ctx=context();check('null argv',fn(T.byref(ctx),None)==0 and ctx.kind==7 and ctx.depth==3)
    for route in('null pool','bad operation','bad pool magic'):
        reset();home(str(root));ctx=context();argv=(U64*1)(g['input_string'].value);pool_ptr=T.addressof((U64*6).in_dll(dll,F.POOL));copied=(U64*6).from_buffer_copy(T.string_at(pool_ptr,48))
        if route=='bad pool magic':copied[0]=0
        service=getattr(dll,F.SERVICE);service.restype=U64;service.argtypes=[T.POINTER(Context),T.POINTER(U64),T.c_void_p,T.c_uint32];ret=service(T.byref(ctx),argv,None if route=='null pool'else T.addressof(copied),99 if route=='bad operation'else 0);check(route,ret==0 and ctx.kind==7 and not g['factories'].value)
    for mutation in('foreign string','wrong byte tag','reference byte payload','invalid coder'):
        reset();sp=home(str(root));ap=g['input_array'].value;arg=sp
        if mutation=='foreign string':arg=1
        elif mutation=='wrong byte tag':U64.from_address(ap-8).value=260
        elif mutation=='reference byte payload':T.c_uint32.from_address(ap-20).value=1
        else:T.c_ubyte.from_address(sp+shape['coder_offset']).value=2
        ret,text,ctx=invoke(arg=arg);check(mutation,ret==0 and ctx.kind==7 and not g['factories'].value)
    # Exercise the streaming/native cleanup path from multiple native callers.
    reset();home(str(root));mapping.write_bytes(b'China Standard Time:CN:Asia/Shanghai:\n')
    def concurrent_call(_):
        _,text,ctx=invoke();return text=='Asia/Shanghai'and ctx.kind==ctx.pending==0 and ctx.depth==3
    with concurrent.futures.ThreadPoolExecutor(max_workers=4)as pool:ok=all(pool.map(concurrent_call,range(64)))
    check('64 concurrent owned-buffer calls',ok and g['factories'].value==64)
    for path in [__file__,F.__file__,F.KERNEL,fixture,asm,obj,dllpath,tool/'ml64.exe',tool/'link.exe',sdk/'kernel32.lib',sdk/'advapi32.lib']:pin(A.artifact(path))
    for ref in proof['inputs']:pin(ref)
    receipt=out/'verification.json';receipt.write_text(json.dumps(dict(verified=True,machine=mr,case_count=len(cases),cases=cases,concurrent_calls=64,commands=commands,controlled_Java_heap_String_factory_and_trace_peers=True,real_readonly_Win32_offset_and_mapping_IO=True,actual_ASM_executed=True,original_Java_timezone_rules_or_game_or_GC_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),concurrent_calls=64,receipt=A.artifact(receipt))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--machine',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
