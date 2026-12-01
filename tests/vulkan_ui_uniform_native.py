"""Root-only actual DLL test host. No game runtime is implemented in Python."""
from pathlib import Path
import argparse,ctypes,copy,hashlib,importlib.util,json,struct,sys,threading
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'Cargo.toml').is_file() and (p/'scripts/vulkan-ui-shader-source.py').is_file())
s=importlib.util.spec_from_file_location('uniform667_Native_reference',ROOT/'scripts/vulkan-ui-uniform-source.py');U=importlib.util.module_from_spec(s);s.loader.exec_module(U)

def require(v,m):
    if not v:raise AssertionError(m)
class Arena:
    def __init__(self,capacity=512):
        self.buffer=ctypes.create_string_buffer(capacity+96);self.start=ctypes.addressof(self.buffer);self.address=(self.start+47)&~15;self.capacity=capacity;self.reset()
    def reset(self):ctypes.memset(self.start,0xa5,ctypes.sizeof(self.buffer))
    def empty(self):
        self.reset();ctypes.c_uint32.from_address(self.address).value=0
    def put(self,raw,offset=0):ctypes.memmove(self.address+offset,raw,len(raw))
    def all(self):return bytes(self.buffer)
    def at(self,count,offset=0):return ctypes.string_at(self.address+offset,count)

def run(dll,source_verification,receipt):
    proof,c=U.load_prepared(source_verification);dllref=U.artifact(dll)
    lib=ctypes.WinDLL(str(Path(dll).resolve()))
    write=lib.boom_ui_uniform_snapshot_write_v1;write.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];write.restype=ctypes.c_uint32
    acquire=lib.boom_ui_uniform_snapshot_acquire_v1;acquire.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint32];acquire.restype=ctypes.c_void_p
    insize=lib.boom_ui_uniform_input_size_v1;insize.argtypes=[ctypes.c_uint32];insize.restype=ctypes.c_uint32
    outsize=lib.boom_ui_uniform_snapshot_size_v1;outsize.argtypes=[ctypes.c_uint32];outsize.restype=ctypes.c_uint32
    groups=[];calls=0;failures=0
    def call(ip,ib,op,ob):
        nonlocal calls
        calls+=1;return write(ip,ib,op,ob)
    def refused(raw,p,expected,*,ip=None,ib=None,op=None,ob=None,state=0):
        nonlocal failures
        src,dst=Arena(),Arena();src.put(raw);dst.empty();ctypes.c_uint32.from_address(dst.address).value=state
        before=dst.all();result=call(src.address if ip is None else ip,p['input_bytes'] if ib is None else ib,dst.address if op is None else op,p['snapshot_bytes'] if ob is None else ob)
        require(result==expected,'Native rejection status '+str((result,expected)));require(dst.all()==before,'Rejected call modified output/guards');failures+=1
    valid=[]
    for p in c['programs']:
        pid=p['id'];require(insize(pid)==p['input_bytes'] and outsize(pid)==p['snapshot_bytes'],'actual query sizes')
        raw,expected=U.explicit_input(c,pid,U.values_for(c,pid));src,dst=Arena(),Arena();src.put(raw);dst.empty();before=dst.all()
        require(not acquire(dst.address,p['snapshot_bytes'],pid),'Empty has no published payload')
        require(call(src.address,p['input_bytes'],dst.address,p['snapshot_bytes'])==0,'Actual writer success')
        envelope=struct.pack('<4I2Q',2,1,pid,p['std140_bytes'],c['layout_tag'],0);whole=envelope+expected
        require(dst.at(p['snapshot_bytes'])==whole,'Actual complete envelope/payload equals formal664 CPU packer')
        after=dst.all();at=dst.address-dst.start;require(after[:at]==before[:at] and after[at+p['snapshot_bytes']:]==before[at+p['snapshot_bytes']:],'No native output overrun')
        require(acquire(dst.address,p['snapshot_bytes'],pid)==dst.address+32,'Actual acquire returns independent std140 payload')
        src.put(bytes(p['input_bytes']));require(dst.at(p['snapshot_bytes'])==whole,'Later input mutation changed immutable output')
        second,_=U.explicit_input(c,pid,U.values_for(c,pid,2));src.put(second)
        require(call(src.address,p['input_bytes'],dst.address,p['snapshot_bytes'])==8 and dst.all()==after,'Ready cannot be overwritten')
        fresh=Arena();fresh.empty();require(call(src.address,p['input_bytes'],fresh.address,p['snapshot_bytes'])==0,'A distinct draw gets independent snapshot');require(dst.all()==after,'New draw modified previous snapshot')
        require(not acquire(dst.address,p['snapshot_bytes'],8),'Wrong expected program never acquires')
        valid.append(dict(program=p['name'],payload_bytes=p['std140_bytes'],actual_formal_packer_byte_equal=True,Ready_immutable=True))
        edge_values=U.values_for(c,pid);edge_values['ColorModulator']=[struct.unpack('<f',struct.pack('<I',bits))[0] for bits in (0x7f7fffff,0xff7fffff,1,0x80000000)]
        edge_raw,edge_expected=U.explicit_input(c,pid,edge_values);edge_in,edge_out=Arena(),Arena();edge_in.put(edge_raw,4);edge_out.empty()
        require(call(edge_in.address+4,p['input_bytes'],edge_out.address,p['snapshot_bytes'])==0 and edge_out.at(p['std140_bytes'],32)==edge_expected,'Finite extremes/subnormal/negative-zero or4-aligned input changed')
        for lane in range(p['float_components']):
            for bits in (0x7fc00001,0x7f800000,0xff800000):
                bad=bytearray(raw);struct.pack_into('<I',bad,16+lane*4,bits);refused(bytes(bad),p,7)
        for offset,value,status in ((0,0,4),(4,2,4),(8,0,5),(8,8,5),(12,p['present_mask']^1,6),(12,p['present_mask']|128,6)):
            bad=bytearray(raw);struct.pack_into('<I',bad,offset,value);refused(bytes(bad),p,status)
        if pid in (3,7):
            bad=bytearray(raw);struct.pack_into('<I',bad,12,7);refused(bytes(bad),p,6)
            for shape in (-(1<<31),(1<<31)-1,0x7f800000):
                values=U.values_for(c,pid);values['FogShape']=[shape];typed,packed=U.explicit_input(c,pid,values);si,so=Arena(),Arena();si.put(typed);so.empty();require(call(si.address,p['input_bytes'],so.address,p['snapshot_bytes'])==0 and so.at(p['std140_bytes'],32)==packed,'Signed int lane must not be checked as float')
        for count in (0,159,161,187,189,(1<<64)-1):refused(raw,p,1,ib=count)
        refused(raw,p,1,ib=160 if p['input_bytes']==188 else 188)
        for count in (0,175,177,223,225,(1<<64)-1):refused(raw,p,2,ob=count)
        refused(raw,p,2,ob=176 if p['snapshot_bytes']==224 else 224)
        for state in (1,2,0xffffffff):refused(raw,p,8,state=state)
        refused(raw,p,1,ip=0);refused(raw,p,2,op=0)
        refused(raw,p,1,ip=0x10001);refused(raw,p,2,op=0x10001)
        refused(raw,p,1,ip=0x800000000000);refused(raw,p,2,op=0x800000000000)
        refused(raw,p,1,ip=(1<<64)-64);refused(raw,p,2,op=(1<<64)-64)
        # Full/partial overlap, checked before any header or destination store.
        for inp,out in ((0,0),(0,16),(16,0)):
            shared=Arena(1024);shared.put(raw,inp);before=shared.all();require(call(shared.address+inp,p['input_bytes'],shared.address+out,p['snapshot_bytes'])==3 and shared.all()==before,'Overlapping spans not atomically refused')
        # Exact adjacency is legal, including a4-aligned188B input ending16-aligned.
        for reverse in (False,True):
            shared=Arena(1024)
            if reverse:out=0;inp=p['snapshot_bytes']
            else:inp=4 if p['input_bytes']==188 else 0;out=inp+p['input_bytes']
            shared.put(raw,inp);ctypes.c_uint32.from_address(shared.address+out).value=0
            require(call(shared.address+inp,p['input_bytes'],shared.address+out,p['snapshot_bytes'])==0 and shared.at(p['std140_bytes'],out+32)==expected,'Adjacent disjoint spans failed')
        # Envelope corruption never produces a consumer pointer.
        for offset,fmt,value in ((0,'I',0),(0,'I',1),(4,'I',2),(8,'I',0),(12,'I',0),(16,'Q',c['layout_tag']^1),(24,'Q',1)):
            forged=Arena();bad=bytearray(whole);struct.pack_into('<'+fmt,bad,offset,value);forged.put(bytes(bad));require(not acquire(forged.address,p['snapshot_bytes'],pid),'Malformed envelope acquired')
    groups.append('all7-real-native-payloads-byte-equal-formal664-packer-nonsymmetric-matrix-fog-padding-int32')
    groups.append('all-float-lanes-NaN-and-both-infinities-refused-with-entire-output-unchanged')
    groups.append('invalid-program-header-field-mask-span-pointer-state-and-overlap-refused-with-guards')
    groups.append('independent-draw-snapshots-Ready-no-overwrite-and-acquire-envelope-checks')
    # Race eight producers; a reader observes no pointer until the complete Ready
    # publication. A single winner's entire formal-packer payload must survive.
    race=[];p=c['programs'][6]
    for iteration in range(4):
        dst=Arena();dst.empty();sources=[];expected=[]
        for seed in range(1,9):
            raw,packed=U.explicit_input(c,7,U.values_for(c,7,seed));src=Arena();src.put(raw);sources.append(src);expected.append(packed)
        barrier=threading.Barrier(9);statuses=[None]*8;errors=[]
        def producer(i):
            try:barrier.wait(timeout=10);statuses[i]=write(sources[i].address,188,dst.address,224)
            except BaseException as e:errors.append(repr(e))
        threads=[threading.Thread(target=producer,args=(i,),daemon=True) for i in range(8)]
        for t in threads:t.start()
        barrier.wait(timeout=10)
        observed=[]
        for _ in range(10000):
            ptr=acquire(dst.address,224,7)
            if ptr:observed.append(ctypes.string_at(ptr,192));break
        for t in threads:t.join(10)
        require(not errors and not any(t.is_alive() for t in threads) and statuses.count(0)==1 and statuses.count(8)==7,'Atomic producer claim failed')
        winner=statuses.index(0);require(dst.at(192,32)==expected[winner] and all(x==expected[winner] for x in observed),'Reader saw partially published or losing producer data')
        require(acquire(dst.address,224,7)==dst.address+32,'Final Ready publication missing')
        race.append(dict(iteration=iteration,winner=winner,single_writer=True,reader_payload_complete=True))
    groups.append('eight-producer-single-claim-and-acquire-publication-no-torn-payload')
    require(insize(0)==outsize(0)==insize(8)==outsize(8)==0,'Unknown query program')
    for ref in proof['inputs']:U.checked(ref)
    require(U.artifact(dll)==dllref,'Native DLL input changed')
    return U.save(receipt,dict(verified=True,scope='actual standalone CPU ASM writer/query/acquire DLL only',
        source_verification=U.artifact(source_verification),DLL=dllref,fixture=U.artifact(__file__),
        cases=groups,case_count=len(groups),programs=valid,writer_calls=calls+32,rejected_unchanged_cases=failures,
        producer_races=race,Win64_ABI_called=True,inputs_before_after_equal=True,Native_CPU_executed=True,
        Java_getters_factory_or_game_executed=False,Vulkan_GPU_or_Guest_executed=False,full_game_ready=False))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute-root-native',action='store_true');p.add_argument('--dll',type=Path,required=True);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    U.check(a.execute_root_native,'Root must explicitly request actual Native execution');print(json.dumps(run(a.dll,a.source_verification,a.receipt)))
