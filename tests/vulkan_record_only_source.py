"""Finite661 Source checks + controlled integer execution of actual ASM branches.

This is a source interpreter, NOT machine/native/GPU evidence. GPU dispatch is
unreachable and always a hard failure. Public lower callbacks are explicit
metadata models, never fabricated objects passed to a Vulkan driver.
"""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import re
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'native/providers/vulkan_blit_screen.asm.inc').exists())
SOURCE=(HERE/'vulkan-record-only-source.py') if (HERE/'vulkan-record-only-source.py').exists() else ROOT/'scripts/vulkan-record-only-source.py'
spec=importlib.util.spec_from_file_location('record_test_source',SOURCE);S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
NV=('rbx','rsi','rdi','r12','r13','r14','r15')
MASK=(1<<64)-1

def check(v,m):
    if not v:raise AssertionError(m)

class VM:
    def __init__(self,text):
        self.f=S.funcs(text);self.r={n:0 for n in ('rax','rbx','rcx','rdx','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15','rsp')}
        self.m={};self.spans=[];self.events=[];self.callbacks={};self.z=False;self.c=False;self.steps=0
        self.equ={n:int(v) for n,v in re.findall(r'^(\w+) EQU (\d+)$',text,re.M)}
        for n in ('BC_REGISTRY_STRIDE','BC_REGISTRY_COUNT','BC_JOURNAL_STRIDE','BC_JOURNAL_COUNT','BR_RESOURCE','BR_TICKET_COUNT','BR_TICKET_STRIDE'):check(n in self.equ,'actual owner constants')
        self.alloc(0x10000,4096);self.r['rsp']=0x10800
    def alloc(self,p,n):self.spans.append((p,p+n));return p
    def valid(self,p,n):return any(a<=p and p+n<=b for a,b in self.spans)
    def read(self,p,n):
        check(self.valid(p,n),'source execution attempted unvalidated memory '+hex(p));return sum(self.m.get(p+i,0)<<(i*8) for i in range(n))
    def write(self,p,n,v):
        check(self.valid(p,n),'source execution attempted out-of-span write '+hex(p))
        for i in range(n):self.m[p+i]=(v>>(i*8))&255
    def raw(self,p,n):return bytes(self.read(p+i,1) for i in range(n))
    def put(self,p,b):
        for i,v in enumerate(b):self.write(p+i,1,v)
    def expr(self,x):
        x=re.sub(r'\b([0-9][0-9A-Fa-f]*)h\b',lambda m:str(int(m[1],16)),x)
        x=re.sub(r'\b[A-Za-z_]\w*\b',lambda m:str(self.reg(m[0])) if self.isreg(m[0]) else str(self.equ[m[0]]),x)
        check(re.fullmatch(r'[0-9+*()\-/ ]+',x) is not None,'integer address grammar');return int(eval(x,{'__builtins__':{}},{}))&MASK
    def isreg(self,x):return x in self.r or x in ('eax','ebx','ecx','edx','esi','edi','esp','al','bl','cl','dl') or bool(re.fullmatch(r'r(?:[89]|1[0-5])d',x)) or bool(re.fullmatch(r'r(?:[89]|1[0-5])b',x))
    def canonical(self,x):
        if x in self.r:return x,64
        if x in ('eax','ebx','ecx','edx','esi','edi','esp'):return {'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','esp':'rsp'}[x],32
        if x in ('al','bl','cl','dl'):return {'al':'rax','bl':'rbx','cl':'rcx','dl':'rdx'}[x],8
        return x[:-1],32 if x.endswith('d') else 8
    def reg(self,x):
        n,b=self.canonical(x);return self.r[n]&((1<<b)-1)
    def bits(self,x,default=64):
        if x.startswith('DWORD PTR '):return 32
        if x.startswith('QWORD PTR '):return 64
        return self.canonical(x)[1] if self.isreg(x) else default
    def address(self,x):return self.expr(x[x.index('[')+1:x.rindex(']')])
    def value(self,x,bits=64):
        if '[' in x:return self.read(self.address(x),self.bits(x,bits)//8)
        if self.isreg(x):return self.reg(x)
        return self.expr(x)&((1<<bits)-1)
    def set(self,x,v,bits=64):
        if '[' in x:self.write(self.address(x),self.bits(x,bits)//8,v);return
        n,b=self.canonical(x)
        self.r[n]=(v&((1<<b)-1)) if b>=32 else ((self.r[n]&~255)|(v&255))
    def call(self,n):
        if n in self.callbacks:
            self.events.append(n);self.callbacks[n](self);return
        check(n in self.f,'unimplemented/indirect GPU dispatch reached in source VM: '+n)
        b=self.f[n];framed=bool(re.match(r'^(?:RS|BR)_FRAME ',b));saved={k:self.r[k] for k in NV} if framed else {}
        lines=[s.strip() for s in b.splitlines() if s.strip() and not s.lstrip().startswith(';')]
        labels={s[:-1]:i for i,s in enumerate(lines) if s.endswith(':')};pc=0
        while pc<len(lines):
            self.steps+=1;check(self.steps<1000000,'bounded Source execution')
            s=lines[pc].split(';',1)[0].strip();pc+=1
            if not s or s.endswith(':') or ' PROC ' in s or s.endswith(' ENDP') or s.startswith(('BR_FRAME ','RS_FRAME ')):continue
            if s.startswith(('BR_RETURN ','RS_RETURN ')) or s=='ret':break
            if s.startswith('call '):self.call(s[5:]);continue
            if s.startswith('j'):
                op,d=s.split();take={'jmp':True,'jz':self.z,'je':self.z,'jnz':not self.z,'jne':not self.z,'jb':self.c,'jc':self.c,'jae':not self.c,'jbe':self.c or self.z,'ja':not self.c and not self.z}[op]
                if take:pc=labels[d]
                continue
            if s in ('repe cmpsq','rep movsq'):
                while self.reg('rcx'):
                    a=self.read(self.reg('rsi'),8)
                    if s=='rep movsq':self.write(self.reg('rdi'),8,a)
                    else:
                        v=self.read(self.reg('rdi'),8);self.z=a==v;self.c=a<v
                    self.r['rsi']+=8;self.r['rdi']+=8;self.r['rcx']-=1
                    if s=='repe cmpsq' and not self.z:break
                continue
            if s.startswith('lock cmpxchg '):
                a,d=[x.strip() for x in s[len('lock cmpxchg '):].split(',')];bits=self.bits(a);old=self.value(a,bits);acc=self.reg('eax') if bits==32 else self.reg('rax');self.z=old==acc
                if self.z:self.set(a,self.value(d,bits),bits)
                else:self.set('eax' if bits==32 else 'rax',old)
                continue
            op,rest=s.split(' ',1);args=[x.strip() for x in rest.split(',')];d=args[0];bits=self.bits(d,self.bits(args[1]) if len(args)>1 else 64)
            if op=='mov':self.set(d,self.value(args[1],bits),bits)
            elif op=='lea':self.set(d,self.address(args[1]))
            elif op in ('cmp','test'):
                a,v=self.value(d,bits),self.value(args[1],bits);self.z=(a==v) if op=='cmp' else (a&v)==0;self.c=(a<v) if op=='cmp' else False
            elif op in ('xor','or','and','add','sub','shl','shr'):
                a,v=self.value(d,bits),self.value(args[1],bits)
                z={'xor':lambda:a^v,'or':lambda:a|v,'and':lambda:a&v,'add':lambda:a+v,'sub':lambda:a-v,'shl':lambda:a<<v,'shr':lambda:a>>v}[op]()
                self.set(d,z,bits);self.z=(z&((1<<bits)-1))==0;self.c=(z<0 or z>=(1<<bits)) if op in ('add','sub') else False
            elif op in ('inc','dec'):
                z=self.value(d,bits)+(1 if op=='inc' else -1);self.set(d,z,bits);self.z=(z&((1<<bits)-1))==0
            elif op=='imul':self.set(d,self.value(args[1],bits)*self.value(args[2],bits),bits)
            else:raise AssertionError('source VM unsupported reached instruction: '+s)
        if framed:self.r.update(saved)
    def invoke(self,n,*args):
        self.r.update(dict(zip(('rcx','rdx','r8','r9'),args)));self.call(n);return self.reg('eax')

class Fixture:
    def __init__(self,text):
        self.v=VM(text);v=self.v
        self.c=v.alloc(0x100000,16384);self.r=v.alloc(0x200000,16384);self.s=v.alloc(0x300000,2048);self.b=v.alloc(0x400000,4096)
        self.f=v.alloc(0x500000,128);self.req=v.alloc(0x600000,128);self.out=v.alloc(0x700000,128)
        self.t=self.r+8192;self.g=self.c+4096;self.status=bytearray(128);self.epoch=17;self.basegen=19;self.child=23;self.frame=29
        def w(p,o,z,n=8):v.write(p+o,n,z)
        for p,magic in ((self.c,0x31435242),(self.r,0x31525242)):
            for o,z in ((0,magic),(4,1),(8,16384),(12,3 if p==self.c else 2),(16,101)):w(p,o,z,4)
            w(p,48,p)
        w(self.c,56,self.s);w(self.c,64,self.b);w(self.c,72,self.child);w(self.c,80,self.epoch);w(self.c,88,self.basegen);w(self.c,96,31)
        w(self.c,104,2);w(self.c,112,1);w(self.c,128,1,4);w(self.c,140,1,4);w(self.c,144,self.frame);w(self.c,152,1,4)
        w(self.r,56,self.c);w(self.r,80,self.g);w(self.r,144,1);w(self.r,152,2)
        for o,z in ((0,0x32464B56),(4,2),(8,128),(12,1),(56,0),(60,37),(64,8),(68,8),(72,2),(76,2)):w(self.f,o,z,4)
        for o,z in ((16,self.s),(24,self.frame),(32,self.child),(40,41),(48,43),(80,self.epoch),(88,31)):w(self.f,o,z)
        v.put(self.c+2048,v.raw(self.f,128));v.put(self.c+2176+64,v.raw(self.f,128))
        for o,z in ((0,0x31475256),(4,1),(8,192),(12,1),(48,101),(52,1)):w(self.c+2176,o,z,4)
        for o,z in ((16,self.s),(24,0xA700000000010001),(32,self.epoch),(40,self.basegen)):w(self.c+2176,o,z)
        p=self.r+4096
        for o,z in ((72,47),(80,self.epoch),(88,self.basegen),(96,31),(104,53),(112,59),(120,61),(168,67),(176,71),(184,73),(192,79),(248,83)):w(p,o,z)
        w(self.g,0,1,4)
        for o,z in ((8,self.r),(16,2),(24,47),(32,31),(40,self.epoch),(48,self.basegen),(56,53),(64,59),(72,67),(80,61),(104,self.c)):w(self.g,o,z)
        self.setstatus(3,self.child,self.frame)
        v.callbacks['GetCurrentThreadId']=lambda a:a.set('eax',101)
        def status(a):
            check(a.reg('rcx')==self.s and a.reg('r8d')==128,'exact public status arguments')
            a.put(a.reg('rdx'),self.status);a.set('eax',0)
        v.callbacks['boom_vulkan_frame_owner_status']=status
        v.put(self.out,b'\xA5'*128);v.put(self.req,b'\xA5'*128)
    def setstatus(self,phase,child,frame,lost=0,epoch=None):
        import struct
        self.status[:]=b'\0'*128
        for off,value in ((0,0x32514B56),(4,2),(8,128),(12,3 if frame else 2),(36,lost),(44,phase)):struct.pack_into('<I',self.status,off,value)
        for off,value in ((64,self.epoch if epoch is None else epoch),(72,child),(80,frame),(112,self.basegen)):struct.pack_into('<Q',self.status,off,value)
    def issue(self):return self.v.invoke('boom_vulkan_blit_record_prepare',self.r,self.f,self.req,128)
    def validate(self):return self.v.invoke('brr_validate_inputs',self.r,self.f,self.req,self.out)
    def bind(self):return self.v.invoke('brr_bind_prepared_ticket',self.r)

def tests(text):
    cases=[]
    def add(n):cases.append(n)
    x=Fixture(text);check(x.issue()==0,'real ASM issuer produces request');v=x.v
    check(v.read(x.t,4)==1 and v.read(x.r+144,8)==2 and v.read(x.r+20,4)==v.read(x.c+20,4)==0,'issuer state/token and both owned locks')
    check(x.validate()==0 and x.bind()==0,'full issued request authenticates');check(v.raw(x.r+3072,192)==v.raw(x.c+2176,192),'canonical guard copy bound')
    check(v.raw(x.r+4096+1792,128)==v.raw(x.f,128),'resource commands mirror exact frame')
    check(not any('begin' in n or 'end' in n or 'release' in n for n in v.events),'issuer/validator performs no frame lifecycle')
    add('actual-ASM-issuer-packet-and-canonical-bind')
    for off in range(0,128,4):
        x=Fixture(text);check(x.issue()==0,'issue before full-frame corruption');old=x.v.read(x.f+off,4);x.v.write(x.f+off,4,old^1)
        before=x.v.raw(x.out,96);check(x.validate()==13 and x.v.raw(x.out,96)==before,'all Frame DWORDs reject before commands')
    add('all32-Frame-fields-and-reserved-mismatch')
    for off in range(0,128,4):
        x=Fixture(text);check(x.issue()==0,'issue before request corruption');x.v.write(x.req+off,4,x.v.read(x.req+off,4)^1)
        before=x.v.raw(x.out,96);check(x.validate()==13 and x.v.raw(x.out,96)==before,'all request DWORDs exact packet compare')
    add('all32-request-fields-and-reserved-mismatch')
    for pointer in (0,1,0xFFFFFFFFFFFFFF80):
        x=Fixture(text);check(x.issue()==0,'issued request');check(x.v.invoke('brr_validate_inputs',x.r,pointer,x.req,x.out)==87,'bad typed Frame span never dereferenced')
    for off in (0,8,120):
        x=Fixture(text);check(x.issue()==0,'issued request');check(x.v.invoke('brr_validate_inputs',x.r,x.f,x.req,x.f+off)==87,'receipt/Frame full or partial overlap')
    x=Fixture(text);check(x.issue()==0 and x.v.invoke('brr_validate_inputs',x.r,x.f,x.req,x.req+8)==87,'receipt/request partial overlap')
    add('null-wrap-alignment-and-pairwise-partial-overlap')
    for off,n in ((8,8),(16,8),(24,8),(32,8),(40,8),(48,8),(56,8),(64,8),(72,8),(80,8),(104,8)):
        x=Fixture(text);x.v.write(x.g+off,n,x.v.read(x.g+off,n)^1);check(x.issue()==13,'registry full realm/source/descriptor identity corruption')
    x=Fixture(text);x.v.write(x.r+80,8,x.g+8);check(x.issue()==13,'registry slot address cannot be caller pointer')
    add('canonical-resource-registry-owner-generation-device-source-identities')
    for off,value in ((140,0),(136,1),(132,1)):
        x=Fixture(text);x.v.write(x.c+off,4,value);before=x.v.raw(x.req,128);check(x.issue()!=0 and x.v.raw(x.req,128)==before and x.v.read(x.r+144,8)==1,'no caller seed/pass proof or issuer publication')
    x=Fixture(text);x.v.write(x.g+88,4,3);check(x.issue()==5023,'poisoned source cannot issue draw')
    x=Fixture(text);x.v.write(x.g+88,4,2);x.v.write(x.g+96,8,999);check(x.issue()==13,'foreign-frame pending upload cannot be sampled')
    add('unseeded-inside-pass-pending-release-and-poisoned-source-refusal')
    for counter in (0,0xFFFFFFFF):
        x=Fixture(text);x.v.write(x.r+144,8,counter);before=x.v.raw(x.req,128);check(x.issue()==534 and x.v.raw(x.req,128)==before,'sequence zero/exhaustion no output')
    x=Fixture(text);x.v.write(x.r+144,8,0xFFFFFFFE);check(x.issue()==0 and (x.v.read(x.req+56,8)&0xFFFFFFFFFFFF0000)==0xB100FFFFFFFE0000,'last finite sequence')
    add('monotonic-request-sequence-overflow-and-last-admissible')
    x=Fixture(text);x.v.write(x.r+20,4,1);check(x.v.invoke('brr_enter',x.r)==170 and x.v.read(x.r+20,4)==1 and x.v.read(x.c+20,4)==0,'failed own CAS never unlocks')
    x=Fixture(text);x.v.write(x.c+20,4,1);check(x.v.invoke('brr_enter',x.r)==170 and x.v.read(x.c+20,4)==1 and x.v.read(x.r+20,4)==0,'failed coordinator CAS releases only own lock')
    x=Fixture(text);x.v.write(x.r+16,4,102);check(x.v.invoke('brr_enter',x.r)==1444 and x.v.read(x.r+20,4)==0,'foreign thread no lock')
    add('thread-and-two-owner-CAS-ownership')
    for off,value in ((40,2),(48,999),(64,999),(72,999),(80,999),(88,999),(96,999)):
        x=Fixture(text);check(x.issue()==0,'issued request');x.v.write(x.t+128+off,8,value);x.v.put(x.req,x.v.raw(x.t+128,128));check(x.validate()==0 and x.bind()==13,'even retained stale realm rejected by current issuer')
    x=Fixture(text);check(x.issue()==0,'issued request');x.v.write(x.t,4,3);check(x.validate()==13,'same ticket cannot record twice')
    add('prepared-ticket-current-frame-extent-session-and-single-use')
    x=Fixture(text);before=x.v.raw(x.out,96);check(x.v.invoke('brr_rollback_unrecorded',x.r)==0 and x.v.raw(x.out,96)==before,'NULL provisional ticket rollback')
    x.v.write(x.r+104,8,x.t);x.v.write(x.t,4,2);check(x.v.invoke('brr_rollback_unrecorded',x.r)==0 and x.v.read(x.t,4)==2,'possible command intent retained')
    add('rollback-null-and-at-most-once-retention')
    for coordinator_state,phase,expected in ((3,3,170),(2,3,170),(2,0,13)):
        x=Fixture(text);x.v.write(x.c+12,4,coordinator_state);x.v.write(x.t,4,2);x.setstatus(phase,x.child if phase else 0,x.frame if phase else 0)
        check(x.v.invoke('brr_collect_locked',x.r)==expected and x.v.read(x.t,4)==2,'no premature destroy on newer/active/unretired recording')
    add('collect-requires-own-retirement-and-same-epoch-idle')
    x=Fixture(text);packet=x.v.raw(x.c+2176,192);releases=[]
    def release_fail(v):releases.append(v.raw(v.reg('rdx'),192));v.set('eax',13)
    x.v.callbacks['boom_vulkan_frame_record_release']=release_fail
    check(x.v.invoke('bc_release_locked',x.c)==13 and x.v.read(x.c+128,4)==1 and x.v.read(x.c+132,4)==1,'failed release retains lease and recovery state')
    check(x.v.raw(x.c+2176,192)==packet,'failed release exact packet preserved')
    def release_ok(v):releases.append(v.raw(v.reg('rdx'),192));v.set('eax',0)
    x.v.callbacks['boom_vulkan_frame_record_release']=release_ok
    check(x.v.invoke('boom_vulkan_blit_record_retry_release',x.r)==0 and x.v.read(x.c+128,4)==0 and releases==[packet,packet],'explicit renderer recovery exact packet once, no commands')
    check(set(x.v.events)=={'GetCurrentThreadId','boom_vulkan_frame_record_release'},'retry has no status/frame/GPU dispatch')
    add('failed-release-retains-exact-packet-and-retry-never-records')
    for success in (False,True):
        x=Fixture(text);x.v.write(x.c+160,4,1);x.v.write(x.c+8192+16,8,x.t);x.v.write(x.t,4,3);x.v.write(x.g+88,4,2);x.v.write(x.g+92,4,1);x.v.write(x.g+96,8,1)
        x.v.callbacks['boom_vulkan_frame_record_release']=lambda v:v.set('eax',0)
        def end(v):
            check(v.reg('rcx')==x.s and v.reg('rdx')==x.frame,'exact lower end token')
            if success:x.setstatus(0,0,0)
            v.set('eax',0 if success else 1460)
        x.v.callbacks['boom_vulkan_frame_owner_end']=end
        check(x.v.invoke('boom_vulkan_record_coordinator_finish',x.c)==(0 if success else 1460),'lower timeout/success preserved')
        check(x.v.read(x.g+88,4)==(1 if success else 2) and x.v.read(x.g+92,4)==(0 if success else 1),'upload layout/pin publication bound to exact successful end')
        check(x.v.read(x.t,4)==(4 if success else 3),'ticket reference retirement bound to completion')
    add('synchronous-end-only-upload-commit-timeout-retains')
    x=Fixture(text);x.v.write(x.c+160,4,1);x.v.write(x.c+8192+16,8,x.t);x.v.write(x.t,4,3);x.v.write(x.g+88,4,2);x.v.write(x.g+92,4,1);x.v.write(x.g+96,8,1)
    x.v.callbacks['boom_vulkan_frame_record_release']=lambda v:v.set('eax',0)
    def abort(v):x.setstatus(0,0,0);v.set('eax',0)
    x.v.callbacks['boom_vulkan_frame_owner_abort']=abort
    check(x.v.invoke('boom_vulkan_record_coordinator_abort',x.c)==0 and x.v.read(x.g+88,4)==3 and x.v.read(x.t,4)==5,'abort poisons pending upload without claiming success contents')
    add('abort-never-commits-pending-upload-or-pixels')
    x=Fixture(text);x.setstatus(3,x.child,999);x.v.callbacks['boom_vulkan_frame_record_release']=lambda v:v.set('eax',0)
    check(x.v.invoke('boom_vulkan_record_coordinator_abort',x.c)==13 and 'boom_vulkan_frame_owner_abort' not in x.v.events,'newer frame never consumed')
    add('unknown-newer-frame-retains-without-aborting-foreign-work')
    # Registry membership can change between init and open. The complete
    # renderer block is rechecked now, before creating even the first resource.
    import struct
    for overlap in (8192,12288):
        x=Fixture(text);x.v.write(x.c+12,4,2);x.v.write(x.r+12,4,1);x.setstatus(0,0,0)
        x.v.write(x.g+8,8,x.r+overlap)
        x.v.put(x.req,struct.pack('<8IQQIIQ',0x31434242,1,64,0,2,2,4,4,x.f,16,0x7F,1,0))
        called=[]
        def stop(v):called.append(True);v.set('eax',5)
        x.v.callbacks['brs_owner_open']=stop
        check(x.v.invoke('boom_vulkan_blit_record_open',x.r,x.req)==87 and not called and x.v.read(x.r+12,4)==1,'current registry overlap rejects at exact full-owner seam before resource/state side effects')
    add('open-revalidates-complete-owner-after-other-registration')
    x=Fixture(text);x.v.write(x.c+12,4,2);x.v.write(x.r+12,4,1);x.setstatus(0,0,0);x.v.write(x.g,4,0)
    x.v.write(x.r+8192,4,0x31525242)
    x.v.put(x.req,struct.pack('<8IQQIIQ',0x31434242,1,64,0,2,2,4,4,x.f,16,0x7F,1,0))
    check(x.v.invoke('boom_vulkan_blit_record_open',x.r,x.req)==13 and x.v.read(x.r+12,4)==1,'pre-registration initializer pollution in unused tickets cannot reach resource-open')
    for malformed in (6,0x31525242,0xFFFFFFFF):
        x=Fixture(text);x.v.write(x.c+12,4,2);x.setstatus(0,0,0);x.v.write(x.t,4,malformed);x.v.write(x.t+48,8,0xBAD)
        check(x.v.invoke('brr_collect_locked',x.r)==13 and x.v.read(x.t+48,8)==0xBAD,'unknown ticket state cannot become DestroyFramebuffer pointer')
    add('pre-registration-ticket-pollution-and-unknown-state-fail-closed')
    return cases

def main():
    p=argparse.ArgumentParser();p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    proof=json.loads(a.source_verification.read_text());check(proof['source_only'] and proof['abi']==S.ABI,'current Source authority')
    for r in proof['inputs']:S.checked(r)
    actual=S.checked(proof['assembly']).read_text();canonical=S.checked(proof['canonical_assembly']).read_text();check(actual==canonical,'complete actual/canonical ASM equality')
    old=S.OLD.read_text();control=S.KERNEL.read_text();projected,inverse=S.projection(old);commands,cmdinv=S.commands(old)
    facts=S.audit(actual,control,old,projected,commands)
    cases=tests(actual)
    for before,after in [('mov DWORD PTR [r8+92],0','mov DWORD PTR [r8+92],1'),('cmp DWORD PTR [rbx+BC_STATUS+44],3','cmp DWORD PTR [rbx+BC_STATUS+48],3'),
                         ('mov DWORD PTR [r12+136],1','mov DWORD PTR [r12+136],0'),('mov DWORD PTR [rdi+88],3','mov DWORD PTR [rdi+88],1'),
                         ('lea rdx,[rbx+BC_GUARD]','lea rdx,[rbx+BC_FRAME]')]:
        mutated=actual.replace(before,after);check(mutated!=actual,'mutation applied')
        try:S.audit(mutated,control,old,projected,commands)
        except ValueError:pass
        else:raise AssertionError('source inverse/guard accepted mutation '+before)
    cases.append('five-negative-source-inverse-guard-mutations')
    S.save(a.receipt,dict(verified=True,source_only=True,source_verification=S.artifact(a.source_verification),source_test=S.artifact(__file__),
        cases=cases,case_count=len(cases),facts=facts,actual_source_branch_execution=True,
        lower_callbacks_controlled_metadata_models=True,GPU_dispatch_reachable=False,machine_verified=False,native_verified=False,GPU_verified=False,
        original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False))
    print(json.dumps(S.artifact(a.receipt)))

if __name__=='__main__':main()
