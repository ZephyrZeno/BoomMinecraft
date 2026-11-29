"""Normal NMTH metadata lookup tests for the shared original lookup kernel.

No JVM/game invocation, Java Code selection, Context or managed object is used.
The inherited-interface/default and loader-access boundaries stay explicit.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback
sys.dont_write_bytecode=True

def installed_root():
    for directory in Path(__file__).resolve().parents:
        if (directory/'native/providers/mhn_static_method_lookup.asm.inc').is_file() and (directory/'scripts/jimage-owner-candidate.py').is_file():
            return directory
    raise RuntimeError('Original shared lookup/project root not found')

ROOT=installed_root()
FIXTURE=Path(__file__).with_name('fixtures')/'mhn_member_lookup.asm'

def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as stream:
        if isinstance(value,str):stream.write(value)
        else:json.dump(value,stream,indent=2);stream.write('\n')
    return artifact(path)

def fixture_source(lookup_source,fixture=FIXTURE):
    return 'option casemap:none\n'+Path(lookup_source).read_text()+'\n'+Path(fixture).read_text()

class Metadata:
    """Normal MHRM512/NMTH144/Class64/range16/type-text16 VM metadata.

    The lookup has no Context, oop, callback, allocation or Class initialization.
    These are native immutable metadata arrays, not fabricated Java objects.
    """
    def __init__(self,dll):
        self.dll=dll;self.keep=[];self.cap=16
        self.pool=self.buffer(bytes(512));self.nmth=self.buffer(bytes(192))
        self.classes=self.buffer(bytes(16*64));self.ranges=self.buffer(bytes(16*16))
        self.method_ranges=self.buffer(bytes(16*8));self.facts=self.buffer(bytes(256))
        self.texts=self.buffer(bytes(16*16));self.ufmp=self.buffer(bytes(96))
        self.interfaces=self.buffer(struct.pack('<3I',8,8,8))
        self.p32(self.pool,0,0x4d48524d);self.p32(self.pool,4,1);self.p32(self.pool,8,512);self.p32(self.pool,12,self.cap)
        for offset,value in ((40,self.ufmp),(64,self.nmth),(72,self.classes),(80,self.interfaces),(88,self.method_ranges),(96,self.facts)):
            self.p64(self.pool,offset,C.addressof(value))
        for offset,value in ((208,self.cap),(212,256),(272,3),(280,2)):self.p32(self.pool,offset,value)
        self.p64(self.ufmp,56,C.addressof(self.texts))
        for ident in range(self.cap):
            text={6:'Lfixture/Shared;',7:'Lfixture/Shared;',12:'I',13:'J',14:'V'}.get(ident,'Lfixture/T'+str(ident)+';')
            chars=self.buffer(text.encode('utf-16-le'))
            self.p64(self.texts,ident*16,C.addressof(chars));self.p32(self.texts,ident*16+8,len(text));self.p32(self.texts,ident*16+12,1)
            self.p32(self.classes,ident*64,0xffffffff);self.p32(self.classes,ident*64+44,1)
            # source package/module/loader facts retained by the actual service.
            self.p32(self.classes,ident*64+8,int(ident==7));self.p32(self.classes,ident*64+12,ident)
        self.p32(self.classes,3*64,2);self.p32(self.classes,4*64,3)
        for ident in (5,8,10,11):self.p32(self.classes,ident*64+4,0x201)
        self.p32(self.classes,9*64,2);self.p32(self.classes,9*64+24,0);self.p32(self.classes,9*64+28,1)
        self.p32(self.classes,10*64+24,1);self.p32(self.classes,10*64+28,1)
        self.p32(self.classes,11*64+24,2);self.p32(self.classes,11*64+28,1)
        specs={
            2:[('object',1,[],2),('objProtected',4,[],2)],
            3:[('instance',1,[6],2),('abstract',0x401,[],2),('collision',9,[],2),
               ('protected',4,[],2),('private',2,[],2),('final',0x11,[],2),('caller',1,[],2)],
            4:[('instance',1,[6],2)],
            5:[('ownAbstract',0x401,[],2),('ownStatic',9,[],2)],
            8:[('default',1,[],2),('privateInterface',2,[],2),('staticInterface',9,[],2)]}
        chunks=[];self.by_name={}
        for ident in range(self.cap):
            first=len(chunks);methods=specs.get(ident,[])
            self.p32(self.method_ranges,ident*8,ident*10);self.p32(self.method_ranges,ident*8+4,len(methods))
            for slot,(name,mods,params,result)in enumerate(methods):
                raw=bytearray(144);namebuf=self.buffer(name.encode('utf-16-le'));parbuf=self.buffer(b''.join(struct.pack('<I',p)for p in params))
                struct.pack_into('<4I',raw,0,ident,slot,mods,len(params))
                struct.pack_into('<Q',raw,16,C.addressof(parbuf));struct.pack_into('<Q',raw,40,C.addressof(namebuf))
                struct.pack_into('<2I',raw,48,len(name),result)
                chunks.append(bytes(raw));self.by_name[(ident,name)]=(len(chunks)-1,slot,mods)
            self.p32(self.ranges,ident*16,first);self.p32(self.ranges,ident*16+4,len(methods));self.p32(self.ranges,ident*16+8,1)
        self.rows=self.buffer(b''.join(chunks));self.p32(self.facts,36,1)
        for off,val in ((0,0x4e4d5448),(4,1),(8,self.cap),(12,len(chunks)),(120,144),(124,16)):self.p32(self.nmth,off,val)
        self.p64(self.nmth,32,C.addressof(self.ranges));self.p64(self.nmth,40,C.addressof(self.rows))
        self.call=dll.boom_mhn_lookup_fixture;self.call.restype=C.c_uint32;self.call.argtypes=[C.c_void_p,C.c_void_p,C.c_uint32,C.c_void_p]

    def buffer(self,data):
        value=C.create_string_buffer(data,max(1,len(data)));self.keep.append(value);return value
    @staticmethod
    def p32(buf,offset,value):C.c_uint32.from_address(C.addressof(buf)+offset).value=value
    @staticmethod
    def p64(buf,offset,value):C.c_uint64.from_address(C.addressof(buf)+offset).value=value
    def lookup(self,start,name,params=(),result=2,coder=0):
        encoded=name.encode('latin-1'if coder==0 else 'utf-16-le');text=self.buffer(encoded)
        parameters=self.buffer(b''.join(struct.pack('<I',p)for p in params))
        query=self.buffer(struct.pack('<Q4IQ4Q',C.addressof(text),len(name),coder,len(params),result,C.addressof(parameters),0,0,0,0))
        output=self.buffer(bytes([0xa5])*32);before=bytes(self.pool)+bytes(self.rows)+bytes(self.classes)+bytes(self.ranges)+bytes(self.method_ranges)
        status=self.call(C.addressof(self.pool),C.addressof(query),start,C.addressof(output))
        assert before==bytes(self.pool)+bytes(self.rows)+bytes(self.classes)+bytes(self.ranges)+bytes(self.method_ranges),'lookup mutated normal metadata'
        if status:
            assert bytes(output)==bytes([0xa5])*32,'lookup modified output on failure'
            return dict(status=status,output_unchanged=True)
        row,uid,holder,slot,flags,reserved=struct.unpack('<Q4IQ',bytes(output))
        return dict(status=status,row=row,UID=uid,holder=holder,slot=slot,flags=flags,reserved=reserved)

def run_cases(dll):
    results=[]
    def case(name,body):
        f=Metadata(dll);value=body(f);results.append(dict(case=name,verified=True,**value));print(json.dumps(results[-1]),flush=True)
    def found(f,start,name,params=(),holder=None,slot=None,mods=None,coder=0):
        actual=f.lookup(start,name,params,coder=coder);assert actual['status']==0 and actual['reserved']==0
        if holder is not None:assert actual['holder']==holder
        if slot is not None:assert actual['slot']==slot
        if mods is not None:assert actual['flags']==0x06010000|mods
        return actual
    case('own_instance_REF5_metadata',lambda f:found(f,3,'instance',[6],holder=3,slot=0,mods=1))
    case('abstract_Code0_metadata_resolves',lambda f:found(f,3,'abstract',holder=3,slot=1,mods=0x401))
    case('inherited_abstract_Code0_metadata',lambda f:found(f,4,'abstract',holder=3,slot=1,mods=0x401))
    case('nearest_override_selected',lambda f:found(f,4,'instance',[6],holder=4,slot=0,mods=1))
    case('static_collision_returned_for_service_ICCE',lambda f:found(f,4,'collision',holder=3,slot=2,mods=9))
    case('private_modifier_not_reclassified_here',lambda f:found(f,3,'private',holder=3,slot=4,mods=2))
    case('final_modifier_not_reclassified_here',lambda f:found(f,3,'final',holder=3,slot=5,mods=0x11))
    case('CallerSensitive_fact_preserved',lambda f:found(f,3,'caller',holder=3,slot=6,mods=0x100001))
    case('UTF16_name_query',lambda f:found(f,3,'abstract',holder=3,mods=0x401,coder=1))
    def status(f,start,name,expected,params=(),result=2):
        r=f.lookup(start,name,params,result);assert r['status']==expected;return r
    case('missing_name',lambda f:status(f,4,'absent',1))
    case('different_argument_descriptor',lambda f:status(f,3,'instance',1,[12]))
    case('different_return_descriptor',lambda f:status(f,3,'abstract',1,result=12))
    def alias(f):
        r=found(f,3,'instance',[7],holder=3,slot=0,mods=1)
        params=C.c_uint64.from_address(r['row']+16).value
        assert C.c_uint32.from_address(params).value==6
        assert C.c_uint32.from_address(C.addressof(f.classes)+7*64+8).value==1
        return dict(**r,query_typeID=7,returned_original_typeID=6,loader_access_not_granted=True,original_loader_facts_unchanged=True)
    case('same_descriptor_distinct_loader_identity_retained',alias)
    case('interface_own_abstract_metadata',lambda f:found(f,5,'ownAbstract',holder=5,mods=0x401))
    case('interface_own_static_metadata',lambda f:found(f,5,'ownStatic',holder=5,mods=9))
    case('interface_Object_public_instance',lambda f:found(f,5,'object',holder=2,mods=1))
    case('interface_Object_protected_excluded',lambda f:status(f,5,'objProtected',1))
    case('class_inherited_interface_match_deferred',lambda f:status(f,9,'default',2))
    case('interface_inherited_default_deferred',lambda f:status(f,10,'default',2))
    case('inherited_interface_private_skipped',lambda f:status(f,9,'privateInterface',1))
    case('inherited_interface_static_skipped',lambda f:status(f,9,'staticInterface',1))
    def change(f,buf,offset,value,start,name,expected):
        f.p32(getattr(f,buf),offset,value);return status(f,start,name,expected)
    case('unprovided_Class_source_deferred',lambda f:change(f,'classes',3*64+44,0,3,'abstract',2))
    case('unprovided_NMTH_range_deferred',lambda f:change(f,'ranges',3*16+8,0,3,'abstract',2))
    case('range_reserved_invalid',lambda f:change(f,'ranges',3*16+12,1,3,'abstract',3))
    case('actual_original_Class_count_bound',lambda f:status(f,16,'instance',2))
    case('cyclic_parent_depth_bounded',lambda f:change(f,'classes',3*64,4,4,'absent',2))
    def unknowntype(f):
        f.p32(f.texts,2*16+12,0);return status(f,3,'abstract',2)
    case('unresolved_signature_type_deferred',unknowntype)

    return results

def main(args):
    out=args.output;out.mkdir(parents=True,exist_ok=False);refs=[];results=[];started=time.monotonic()
    try:
        lookup=args.lookup_source.resolve(strict=True);fixture=args.fixture.resolve(strict=True)
        refs=[artifact(__file__),artifact(lookup),artifact(fixture)]
        source=fixture_source(lookup,fixture)
        if args.validate_source_only:
            if args.expected_source is None or source.encode()!=args.expected_source.read_bytes():
                raise ValueError('Exact previously compiled full fixture source required')
            refs.append(artifact(args.expected_source))
            print(json.dumps(save(out/'verification.json',dict(verified=True,complete_source_replay_byte_equal=True,
                source_only=True,no_ML64_native_or_whole_VM=True,inputs=refs))),flush=True)
            return
        save(out/'owned-job.json',dict(pid=os.getpid(),tool_timeout_seconds=30,requires_external_owned_process_timeout_seconds=90))
        reader=ROOT/'scripts/jimage-owner-candidate.py'
        spec=importlib.util.spec_from_file_location('normal_member_lookup_COFF',reader);O=importlib.util.module_from_spec(spec);spec.loader.exec_module(O)
        refs += [artifact(reader),artifact(args.ml64),artifact(args.link)]
        norms=[];images=[];units=[]
        for label in ('actual','canonical'):
            directory=out/label;directory.mkdir();asm,obj,dll=[directory/n for n in ('lookup.asm','lookup.obj','lookup.dll')]
            save(asm,source)
            commands=[([str(args.ml64),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble'),
                ([str(args.link),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/EXPORT:boom_mhn_lookup_fixture','/OUT:'+str(dll),str(obj)],'link')]
            for command,stage in commands:
                save(directory/(stage+'-command.json'),command)
                with (directory/(stage+'.log')).open('xb')as log:
                    p=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
                if p.returncode:raise ValueError(stage+' '+label+' failed')
            norms.append(O.normalized_coff(obj));images.append(artifact(dll));units.append(dict(assembly=artifact(asm),object=artifact(obj)))
        if norms[0]!=norms[1] or norms[0]['imports'] or norms[0]['exports']!=['boom_mhn_lookup_fixture'] or images[0]['digest']!=images[1]['digest']:
            raise ValueError('Complete actual/canonical COFF and PE identity required')
        results=run_cases(C.WinDLL(images[0]['path']))
        if len(results)!=27 or refs!=[artifact(r['path'])for r in refs]:
            raise ValueError('Case count or direct input identity changed')
        report=dict(verified=True,scope='Shared original NMTH lookup metadata only; no access/interner/invocation/wholeVM',
            results=results,case_count=27,actual=units[0],canonical=units[1],actual_image=images[0],canonical_image=images[1],
            complete_COFF_equal=True,complete_PE_byte_equal=True,new_production_kernel_created=False,
            Result_flags_are_legacy_REF6_not_final_REF5_or_REF7=True,loader_access_remains_service_obligation=True,
            method_abstract_or_Code0_not_a_lookup_failure=True,inputs=refs,inputs_before_after_equal=True,
            elapsed_seconds=time.monotonic()-started)
        print(json.dumps(save(out/'verification.json',report)),flush=True)
    except BaseException as error:
        save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),cases_passed=results,inputs=refs));raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--lookup-source',type=Path,default=ROOT/'native/providers/mhn_static_method_lookup.asm.inc')
    parser.add_argument('--fixture',type=Path,default=FIXTURE)
    parser.add_argument('--ml64',type=Path,default=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/ml64.exe'))
    parser.add_argument('--link',type=Path,default=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/link.exe'))
    parser.add_argument('--validate-source-only',action='store_true')
    parser.add_argument('--expected-source',type=Path,help='Fresh byte comparison against an already assembled fixture source')
    main(parser.parse_args())
