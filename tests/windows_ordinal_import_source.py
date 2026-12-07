"""Join real SDK imports/system exports/current PE thunks and reject altered joins."""
from pathlib import Path
import argparse,importlib.util,json,mmap,copy,struct
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('ordinal_tests_Source',ROOT/'scripts/windows-ordinal-import-source.py');A=load('ordinal_tests_IO',ROOT/'scripts/original-source-delta.py');E=load('ordinal_tests_PE',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')
NAMES=('WSAStartup','WSACleanup','WSAGetLastError','socket','closesocket')
def run(args):
    br=A.artifact(args.image);build=json.loads(A.checked(br).read_bytes());lr=A.artifact(args.library);library=A.checked(lr).read_bytes();dr=A.artifact(args.system_dll);pr=A.artifact(args.retained_object_PE);physical=json.loads(A.checked(pr).read_bytes());assert physical['EXE']==build['EXE'];rejected=[]
    def refuse(label,fn):
        try:fn()
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    with A.checked(build['EXE']).open('rb')as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)as raw,A.checked(dr).open('rb')as sf,mmap.mmap(sf.fileno(),0,access=mmap.ACCESS_READ)as system:
        image=E.PE(raw);sysimage=E.PE(system);aliases,proof=F.resolve(image,library,sysimage,NAMES);records=F.short_imports(library);imports=F.ordinal_iats(image);dll,exports=F.dll_exports(sysimage);image.iats.update(aliases);targets=[]
        # A materializer that already knows the qualified ordinal aliases may
        # resolve these imports immediately, leaving no pending entries. Derive
        # every occurrence from the original COFF relocation and fresh PE bases.
        assert physical['materialization']['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
        obj=A.checked(physical['object']);coff=E.COFF(obj)
        try:
            bases=physical['materialization']['section_bases']
            for section in coff.sections.values():
                if section['name']not in bases:continue
                for offset,kind,width,symbol in coff.relocations(section):
                    name=symbol[0]
                    if name not in NAMES:continue
                    address=E.target(image,coff,section,bases[section['name']],offset,kind,width)
                    assert E.named_target(image,name,address)=='import_thunk'
                    targets.append(dict(name=name,thunk_RVA=address,IAT_RVA=aliases[name]))
        finally:coff.close()
        for name,address,role in physical['pending']:
            if name in NAMES:assert dict(name=name,thunk_RVA=address,IAT_RVA=aliases[name])in targets
        assert {r['name']for r in targets}==set(NAMES)
        row=next(r for r in records if r['name']=='WSAStartup');bad=bytearray(library);struct.pack_into('<H',bad,row['payload_offset']+16,row['ordinal']+1);refuse('different SDK ordinal',lambda:F.resolve(image,bytes(bad),sysimage,NAMES))
        bad=bytearray(library);struct.pack_into('<H',bad,row['payload_offset']+6,0x14c);refuse('x86 short import object',lambda:F.short_imports(bytes(bad)))
        bad=bytearray(library);struct.pack_into('<H',bad,row['payload_offset']+18,4);refuse('name import substituted for ordinal',lambda:F.resolve(image,bytes(bad),sysimage,NAMES))
        refuse('missing actual DLL ordinal import',lambda:F.join(NAMES,records,{k:v for k,v in imports.items()if k!=(dll,row['ordinal'])},dll,exports))
        bad=dict(exports);bad['WSAStartup']+=1;refuse('system export ordinal mismatch',lambda:F.join(NAMES,records,imports,dll,bad))
        refuse('wrong DLL identity',lambda:F.join(NAMES,records,imports,'foreign.dll',exports))
        refuse('duplicate requested symbol',lambda:F.join(NAMES+('socket',),records,imports,dll,exports))
        refuse('interior import thunk address',lambda:E.named_target(image,targets[0]['name'],targets[0]['thunk_RVA']+1))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);inputs=[br,build['EXE'],lr,dr,pr,physical['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(E.__file__)]
    for r in inputs:A.checked(r)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,actual_build=br,actual_EXE=build['EXE'],SDK_library=lr,system_DLL=dr,ordinal_resolution=proof,all_current_generated_import_thunks_verified=targets,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,PE_or_system_code_modified=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,receipt=A.artifact(path),aliases=aliases,refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('image','library','system-dll','retained-object-PE','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
