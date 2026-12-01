"""Root-only actual/canonical machine builder for frozen661 Source handoff.

Builds only the new provider, reuses exact653 combined/Win32 units and compares
whole COFF and PE. It never executes the DLL or original game.
"""
from pathlib import Path
import argparse
import importlib.util
import json
import sys
import time
import traceback

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'native/providers/vulkan_blit_screen.asm.inc').exists())
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=module('record_machine_source',(HERE/'vulkan-record-only-source.py') if (HERE/'vulkan-record-only-source.py').exists() else ROOT/'scripts/vulkan-record-only-source.py')
V=module('record_machine_tools',ROOT/'scripts/vulkan-render-owner-source.py')
C=module('record_machine_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')

def build(output,source_verification,source_tests):
    out=Path(output).resolve();S.check(out.is_relative_to(ROOT/'.boom') and not out.exists(),'fresh ignored project output')
    proof=json.loads(Path(source_verification).read_text());tests=json.loads(Path(source_tests).read_text())
    S.check(proof['verified'] and proof['source_only'] and proof['abi']==S.ABI,'exact current Source provider ABI')
    S.check(tests['verified'] and tests['source_only'] and tests['source_verification']==S.artifact(source_verification),
            'exact frozen Source branch/negative-check receipt')
    for r in proof['inputs']:S.checked(r)
    for k in ('source_model','assembly','canonical_assembly','resource_inverse','command_inverse','original_blit_model','lower_candidate','lower_verification'):S.checked(proof[k])
    S.check(S.checked(proof['assembly']).read_bytes()==S.checked(proof['canonical_assembly']).read_bytes(),'whole produced Source equality')
    lower=json.loads(S.checked(proof['lower_candidate']).read_text())
    S.check(lower['units']==proof['lower_units'] and len(lower['units'])==2,'unchanged unique combined lower and Win32 unit')
    for u in lower['units']:
        for k in ('assembly','object','canonical_assembly','canonical_object'):S.checked(u[k])
    libs=[V.SDK/(n+'.lib') for n in ('kernel32','user32')]
    inputs=[S.artifact(p) for p in (__file__,S.__file__,C.__file__,V.__file__,source_verification,source_tests,V.TOOLS/'ml64.exe',V.TOOLS/'link.exe',*libs)]
    inputs += proof['inputs']+[proof[k] for k in ('assembly','canonical_assembly','source_model','resource_inverse','command_inverse','lower_candidate','lower_verification')]
    for u in lower['units']:inputs += [u[k] for k in ('assembly','object','canonical_assembly','canonical_object')]
    exports=S.EXPORTS|{n for u in lower['units'] for n in u['exports']}
    out.mkdir(parents=True);started=time.monotonic()
    try:
        rows=[];facts=[];images=[]
        for mode in ('actual','canonical'):
            d=out/mode;d.mkdir();a=d/'record-only.asm';o=d/'record-only.obj';image=d/'vulkan-record-only.dll'
            src=proof['assembly' if mode=='actual' else 'canonical_assembly']
            S.save(a,S.checked(src).read_text())
            assemble=[V.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(o),a]
            S.save(d/'assemble-command.json',[str(x) for x in assemble]);V.execute(assemble,d/'assembler.log')
            f=C.normalized_coff(o);facts.append(f)
            S.check(set(f['exports'])==S.EXPORTS and set(f['imports'])==S.IMPORTS,'exact new provider COFF public/foreign symbols')
            S.check(all(not s['size'] for n,s in f['sections'].items() if n in ('.data','.bss')),'no mutable process-global provider data')
            key='object' if mode=='actual' else 'canonical_object'
            link=[V.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT',
                  '/BREPRO','/OUT:'+str(image),o,*[u[key]['path'] for u in lower['units']],*libs,*['/EXPORT:'+n for n in sorted(exports)]]
            S.save(d/'link-command.json',[str(x) for x in link]);V.execute(link,d/'linker.log')
            rows.append(dict(assembly=S.artifact(a),object=S.artifact(o)));images.append(S.artifact(image))
        S.check(facts[0]==facts[1],'whole normalized actual/canonical COFF equality')
        S.check(Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'whole actual/canonical PE byte equality')
        for r in inputs:S.checked(r)
        unit=dict(role='canonical-journal-record-only-blit',**rows[0],canonical_assembly=rows[1]['assembly'],canonical_object=rows[1]['object'],
                  exports=sorted(S.EXPORTS),imports=sorted(S.IMPORTS))
        candidate=S.save(out/'candidate.json',dict(schema='ASM_canonical_journal_record_only_candidate_v1',record_only_abi=S.ABI,
            source_handoff=S.artifact(source_verification),source_tests=S.artifact(source_tests),units=[unit],
            lower_candidate=proof['lower_candidate'],lower_verification=proof['lower_verification'],lower_units=lower['units'],
            actual_image=images[0],canonical_image=images[1],inputs=inputs,old_blit_object_linked=False,
            unique_combined_guard_lower=True,old_window_unit_reused=True,Native_or_GPU_executed=False,
            original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False))
        verification=S.save(out/'verification.json',dict(verified=True,candidate=candidate,complete_COFF_equal=True,
            complete_PE_byte_equal=True,inputs_before_after_equal=True,ML64_invocations=2,LINK_invocations=2,
            independent_machine_review_required=True,Native_or_GPU_executed=False,elapsed_seconds=time.monotonic()-started))
        return dict(candidate=candidate,verification=verification)
    except BaseException as e:
        S.save(out/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc(),inputs=inputs))
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('output','source-verification','source-tests'):p.add_argument('--'+n,type=Path,required=True)
    print(json.dumps(build(**vars(p.parse_args()))))
