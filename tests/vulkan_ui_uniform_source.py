"""Pure Source/layout/reference checks. This does not execute the ASM writer."""
from pathlib import Path
import argparse,copy,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'Cargo.toml').is_file() and (p/'scripts/vulkan-ui-shader-source.py').is_file())
p=ROOT/'scripts/vulkan-ui-uniform-source.py'
s=importlib.util.spec_from_file_location('uniform667_Source_tests',p);U=importlib.util.module_from_spec(s);s.loader.exec_module(U)

def require(v,m):
    if not v:raise AssertionError(m)
def rejects(fn,label):
    try:fn()
    except ValueError:return
    raise AssertionError('Source refusal accepted: '+label)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    proof,c=U.load_prepared(a.source_verification);cases=[];trials=0
    require([r['name'] for r in c['programs']]==list(U.S.PROGRAMS),'all seven actual programs')
    for row in c['programs']:
        pid=row['id']
        for seed in (1,3):
            values=U.values_for(c,pid,seed);raw,expected=U.explicit_input(c,pid,values)
            require(U.copy_plan_reference(c,pid,raw)==expected,'all-member Source copy plan equals formal664 packer')
            require(raw[16:80]==expected[:64] and raw[80:144]==expected[64:128],'non-symmetric matrices preserve Matrix4f scalar sequence')
            transpose=struct.pack('<16f',*[values['ModelViewMat'][4*j+i] for i in range(4) for j in range(4)])
            require(expected[:64]!=transpose,'test matrix distinguishes an accidental transpose')
            require(expected[128:132]==struct.pack('<f',-0.0),'signed zero retained')
            if row['std140_bytes']==192:
                require(expected[152:160]==bytes(8) and expected[180:192]==bytes(12),'all fog std140 padding zero')
                for shape in (-(1<<31),(1<<31)-1,0x7f800000):
                    values['FogShape']=[shape];typed,packed=U.explicit_input(c,pid,values)
                    require(U.copy_plan_reference(c,pid,typed)==packed and packed[176:180]==struct.pack('<i',shape),'FogShape is signed32 data, never a float lane')
            trials+=1
    cases.append('all7-nondefault-dynamic-snapshots-source-copy-plan-equals-formal664-packer')
    cases.append('non-symmetric-matrices-no-transpose-signed-zero-fog-padding-and-int32')
    negatives=0
    for row in c['programs']:
        raw,_=U.explicit_input(c,row['id'],U.values_for(c,row['id']))
        for lane in range(row['float_components']):
            changed=bytearray(raw);struct.pack_into('<I',changed,16+lane*4,0x7fc00001)
            rejects(lambda:U.copy_plan_reference(c,row['id'],changed),'each finite Source component');negatives+=1
        values=U.values_for(c,row['id'])
        for name in tuple(values):
            bad=copy.deepcopy(values);del bad[name];rejects(lambda:U.explicit_input(c,row['id'],bad),'complete explicit field '+name)
        for value in (float('inf'),float('-inf'),float('nan'),1e300):
            bad=copy.deepcopy(values);bad['ColorModulator'][0]=value;rejects(lambda:U.explicit_input(c,row['id'],bad),'nonfinite or overflow float32')
        bad=copy.deepcopy(values);bad['ModelViewMat']=[1];rejects(lambda:U.explicit_input(c,row['id'],bad),'partial matrix')
    cases.append('every-float-lane-source-nonfinite-refusal-and-complete-explicit-member-requirement')
    for pid in (0,8,-1,True):rejects(lambda:U.explicit_input(c,pid,{}),'unknown program')
    for name,value in (('FogShape',[1.0]),('FogShape',[1<<31])):
        bad=U.values_for(c,7);bad[name]=value;rejects(lambda:U.explicit_input(c,7,bad),'signed32 typed fog')
    cases.append('closed-program-IDs-and-real-signed32-FogShape-values')
    _,model,_=U.B.source_inputs(U.checked(proof['shader_source_verification']))
    for mutate in (
        lambda m:m['programs']['position']['uniform_block']['members'][5].update(offset=152),
        lambda m:m['programs']['rendertype_gui']['uniform_block'].update(size=160),
        lambda m:m['Java_source']['uniform_suppliers']['ColorModulator']['value_calls'][0]['member'].update(name='fakeDefault')):
        bad=copy.deepcopy(model);mutate(bad);rejects(lambda:U.derive(bad),'wrong Source layout or getter provenance')
    cases.append('Source-profile-layout-and-original-gfn-getter-provenance-mutations-reject')
    for ref in proof['inputs']:U.checked(ref)
    result=U.save(a.receipt,dict(verified=True,source_only=True,source_verification=U.artifact(a.source_verification),
        test_API=U.artifact(__file__),case_count=len(cases),cases=cases,nondefault_program_snapshots=trials,
        per_lane_Source_nonfinite_cases=negatives,formal664_packer_reference=True,
        ASM_writer_or_reader_executed=False,assembler_executed=False,Native_GPU_Java_or_Guest_executed=False,
        invalid_runtime_output_unchanged_and_atomic_publication_verification='Root Native fixture pending',full_game_ready=False))
    print(json.dumps(result))
if __name__=='__main__':main()
