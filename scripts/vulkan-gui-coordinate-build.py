"""Root-only paired ASM build for the finite coordinate renderer."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p/'Cargo.toml').is_file())
spec = importlib.util.spec_from_file_location('coordinate707_source', HERE/'vulkan-gui-coordinate-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
sp = importlib.util.spec_from_file_location('coordinate707_formal_build', ROOT/'scripts/vulkan-gui-pipeline-runtime-build.py')
B = importlib.util.module_from_spec(sp)
sp.loader.exec_module(B)


def build(args):
    out = args.output.resolve()
    S.S.need(not out.exists() and out.is_relative_to(ROOT/'.boom'), 'Fresh ignored coordinate machine output')
    out.mkdir(parents=True)
    proof_ref = S.S.artifact(args.source)
    proof = S.S.read(proof_ref)
    S.S.need(proof['verified'] and proof['Source_only'] and proof['abi'] == S.ABI
        and proof['complete_base_renderer_inverse'], 'Exact coordinate Source authority')
    asm = S.S.checked(proof['assembly']).read_text()
    S.S.need(asm == S.S.checked(proof['canonical_assembly']).read_text(), 'Whole Source equality')
    S.audit(asm)
    reuse_ref = S.S.artifact(ROOT/'.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/verification.json')
    reused = S.S.read(reuse_ref)
    S.S.need(reused['verified'] and reused['complete_COFF_pair_equal'] and reused['inputs_before_after_equal'], 'Actual G machine authority')
    objects = reused['reused_objects']
    S.S.need(len(objects) == 4 and len({r['path'].casefold() for r in objects}) == 4, 'Four exact reused objects')
    ml, link = B.TOOLS/'ml64.exe', B.TOOLS/'link.exe'
    libs = [B.SDK/(n+'.lib') for n in ('kernel32', 'user32')]
    refs = [proof_ref, proof['assembly'], proof['canonical_assembly'], proof['shader_manifest'],
        reuse_ref, *objects, *proof['inputs'], *[S.S.artifact(p) for p in
            (__file__, S.__file__, B.__file__, ml, link, *libs, sys.executable)]]
    plans = []
    for mode in ('actual', 'canonical'):
        d = out/mode
        d.mkdir()
        source = S.S.save(d/'gui-coordinates.asm', asm)
        obj = d/'gui-coordinates.obj'
        plans.append(dict(mode=mode, assembly=source, object=str(obj),
            command=[str(ml), '/nologo', '/c', '/Fo'+str(obj), source['path']]))
    old_command = json.loads((ROOT/'.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/link-command.json').read_bytes())
    old_exports = {s[len('/EXPORT:'):] for s in old_command if s.startswith('/EXPORT:')}
    exports = {n.replace(S.S.PREFIX, S.PREFIX) for n in old_exports}
    dll = out/'gui-coordinates-native.dll'
    command = [str(link), '/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
        '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:'+str(dll),
        plans[0]['object'], *[r['path'] for r in objects], *map(str, libs),
        *['/EXPORT:'+n for n in sorted(exports)]]
    refs.append(S.S.artifact(ROOT/'.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/link-command.json'))
    for r in refs: S.S.checked(r)
    S.S.save(out/'plan.json', dict(verified=True, source=proof_ref, plans=plans,
        LINK_command=command, reused_objects=objects, ML64_planned=2, LINK_planned=1,
        inputs=refs, Native_GPU_or_Guest_executed=False))
    if not args.execute_root:
        return S.S.artifact(out/'plan.json')
    for row in plans:
        B.execute(row['command'], Path(row['object']).with_suffix('.assembler.log'))
    C = S.module('coordinate707_coff', ROOT/'scripts/jimage-owner-candidate.py')
    refs.append(S.S.artifact(C.__file__))
    a, b = [C.normalized_coff(r['object']) for r in plans]
    S.S.need(a == b and set(a['exports']) == S.EXPORTS
        and set(a['imports']) == S.IMPORTS, 'Whole COFF pair and exact external symbol closure')
    S.S.save(out/'link-command.json', command)
    B.execute(command, out/'link.log')
    for r in refs: S.S.checked(r)
    return S.S.save(out/'verification.json', dict(verified=True, abi=S.ABI,
        source=proof_ref, units=[dict(mode=r['mode'], assembly=r['assembly'],
            object=S.S.artifact(r['object'])) for r in plans], DLL=S.S.artifact(dll),
        reused_objects=objects, reused_machine=reuse_ref, complete_COFF_pair_equal=True,
        complete_PE_pair_equal=False, ML64_invocations=2, LINK_invocations=1,
        inputs=refs, inputs_before_after_equal=True, Native_GPU_or_Guest_executed=False,
        original_Java_adapter=False, full_game_ready=False))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, default=ROOT/'.boom/vulkan-gui-coordinate-v707-a/source-a/verification.json')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--execute-root', action='store_true')
    print(json.dumps(build(p.parse_args())), flush=True)
