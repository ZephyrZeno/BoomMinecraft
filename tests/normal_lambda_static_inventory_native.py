"""Run the whole static cohort with bounded larger controlled allocation cells.

This reuses the frozen native checks with exact Source inverses. The larger
fixture cells cover actual capture payloads up to15 QWORDs without overlapping
the next allocation. Original Java, heap/type/trace services remain peers.
"""
from pathlib import Path
import argparse,importlib.util,types

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
T=load('static_inventory_frozen_native',ROOT/'tests/normal_lambda_static_cohort_native.py')
H=load('static_inventory_native_inverses',ROOT/'scripts/normal-lambda-initializer-source.py')


def fixture(imports,records):
    targets={g['contract']['implementation_member']['method']:len(g['contract']['implementation_arguments'])for g in records}
    ctors={g['object_constructor']['method']for g in records};assert len(ctors)==1;object_ctor=next(iter(ctors))
    producer,inverse=H.project(T.N.I.fixture,[
        ("target=record['contract']['implementation_member']['method'];object_ctor=record['object_constructor']['method']",'# Explicit original static cohort.'),
        ("assert uid in(target,object_ctor)","assert uid in targets or uid==object_ctor"),
        ('if uid==target:','if uid in targets:'),
        ("range(len(record['contract']['implementation_arguments']))","range(targets[uid])"),
        ('test_allocations QWORD 512 DUP(0)','test_allocations QWORD 16384 DUP(0)'),
        (' shl rax,6\\n',' shl rax,8\\n'),
    ],dict(targets=targets,object_ctor=object_ctor))
    return producer(imports,None),dict(complete_original_fixture_projection=inverse,allocation_stride=256,max_payload_bytes=120)


_runner,RUN_INVERSE=H.project(T.run,[
    ('text,inverse=N.fixture(code[\'imports\'],records)',"text,inverse=fixture(code['imports'],records)"),
    ('allocations=(U64*512)', 'allocations=(U64*16384)'),
    ("ctypes.string_at(closure+g['layout']['payload_bytes'],64-g['layout']['payload_bytes'])==bytes([0xCC])*(64-g['layout']['payload_bytes'])",
     "ctypes.string_at(closure+g['layout']['payload_bytes'],256-g['layout']['payload_bytes'])==bytes([0xCC])*(256-g['layout']['payload_bytes'])"),
    ('for path in(__file__,N.__file__','for path in(__file__,CURRENT_FILE,H.__file__,N.__file__'),
    ('def command(argv,name):',"def command(argv,name):\n        if name=='link':\n            response=out/'link.rsp';response.write_text('\\n'.join(subprocess.list2cmdline([value])for value in argv[1:])+'\\n',encoding='utf8');inputs.append(artifact(response));argv=[argv[0],'@'+str(response)]"),
    ('fixture_source_inverse=inverse,','fixture_source_inverse=dict(inverse,runner_Source_inverse=RUN_INVERSE),'),
],dict(fixture=fixture,CURRENT_FILE=__file__,H=H))
_runner.__globals__['RUN_INVERSE']=RUN_INVERSE


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();args.all_sites=True
    _runner(args)
