"""Read-only plan boundary regressions for the Class-byte component builder."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('class_bytes_build_Source_tests',
    ROOT/'scripts/class-bytes-match-build.py')
B = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = B
spec.loader.exec_module(B)
S = B.S


def run(plan_file, receipt):
    plan_ref = S.artifact(plan_file)
    base = B.context(plan_ref)
    raw = Path(plan_file).read_bytes()
    loads = json.loads
    mutations = []
    for name, value in (('schema','other'), ('verified',False),
                       ('original_class_definition_admitted',True), ('Native_or_game_executed',True),
                       ('process_counts',dict(ML=3,LINK=1)), ('DLL',str(ROOT/'outside.dll'))):
        changed = copy.deepcopy(base)
        changed[name] = value
        mutations.append((name,changed))
    for index in range(3):
        changed = copy.deepcopy(base)
        changed['commands'][index]['argv'][0] = 'unplanned.exe'
        mutations.append(('executable-'+str(index),changed))
    changed = copy.deepcopy(base)
    changed['commands'][0]['argv'].append('/Z7')
    mutations.append(('extra-tool-option',changed))
    changed = copy.deepcopy(base)
    changed['commands'][2]['argv'][1] = '@other.rsp'
    mutations.append(('different-response',changed))
    changed = copy.deepcopy(base)
    changed['commands'][0]['log'] = str(ROOT/'outside.log')
    mutations.append(('outside-log',changed))
    rejected = []
    for name, changed in mutations:
        def controlled_loads(value, *args, **kwargs):
            return copy.deepcopy(changed) if value == raw else loads(value,*args,**kwargs)
        with mock.patch.object(B.json,'loads',side_effect=controlled_loads):
            try:
                B.context(plan_ref)
            except (ValueError,KeyError,TypeError) as error:
                rejected.append(dict(case=name, reason=str(error)))
            else:
                raise AssertionError('Accepted altered machine plan: '+name)
    current = B.context(plan_ref)
    S.require(current == base and B.snapshot(base['inputs']) == base['inputs'],
        'All actual Source/runtime/plan inputs remain unchanged')
    for event, argument in (('subprocess.Popen', (None,['unplanned.exe'],None,None)),
                            ('ctypes.dlopen', ('unplanned.dll',))):
        try:
            sys.audit(event,*argument)
        except ValueError:
            rejected.append(dict(case=event, rejected=True))
        else:
            raise AssertionError('Source-only build admission allowed '+event)
    return S.save(receipt,dict(verified=True, Source_only=True, test_API=S.artifact(__file__),
        plan=plan_ref, inputs=base['inputs'], inputs_before_after_equal=True,
        rejections=rejected, rejection_count=len(rejected), ML_LINK_Native_JVM_GPU_executed=False,
        original_game_started=False))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--plan',type=Path,required=True)
    ap.add_argument('--receipt',type=Path,required=True)
    args = ap.parse_args()
    B.C.ignored(args.receipt)
    print(json.dumps(run(args.plan,args.receipt)))
