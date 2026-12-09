"""Replay complete support and repeated-CP corruption checks for reference graphs."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
M=load('graph_support_existing_suite',ROOT/'tests/derived_reference_lambdaform_multidomain_support_source.py');F=M.F
def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);sites=proof['entry_shape']['invoke_sites'];assert len(sites)==2
    before="('second signature domain erased',lambda s:s['call_sites'].pop())"
    extra="('one repeated original occurrence erased',lambda s:s['call_sites'][0]['occurrences'].pop()),"+before
    run_,inverse=F.H.project(M.run,[("b['constant']==28","b['constant']=="+str(sites[1]['constant'])),(before,extra)],dict(__file__=__file__))
    run_(args);path=args.output/'verification.json';value=json.loads(path.read_bytes());value.update(graph_suite_inverse=inverse,all_repeated_source_occurrences_checked=True);value['inputs'].append(F.A.artifact(M.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
