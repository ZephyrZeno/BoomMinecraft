"""Check real retained-table constraints and reject incomplete or changed inputs."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import tempfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('retained_dispatch_tests', ROOT/'scripts/original-dispatch-retained-table-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def run(args):
    config = json.loads(F.T.A.checked(F.T.A.artifact(args.context)).read_bytes())
    src_ref = F.T.A.artifact(args.source)
    src = json.loads(F.T.A.checked(src_ref).read_bytes())
    current = json.loads(F.T.A.checked(src['new_source']).read_bytes())
    owners = json.loads(F.T.A.checked(config['current_source_owners']).read_bytes())['units']
    build = json.loads(F.T.A.checked(config['actual_build']).read_bytes())
    base = config['base']
    tables = {str(row['table']) for row in src['source_delta']['source_map_additions']['selected_dispatch_sites'].values()}
    actual = {}
    for ident in tables:
        matches = [u for u in owners.values() if 'boom_batch_vtable'+ident in u.get('exports', [])]
        F.require(len(matches) == 1, 'Each retained table requires one actual Source owner')
        actual[ident] = matches[0]
    with F.T.C.S.base_scope(Path(base['batch']),Path(base['plan'])):
        sources = F.T.C.Sources(Path(base['batch']),Path(base['plan']))
        good = F.project(sources,current,src['source_delta'],actual,build['objects'])
        rejected = []

        def reject(name,delta=None,table_map=None,objects=None,selection=None):
            try:
                F.project(sources,current if selection is None else selection,
                    src['source_delta'] if delta is None else delta,
                    actual if table_map is None else table_map,
                    build['objects'] if objects is None else objects)
            except (ValueError,KeyError,AssertionError):
                rejected.append(name)
            else:
                raise AssertionError('Accepted invalid retained dispatch input: '+name)

        bad = copy.deepcopy(src['source_delta']);bad['verified_unchanged_prefix_and_explicit_additions']=False
        reject('unchecked_delta',delta=bad)
        bad = copy.deepcopy(src['source_delta']);bad['source_map_additions']['selected_dispatch_tables']['0']={}
        reject('new_table_in_retained_only_profile',delta=bad)
        bad = copy.deepcopy(src['source_delta']);bad['source_map_additions']['selected_dispatch_data_sha256'].pop(next(iter(bad['source_map_additions']['selected_dispatch_data_sha256'])))
        reject('omitted_constraint_fragment',delta=bad)
        bad = dict(actual);bad.pop(next(iter(bad)))
        reject('omitted_retained_table_owner',table_map=bad)
        ident = next(iter(actual))
        bad = dict(actual);bad[ident]=dict(actual[ident],exports=[])
        reject('owner_does_not_export_table',table_map=bad)
        bad = dict(actual);bad[ident]=dict(actual[ident],complete_COFF_equal=False)
        reject('unpaired_owner',table_map=bad)
        objects = list(build['objects']);objects.remove(actual[ident]['object'])
        reject('owner_not_in_actual_graph',objects=objects)
        reject('duplicate_owner_in_actual_graph',objects=build['objects']+[actual[ident]['object']])
        selected = dict(current,selected_dispatch_tables=dict(current['selected_dispatch_tables']))
        changed = copy.deepcopy(selected['selected_dispatch_tables'][ident]);changed['rows']=changed['rows'][:-1]
        selected['selected_dispatch_tables'][ident]=changed
        reject('pruned_retained_receiver_table',selection=selected)
        bad = copy.deepcopy(src['source_delta']);label=next(iter(bad['source_map_additions']['selected_dispatch_sites']))
        bad['source_map_additions']['selected_dispatch_sites'][label]['descriptor']='()V'
        reject('changed_original_call_descriptor',delta=bad)
        bad = copy.deepcopy(src['source_delta']);symbol=next(iter(bad['source_map_additions']['selected_dispatch_data_sha256']))
        bad['source_map_additions']['selected_dispatch_data_sha256'][symbol]='0'*64
        reject('changed_original_constraint_bytes',delta=bad)
        with tempfile.TemporaryDirectory(prefix='retained-dispatch-fixture-',dir=ROOT/'.boom') as tmp:
            path=Path(tmp)/'table.asm'
            canonical=F.T.D.table_source(current['selected_dispatch_tables'][ident])
            table_symbol='boom_batch_vtable'+ident
            for name,text in (
                ('changed_retained_table_payload',canonical.replace('DWORD 056445350h,1,','DWORD 056445350h,2,',1)),
                ('missing_retained_table_export',canonical.replace('PUBLIC '+table_symbol+'\n','',1)),
                ('duplicate_retained_table_export','PUBLIC '+table_symbol+'\n'+canonical)):
                path.write_text(text,encoding='utf8',newline='\n')
                bad=dict(actual);bad[ident]=dict(actual[ident],assembly=F.T.A.artifact(path))
                reject(name,table_map=bad)
    output = args.output.resolve()
    F.require(output.is_relative_to(ROOT/'.boom') and not output.exists(),'Fresh ignored output required')
    output.mkdir(parents=True)
    proof = dict(verified=True,Source=src_ref,context=F.T.A.artifact(args.context),
        new_sites=len(good['sites']),retained_tables=len(good['retained_tables']),new_tables=0,
        original_complete_table_bytes_preserved=True,rejected=rejected,
        inputs=[src_ref,F.T.A.artifact(args.context),F.T.A.artifact(__file__),*good['inputs']],
        Native_or_JVM_executed=False,full_game_ready=False)
    (output/'verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8',newline='\n')
    print(json.dumps(dict(verified=True,sites=proof['new_sites'],tables=proof['retained_tables'],rejected=len(rejected))),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','context','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
