"""New original virtual constraints that reference an unchanged complete table.

The mature producer retains its exact source/Code/site/data checks. This
separate branch admits no new table and independently replays every retained
referenced table from the original cache; receiver pruning remains forbidden.
"""
import copy
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('constraint_original_dispatch','original-dispatch-data-source.py')
H=load('constraint_exact_Source_projection','normal-lambda-initializer-source.py')
require=F.require
_project,SOURCE_INVERSE=H.project(F.project,[
    ("wanted and additions['selected_dispatch_sites']and additions['selected_dispatch_tables']",
     "wanted and additions['selected_dispatch_sites']and not additions['selected_dispatch_tables']")],{})


def project(sources,current,delta):
    additions=delta['source_map_additions'];wanted=additions['selected_dispatch_data_sha256']
    require(wanted and all(name.startswith('boom_batch_vconstraints_')for name in wanted)and not additions['selected_dispatch_tables'],
        'Only new original constraints referencing retained complete tables')
    cache=F.B.Sources();contract=sources.summary['dispatch'];F.A.checked(contract['index']);reader=F.D.Dispatch(contract,cache);tables={}
    for site in additions['selected_dispatch_sites'].values():
        ident=str(site['table']);row=current['selected_dispatch_tables'][ident]
        require(row==reader.table(int(ident)),'Retained original table must remain complete and exact; pruning is forbidden')
        tables[ident]=copy.deepcopy(row)
    result=_project(sources,current,delta)
    return dict(result,retained_complete_tables=tables,retained_tables_independently_replayed=True,constraint_only_Source_inverse=SOURCE_INVERSE)
