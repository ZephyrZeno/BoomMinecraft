"""Retain non-method frontiers while reusing exact original-Code discovery.

Opaque contracts require separate implementations. They are retained verbatim
and never counted as methods, discharged by an export, or marked executable.
"""
import copy
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('frontier_contract_base',Path(__file__).with_name('original-provider-frontier-source.py'))
BASE=importlib.util.module_from_spec(spec);spec.loader.exec_module(BASE)


def discover(frontiers,selection,classes,read_class,*,current_symbols):
    method_inputs=[];opaque=[]
    for frontier in frontiers:
        rows=[]
        for row in frontier['rows']:
            kind=row['kind'];symbol=row['symbol']
            BASE.need(isinstance(kind,str)and re.fullmatch('[a-z][a-z_]*',kind)and
                isinstance(symbol,str)and symbol,'Explicit source frontier kind and identity required')
            if kind in('method','invokedynamic'):rows.append(row)
            elif row not in opaque:opaque.append(copy.deepcopy(row))
        method_inputs.append(dict(frontier,rows=rows))
    result=BASE.discover(method_inputs,selection,classes,read_class,current_symbols=current_symbols)
    result.update(pending_other_frontiers=opaque,opaque_frontiers_retained_verbatim=True,
        opaque_contract_execution_admitted=False,dependency_closure_complete=False,runtime_admission_complete=False)
    return result
