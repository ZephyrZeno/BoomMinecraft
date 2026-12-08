"""Preserve distinct original callers of one unprovided native declaration.

The target declaration remains identical; only source call-site binding may
differ. Every full original row is retained. Contradictory target facts and
invokedynamic contracts still fail the unchanged strict discovery checks.
"""
import copy
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('frontier_callsite_base',Path(__file__).with_name('original-provider-frontier-contracts-source.py'))
BASE=importlib.util.module_from_spec(spec);spec.loader.exec_module(BASE)


def discover(frontiers,selection,classes,read_class,*,current_symbols):
    canonical={};callers={};inputs=[];need=BASE.BASE.need
    for frontier in frontiers:
        rows=[]
        for row in frontier['rows']:
            if row['kind']!='method':rows.append(row);continue
            symbol=row['symbol'];match=re.fullmatch(r'boom_m(\d+)',symbol)
            need(match is not None,'Original method symbol required')
            if symbol in canonical and canonical[symbol]!=row:
                need({k:v for k,v in canonical[symbol].items()if k!='binding'}==
                    {k:v for k,v in row.items()if k!='binding'},
                    'Repeated original method target facts differ')
                for candidate in [canonical[symbol],row]:
                    binding=candidate.get('binding');method=candidate.get('method')
                    need(isinstance(binding,dict)and isinstance(method,dict)and
                        binding.get('label')==symbol and binding.get('kind')=='native_declaration'and
                        binding.get('resolved_method')==method.get('id')==int(match[1])and
                        binding.get('descriptor')==method.get('descriptor')and binding.get('implemented')is False,
                        'Distinct callers must join the same unimplemented original native declaration')
            elif symbol not in canonical:canonical[symbol]=copy.deepcopy(row);callers[symbol]=[]
            if row not in callers[symbol]:callers[symbol].append(copy.deepcopy(row))
            rows.append(canonical[symbol])
        inputs.append(dict(frontier,rows=rows))
    result=BASE.discover(inputs,selection,classes,read_class,current_symbols=current_symbols)
    result.update(original_method_frontier_call_sites=[dict(symbol=s,original_rows=callers[s])for s in sorted(callers)],
        distinct_original_callers_preserved=True,target_declarations_unchanged=True)
    return result
