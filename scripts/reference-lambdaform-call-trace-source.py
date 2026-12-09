"""Extract every original reference call, including discarded/repeated calls.

This Source/test oracle does not execute Java or replace a game runtime. The
unchanged bytecode backend owns native emission. Trace PCs distinguish equal
expressions so separate original calls never collapse into one result.
"""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('call_trace_existing',ROOT/'scripts/derived-reference-lambdaform-multidomain-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F);need=F.require
changes=[(e['before'],e['after'])for e in F.DATAFLOW_SOURCE_INVERSE['edits']]
changes += [
    ('stack=[];fields={};casts=[];sites={};maps=[];result=None;used_parameters=set()','stack=[];fields={};casts=[];sites={};maps=[];result=None;used_parameters=set();call_trace=[]'),
    ("stack.append(dict(type='java/lang/Object',expression=dict(invoke_constant=constant,receiver=receiver['expression'],arguments=[a['expression']for a in args])))", "expression=dict(invoke_constant=constant,trace_PC=pc,receiver=receiver['expression'],arguments=[a['expression']for a in args]);call_trace.append(dict(PC=pc,constant=constant,expression=expression));stack.append(dict(type='java/lang/Object',expression=expression))"),
    ('return dict(program=program,holder=holder','return dict(call_trace=call_trace,program=program,holder=holder')]
_trace,SOURCE_INVERSE=F.H.project(F.BASE.entry_shape,changes,{})
def strip(value):
    if isinstance(value,dict):return {k:strip(v)for k,v in value.items()if k!='trace_PC'}
    if isinstance(value,list):return [strip(v)for v in value]
    return value
def graph(raw):
    traced=_trace(raw);calls=traced.pop('call_trace');shape=strip(traced);need(shape==F.entry_shape(raw),'Whole original dataflow must agree after removing trace identifiers')
    need([r['PC']for r in calls]==shape['invoke_PCs']and[(r['PC'],r['constant'])for r in calls]==[(p['pc'],p['operand']['Constant'])for p in shape['program']if p['opcode']==182],'Every original invocation must occur once in exact instruction order')
    need(len(calls)<=64,'Explicit controlled-fixture trace bound required')
    return dict(shape=shape,calls=calls,result=traced['result_expression'])
def evaluate(value,parameters,fields,results):
    if 'parameter'in value:return parameters[value['parameter']]
    if value.get('null'):return 0
    if 'cast'in value:return evaluate(value['value'],parameters,fields,results)
    if 'field_constant'in value:
        need(evaluate(value['receiver'],parameters,fields,results)==parameters[0]and parameters[0]!=0,'This fixture requires source-bound fields on the original receiver')
        return fields[value['field_constant']]
    if 'invoke_constant'in value:
        need(value.get('trace_PC')in results,'Only an earlier, separately recorded call result may be used')
        return results[value['trace_PC']]
    raise ValueError('Separate reference expression fixture required')
def expected(graph,parameters,fields,returns):
    need(len(returns)==len(graph['calls'])and len(parameters)==graph['shape']['parameter_count'],'Complete controlled inputs and per-call results required');results={};rows=[]
    for call,returned in zip(graph['calls'],returns):
        expr=call['expression'];receiver=evaluate(expr['receiver'],parameters,fields,results);args=[evaluate(a,parameters,fields,results)for a in expr['arguments']]
        rows.append(dict(PC=call['PC'],constant=call['constant'],receiver=receiver,arguments=args));results[call['PC']]=returned
    return rows,evaluate(graph['result'],parameters,fields,results)
