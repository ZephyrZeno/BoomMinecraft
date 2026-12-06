"""Qualify explicit stops for original targets whose operand Class is absent.

The full original dispatch inventory remains intact. Failed compiler records
are admitted only with the exact original Code and a real call operand whose
owner is the absent original Class. No Java body or library Class is supplied.
"""
from pathlib import Path
import hashlib,importlib.util,re,types

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

T=load('unavailable_pending_preserved','original-pending-method-source.py')
H=load('unavailable_pending_inverse','normal-lambda-initializer-source.py')
R=load('unavailable_pending_reuse','original-diagnostic-reuse-source.py')
N=load('unavailable_pending_append','original-native-declaration-diagnostic-source.py')
A,C,D=T.A,T.C,T.D
require=T.require


def validate_pending(sources,host,raw,member,method):
    if (method['assembly_emitted']and method['operand_verified']and
        method['stage']=='assembly_emitted_unlinked'and method['diagnostic']is None):return None
    require(method['stage']=='operand_verification'and method['operand_verified']is False and
        method['assembly_emitted']is False and method['assembly_unit']is None and
        method['references']==[]and method['bindings']==[],
        'Only the exact failed original operand-verification state is admitted')
    diagnostic=method['diagnostic'];match=re.fullmatch(r'Definition required: ([A-Za-z0-9_$/]+) from ([A-Za-z0-9_-]+)',diagnostic or '')
    require(match is not None,'Exact cached missing-Class diagnostic required')
    name=match[1];loader=host['origin']['loader']
    require(sources.lookup(loader,name)is None,'Unavailable operand Class must actually be absent')
    code=raw.code(member);require(code is not None and
        hashlib.sha256(code['bytes']).hexdigest()==method['code_sha256'],
        'Original unavailable target Code and digest required')
    sites=[]
    for op in C.I.stream(code['bytes']):
        if op['opcode']not in(182,183,184,185):continue
        constant=int.from_bytes(code['bytes'][op['pc']+1:op['pc']+3],'big');operand=raw.member(constant)
        if operand['owner']==name:sites.append(dict(pc=op['pc'],opcode=op['opcode'],constant=constant,operand=operand))
    require(sites,'Actual original call operand must name the absent Class')
    return dict(class_id=host['id'],UID=method['id'],missing_Class=name,lookup_loader=loader,
        compiler_loader_label=match[2],compiler_diagnostic=diagnostic,original_call_sites=sites,
        Code_SHA256=method['code_sha256'],source_Class_SHA256=host['origin']['sha256'],
        original_Method_Code_qualified=True,operand_verification_succeeded=False,
        implementation_supplied=False,diagnostic_only=True)


_qualify,QUALIFY_INVERSE=H.project(T.qualify,[
    ("require(method['assembly_emitted']and method['operand_verified']and method['stage']=='assembly_emitted_unlinked'and\n                        method['diagnostic']is None,'Only cached original Code awaiting selection is admitted')",
     'unavailable_operand = validate_pending(sources,host,raw,member,method)'),
    ("pending[uid]=dict(kind='unselected_method',symbol='boom_m'+str(uid)",
     "pending[uid]=dict(kind='unselected_method'if unavailable_operand is None else'method',symbol='boom_m'+str(uid)")],{})


def qualify(sources,current,delta,dispatch):
    facts=[]
    def validate(*args):
        result=validate_pending(*args)
        if result is not None:facts.append(result)
        return result
    # The frozen replay, ownership, selected-body exclusions, Code hashes and
    # locked compiler-shard checks all run before the changed admission point.
    import types
    call=types.FunctionType(_qualify.__code__,dict(_qualify.__globals__,validate_pending=validate),_qualify.__name__)
    result=call(sources,current,delta,dispatch)
    require(len({row['UID']for row in facts})==len(facts),'Unique original unavailable targets required')
    rows={row['method']['id']:row for row in result['rows']}
    for fact in facts:
        row=rows[fact['UID']];require(row['method']['stage']=='operand_verification'and
            row['method']['assembly_emitted']is False,'Failed compiler state must stay explicit')
        row['reason']='Original operand verification failed: '+fact['compiler_diagnostic']
    result['rows']=D.rows([{k:v for k,v in row.items()if k not in('id','category')}for row in result['rows']])
    return dict(result,verified=True,unavailable_original_operands=facts,Source_admission_inverse=QUALIFY_INVERSE,
        no_dispatch_rows_removed=True,unavailable_libraries_supplied=False,Code_execution_claimed=False)


_split,REUSE_INVERSE=H.project(R.split,[
    ("r['kind']=='unselected_method'and r['category']==1",
     "(r['kind'],r['category'])in(('unselected_method',1),('method',2))"),
    ('category in (1,4)','category in (1,2,4)')],{})


def unavailable_rows(qualification):
    require(qualification['verified']and qualification['diagnostic_only']and
        qualification['provided_methods_added']==0 and not qualification['original_Code_qualified']and
        qualification['no_dispatch_rows_removed']and not qualification['unavailable_libraries_supplied'],
        'Complete checked unavailable-operand diagnostic qualification required')
    rows={row['symbol']:row for row in qualification['rows']if row['kind']=='method'}
    facts={row['UID']:row for row in qualification['unavailable_original_operands']}
    require(len(rows)==len(facts)and set(facts)=={row['method']['id']for row in rows.values()},
        'Every unavailable method row must have original operand provenance')
    for row in rows.values():
        fact=facts[row['method']['id']]
        require(row['symbol']=='boom_m'+str(fact['UID'])and row['class_id']==fact['class_id']and
            row['source_sha256']==fact['source_Class_SHA256']and row['method']['code_sha256']==fact['Code_SHA256']and
            row['method']['stage']=='operand_verification'and row['method']['assembly_emitted']is False and
            fact['original_call_sites']and fact['operand_verification_succeeded']is False and fact['implementation_supplied']is False,
            'Exact failed original method and missing-operand facts required')
    return rows


class RowIndex:
    """Cache exactly the frozen reader's whole-line diagnostic row queries."""
    PREFIX='^boom_diagnostic_row'
    SUFFIX=r' DWORD (\d+),(\d+),(\d+),(\d+),(\d+),(\d+)$'
    def __init__(self,source):
        self.source=source;self.rows={};self.hits=0;self.fallbacks=0
        for match in re.finditer(self.PREFIX+r'(\d+)'+self.SUFFIX,source,re.M):
            self.rows.setdefault(match[1],[]).append(match.groups()[1:])

    def findall(self,pattern,source,flags=0):
        if source is self.source and flags==re.M and isinstance(pattern,str)and pattern.startswith(self.PREFIX)and pattern.endswith(self.SUFFIX):
            ident=pattern[len(self.PREFIX):-len(self.SUFFIX)]
            if re.fullmatch(r'\d+',ident):
                self.hits+=1;return list(self.rows.get(ident,()))
        self.fallbacks+=1;return re.findall(pattern,source,flags)


def indexed_split(previous,records):
    index=RowIndex(previous);proxy=types.SimpleNamespace(**vars(re));proxy.findall=index.findall
    call=types.FunctionType(_split.__code__,dict(_split.__globals__,re=proxy),_split.__name__)
    result=call(previous,records)
    return result,dict(source_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
        indexed_row_labels=len(index.rows),indexed_row_occurrences=sum(map(len,index.rows.values())),
        cached_exact_queries=index.hits,fallback_queries=index.fallbacks,
        only_same_immutable_Source=True,all_other_frozen_checks_preserved=True)


def split(previous,records,qualification):
    unavailable=unavailable_rows(qualification)
    require(records==qualification['rows']and
        {r['symbol']for r in records if r['kind']=='method'}==set(unavailable),
        'Complete qualified pending dispatch cohort required for reuse')
    result,proof=indexed_split(previous,records)
    return dict(result,immutable_row_index=proof)


def append(previous,records,native_qualification,pending_qualification):
    require(native_qualification['verified']and native_qualification['diagnostic_only']and
        native_qualification['provided_methods_added']==native_qualification['native_implementations_added']==0,
        'Checked native declaration stops must retain their separate qualification')
    pending=unavailable_rows(pending_qualification);strip=lambda row:{k:v for k,v in row.items()if k!='id'}
    native={r['symbol']:strip(r)for r in native_qualification['rows']}
    require(not set(native)&set(pending),'Native and unavailable original targets must be distinct')
    actual={r['symbol']:strip(r)for r in records if r['kind']=='method'}
    require(set(native)<=set(actual)and all(actual.get(k)==v for k,v in native.items())and
        set(actual)<=set(native)|set(pending)and
        all(actual[k]==strip(pending[k])for k in set(actual)&set(pending)),
        'Every method stop requires its exact native or unavailable-operand qualification')
    return N._append(previous,records)
