"""Build-side dimension contracts for ordinary generated Proxy projections.

Derive counts from complete declarations, not a particular annotation name,
phase number, PC, or a previous proxy's method count. No VM admission is granted.
"""
def need(value,message):
    if not value:raise ValueError(message)

def shape(methods,fields,code_lengths,handler_counts):
    need(isinstance(methods,list)and methods and isinstance(fields,list),'Complete declaration lists required')
    need(len(methods)==len(code_lengths)==len(handler_counts),'Every method needs original Code and handler counts')
    names=[(m['name'],m['descriptor'])for m in methods]
    need(len(names)==len(set(names)),'Duplicate method declaration')
    for row in methods+fields:
        need(type(row['access'])is int and 0<=row['access']<65536 and isinstance(row['name'],str)and row['name']and isinstance(row['descriptor'],str)and row['descriptor'],'Explicit declaration identity/access required')
    need(all(type(n)is int and n>0 for n in code_lengths)and all(type(n)is int and n>=0 for n in handler_counts),'Original complete Code/handler counts required')
    ctors=[m for m in methods if m['name']=='<init>'];clinits=[m for m in methods if m['name']=='<clinit>'];normal=[m for m in methods if not m['name'].startswith('<')]
    need(len(ctors)==len(clinits)==1 and not ctors[0]['access']&8 and clinits[0]['access']&8 and clinits[0]['descriptor']=='()V','One ordinary constructor and static initializer required')
    need(all(f['access']&8 and f['descriptor']=='Ljava/lang/reflect/Method;'for f in fields),'Declared static Method reference fields required')
    return dict(methods=len(methods),fields=len(fields),normal_methods=len(normal),direct_virtual_methods=sum(not m['access']&8 for m in normal),constructors=1,class_initializers=1,static_fields=len(fields),ordinary_static_root_delta=len(fields)+1,Code_bytes=sum(code_lengths),handlers=sum(handler_counts))

def roots(previous,declarations,literal_cells):
    need(type(literal_cells)is int and literal_cells>=0 and literal_cells%2==0,'Whole paired generated-String roots required')
    keys=('total_spans','selected_spans','selected_cells','ordinary_static_cells','Class_module_loader_cells')
    need(all(type(previous[k])is int and previous[k]>0 for k in keys),'Current actual root dimensions required')
    delta=declarations['ordinary_static_root_delta'];need(type(delta)is int and delta==declarations['static_fields']+1,'Ordinary static references plus failure root required')
    result={k:previous[k]for k in keys};result['total_spans']+=bool(literal_cells);result['selected_spans']+=bool(literal_cells);result['selected_cells']+=literal_cells;result['ordinary_static_cells']+=delta;result['Class_module_loader_cells']+=1
    return dict(result,new_String_literal_root_cells=literal_cells)
