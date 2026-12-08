"""Source-qualified reference-array widening for ordinary static Lambdas.

All original static access, JPMS, loader and annotation checks remain in the
published rule. Primitive components are invariant; array metadata must resolve
through the same original loader. This is source eligibility, not VM execution.
"""
import importlib.util
from pathlib import Path


def load(name):
    spec=importlib.util.spec_from_file_location('lambda_arrays_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


BASE=load('normal-lambda-static-module-source');require=BASE.require
RULE='normal-lambda-public-static-array-covariance-v1'


class Sources:
    def __init__(self,source):self.source=source;self.array_relations=[]
    def __getattr__(self,name):return getattr(self.source,name)
    def assignable(self,loader,left,right):
        if left==right:return self.source.assignable(loader,left,right)
        if not(left.startswith('[')and right.startswith('[')):
            return self.source.assignable(loader,left,right)
        a,b=self.source.ty(loader,left),self.source.ty(loader,right)
        require(a['kind']==b['kind']==3 and a['name']==left and b['name']==right,
            'Both original array descriptors must resolve in the caller loader')
        source,target=left[1:],right[1:]
        primitive=lambda desc:len(desc)==1 and desc in 'ZBCSIJFD'
        if primitive(source)or primitive(target):answer=source==target
        else:
            require(BASE.reference(source)and BASE.reference(target),'Exact reference-array components required')
            answer=self.assignable(loader,source,target)
        self.array_relations.append(dict(loader=loader,source=left,target=right,
            source_type=a['id'],target_type=b['id'],assignable=answer))
        return answer


def site(sources,host,constant):
    view=Sources(sources);plan=BASE.site(view,host,constant)
    require(any(row['assignable']for row in view.array_relations),
        'This additive rule requires an actual source-checked array widening')
    plan=dict(plan,rule=RULE,previous_static_rule=plan['rule'],array_covariance_relations=view.array_relations,
        runtime_array_covariance_admitted=False,native_admission_complete=False)
    return plan


def generated_class(plan):
    require(plan['rule']==RULE and any(row['assignable']for row in plan['array_covariance_relations']),
        'Source-checked ordinary static array adaptation required')
    return BASE.generated_class(plan)
