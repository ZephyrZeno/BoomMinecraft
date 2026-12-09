"""Retain ordinary named Classes in complete derived receiver selection."""
from pathlib import Path
import importlib.util
import hashlib
import inspect
import textwrap


def load(name):
    spec=importlib.util.spec_from_file_location('mixed_dispatch_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('instance-handle-dispatch-source')
N=load('named-generated-class-namespace-source')
A,C,require=F.A,F.C,F.require


def project_initializer():
    before="records=self.prefix['generated']+self.namespace['all_slots']+self.namespace['all_normal_additions']"
    after=before+"+self.namespace.get('all_named_additions',[])"
    original=inspect.getsource(F.Image.__init__)
    require(original.count(before)==1,'One complete receiver inventory seam required')
    projected=original.replace(before,after,1)
    require(projected.count(after)==1 and projected.replace(after,before,1)==original,
            'Whole original receiver initializer source inverse required')
    scope=dict(F.Image.__init__.__globals__)
    exec(compile(textwrap.dedent(projected),__file__,'exec'),scope)
    return scope['__init__'],dict(whole_original_function_inverse=True,
        original_function_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        projected_function_SHA256=hashlib.sha256(projected.encode()).hexdigest(),
        edits=[dict(before=before,after=after)],class_method_indentation_removed_only_for_compilation=True)


_init,SOURCE_INVERSE=project_initializer()


class Image(F.Image):
    def __init__(self,sources,namespace_ref):
        _init(self,sources,namespace_ref)
        N.occupancy(self.namespace)
        expected={g['type_id']for g in self.prefix['generated']+self.namespace['all_slots']+
                  self.namespace['all_normal_additions']+self.namespace.get('all_named_additions',[])}
        require(set(self.extra)==expected,'Every generated receiver must participate in source selection')
