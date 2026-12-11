"""Bounded HDCP6 template-capacity projection, not a planner-only limit change.

Only the template-count comparison in the maintained complete ASM kernel may
change. Struct strides, the 4096-slot bound, policy rules and ABI1..5 delegates
remain exact. Admission of a larger data bank requires separate native/image
evidence; this Source transformation alone does not install a runtime limit.
"""
from pathlib import Path
import hashlib
import importlib.util
import re


def load(name):
 spec=importlib.util.spec_from_file_location('hidden_capacity_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


SPARSE=load('hidden-class-sparse-slot-source')
OLD=load('hidden-class-captured-policy-source')
ROOT=Path(__file__).resolve().parents[1]
MAX_TEMPLATES=512
MAX_SLOTS=4096


def require(value,message):
 if not value:raise ValueError(message)


def digest(text):return hashlib.sha256(text.encode('ascii')).hexdigest()


def validate_limit(limit):
 require(type(limit)is int and 64<=limit<=MAX_TEMPLATES and limit&(limit-1)==0,
         'A power-of-two native template limit from 64 through 512 is required')
 return limit


def original_kernel():
 files=[ROOT/'native/providers'/('hidden_class_define_v'+str(i)+'.asm.inc')for i in (3,4,5)]
 return SPARSE.assembly_v6(OLD.assembly(*[p.read_text('utf8')for p in files]))[0]


def procedures(text):
 rows={m[1]:m[0]for m in re.finditer(r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP[^\n]*$',text)}
 require(len(rows)==len(re.findall(r'(?m)^\w+ PROC\b',text)),'Every complete unique ASM procedure is required')
 return rows


def project_kernel(source,limit=MAX_TEMPLATES):
 limit=validate_limit(limit)
 require(isinstance(source,str) and source.isascii() and '\r'not in source,'Complete LF ASCII source required')
 require(source==original_kernel(),'Exact complete maintained HDCP6 kernel required')
 before=' mov eax,DWORD PTR [rcx+200]\n dec eax\n cmp eax,63\n ja hcd6_pv_no\n'
 after=before.replace('cmp eax,63','cmp eax,'+str(limit-1))
 old=procedures(source);require('hcd6_pool_valid'in old and old['hcd6_pool_valid'].count(before)==1,'Unique actual template-count guard required')
 require(source.count(before)==1,'Count guard must occur only in the actual pool validator')
 require(' cmp eax,4095\n ja hcd6_pv_no\n'in old['hcd6_pool_valid'],'The independent native slot bound must remain exact')
 result=source.replace(before,after,1);new=procedures(result)
 changed=[name for name in old if old[name]!=new[name]]
 require(set(old)==set(new) and changed==([]if limit==64 else ['hcd6_pool_valid']),'Only the template-count validator may change')
 inverse=result.replace(after,before,1);require(inverse==source,'Whole native-kernel source inverse required')
 for pattern in [r'^PUBLIC (\w+)$',r'^EXTERN (\w+):\w+$']:
  require(re.findall(pattern,source,re.M)==re.findall(pattern,result,re.M),'Native exports/imports must remain exact')
 return result,dict(verified=True,schema='HDCP6_template_capacity_Source_v1',previous_template_limit=64,
                    template_limit=limit,slot_limit=MAX_SLOTS,whole_original_kernel_SHA256=digest(source),
                    whole_projected_kernel_SHA256=digest(result),changed_procedures=changed,
                    before=before,after=after,whole_source_inverse_equal=True,all_other_native_PROCs_exact=True,
                    all_struct_strides_and_policy_checks_unchanged=True,no_Java_Code_or_mutable_data_added=True,
                    no_data_bank_or_actual_runtime_admitted=True,Source_only=True)


def restore(source,proof):
 require(proof['verified'] and proof['schema']=='HDCP6_template_capacity_Source_v1' and
         digest(source)==proof['whole_projected_kernel_SHA256'],'Exact projected kernel and proof required')
 validate_limit(proof['template_limit'])
 require(source.count(proof['after'])==1,'Unique projected count guard required')
 result=source.replace(proof['after'],proof['before'],1)
 require(digest(result)==proof['whole_original_kernel_SHA256'] and result==original_kernel(),'Whole original native kernel must reconstruct')
 return result
