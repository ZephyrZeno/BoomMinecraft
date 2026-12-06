"""Validate the protocol before reusing the frozen static-cohort Source API.

The existing lowerer remains byte-identical. An inventory of arbitrary original
invokedynamic sites must first distinguish StringConcat/ObjectMethods/alternate
bootstraps from the exact three-constant LambdaMetafactory contract. No identity,
Class bytes, process, runtime admission or new semantic rule is created here.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('static_inventory_preserved_Source',ROOT/'scripts/normal-lambda-static-cohort-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
C=F.C
domain,instructions,verify_contract=F.domain,F.instructions,F.verify_contract


def site(sources,host,constant):
    raw=sources.raw(host)
    C.require(type(constant)is int and 0<constant<len(raw.cp)and raw.cp[constant]is not None and raw.cp[constant][0]==18,
        'Original InvokeDynamic constant required before static inventory')
    bootstrap,_=raw.cp[constant][1];handle,arguments=raw.bootstraps[bootstrap]
    C.require(raw.cp[handle]is not None and raw.cp[handle][0]==15,'Original bootstrap MethodHandle required')
    bsm=C.handle(raw,handle)
    C.require((bsm['reference_kind'],bsm['owner'],bsm['name'],bsm['descriptor'],bsm['interface'])==
        (6,C.BOOTSTRAP,'metafactory',C.DESCRIPTOR,False),'exact_standard_metafactory_required')
    C.require(len(arguments)==3,'standard_metafactory_three_constants_required')
    C.require(all(0<index<len(raw.cp)and raw.cp[index]is not None for index in arguments)and
        tuple(raw.cp[index][0]for index in arguments)==(16,15,16),'standard_metafactory_MethodType_Handle_MethodType_required')
    return F.site(sources,host,constant)
