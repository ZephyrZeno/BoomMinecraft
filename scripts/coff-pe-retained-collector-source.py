"""Throttle verifier-only full collections without changing COFF/PE checks.

The original function's code object, globals other than gc, return value and
exceptions remain intact. COFF.close still executes for every opened object.
This is build/verification tooling, never a game-runtime optimization.
"""
import ast,gc,hashlib,inspect,time,types

class Collector:
    def __init__(self,every):
        if type(every)is not int or not 1<=every<=256:raise ValueError('A bounded positive collection interval is required')
        self.every=every;self.polls=0;self.collections=0;self.flushed=False;self.elapsed_seconds=0;self.cpu_seconds=0
    def collect(self):
        self.polls+=1
        if self.polls%self.every==0:self.collections+=1;return gc.collect()
        return 0
    def flush(self):
        if self.polls%self.every:self.collections+=1;gc.collect()
        self.flushed=True
    def report(self):return dict(interval=self.every,original_collection_polls=self.polls,actual_full_collections=self.collections,final_flush_executed=self.flushed,elapsed_seconds=self.elapsed_seconds,cpu_seconds=self.cpu_seconds)

def bind(function,*,every=16):
    collector=Collector(every);source=inspect.getsource(function);tree=ast.parse(source)
    if source.count('finally:coff.close();gc.collect()')!=1:raise ValueError('Exact retained-object close/collection seam required')
    uses=[n for n in ast.walk(tree)if isinstance(n,ast.Name)and n.id=='gc']
    calls=[n for n in ast.walk(tree)if isinstance(n,ast.Expr)and isinstance(n.value,ast.Call)and isinstance(n.value.func,ast.Attribute)and isinstance(n.value.func.value,ast.Name)and n.value.func.value.id=='gc'and n.value.func.attr=='collect'and not n.value.args and not n.value.keywords]
    if len(uses)!=1 or len(calls)!=1 or function.__globals__.get('gc')is not gc:raise ValueError('The sole gc use must be an unused standard collect call')
    globals_=dict(function.__globals__,gc=collector)
    projected=types.FunctionType(function.__code__,globals_,function.__name__,function.__defaults__,function.__closure__);projected.__kwdefaults__=function.__kwdefaults__
    assert projected.__code__ is function.__code__ and all(globals_[k]is v for k,v in function.__globals__.items()if k!='gc')
    def run(*args,**kwargs):
        start=time.perf_counter();cpu=time.process_time()
        try:return projected(*args,**kwargs)
        finally:
            collector.flush();collector.elapsed_seconds+=time.perf_counter()-start;collector.cpu_seconds+=time.process_time()-cpu
    return run,collector,dict(original_function_SHA256=hashlib.sha256(source.encode()).hexdigest(),whole_original_code_object_reused=True,only_gc_global_rebound=True,per_object_close_preserved=True,all_verification_branches_unchanged=True,interval=every,final_collection_on_success_or_failure=True,game_runtime_modified=False)
