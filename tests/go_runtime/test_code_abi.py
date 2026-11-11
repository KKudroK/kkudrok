"""Exact-profile ABI layouts; old layout assertions retained without assumptions."""
import importlib.util
import unittest

class ABITests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('go_runtime_analyzer.code_reconstruction.abi'),'ABI API absent')
    def test_integer_register_order_and_result_reset(self):
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature,type_from_hint
        from go_runtime_analyzer.code_reconstruction.call_context.models import Signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        t=type_from_hint({'kind':'uint64'})
        x=lower_signature(Signature((t,)*10,(t,)*10),budget=EngineBudget(CodeBudget()))
        self.assertTrue(x.complete)
        self.assertEqual([a['components'][0]['register'] for a in x.arguments[:9]],['rax','rbx','rcx','rdi','rsi','r8','r9','r10','r11'])
        self.assertEqual((x.arguments[9]['stack_offset'],x.results[9]['stack_offset'],x.stack_size),(0,8,88))
        self.assertEqual(x.arguments[0]['spill_offset'],16)
        self.assertEqual(x.arguments[9]['callee_entry_offset'],8)
        self.assertFalse(x.spills_initialized)
    def test_arrays_aggregates_exhaustion_and_components(self):
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature,type_from_hint as t
        from go_runtime_analyzer.code_reconstruction.call_context.models import Signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        b=EngineBudget(CodeBudget())
        u=t({'kind':'uint64'});s=t({'kind':'string'})
        x=lower_signature(Signature((u,)*8+(s,u),()),budget=b)
        self.assertEqual(x.arguments[8]['storage'],'stack')
        self.assertEqual(x.arguments[9]['components'][0]['register'],'r11')
        zero=t({'kind':'struct','fields':[]});one=t({'kind':'array','length':1,'element':{'kind':'uint64'}});two=t({'kind':'array','length':2,'element':{'kind':'uint64'}})
        x=lower_signature(Signature((zero,one,two,u),()),budget=b)
        self.assertEqual([r['storage'] for r in x.arguments],['stack','registers','stack','registers'])
        x=lower_signature(Signature((s,t({'kind':'slice'}),t({'kind':'interface'})),(t({'kind':'float64'}),),receiver=t({'kind':'ptr'})),budget=b)
        self.assertEqual([c['register'] for c in x.arguments[2]['components']],['rdi','rsi','r8'])
        self.assertEqual([c['offset'] for c in x.arguments[2]['components']],[0,8,16])
        self.assertEqual(x.results[0]['components'][0]['register'],'xmm0')
    def test_unsupported_conventions_hidden_and_budget(self):
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature,type_from_hint
        from go_runtime_analyzer.code_reconstruction.call_context.models import Signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget,CodeLimits
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        s=Signature((type_from_hint({'kind':'slice'}),),())
        for abi in ('abi0','cgo','unknown'):
            self.assertFalse(lower_signature(s,budget=EngineBudget(CodeBudget()),abi=abi).complete)
        self.assertFalse(lower_signature(Signature(s.inputs,(),hidden=('dictionary',)),budget=EngineBudget(CodeBudget())).complete)
        b=CodeBudget(CodeLimits(max_ir_nodes=1))
        self.assertFalse(lower_signature(s,budget=EngineBudget(b)).complete)
        self.assertEqual(b.ir_nodes,1);self.assertEqual(b.expression_nodes,0)

    def test_fp_complex_struct_and_malformed_hints(self):
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature,type_from_hint as t
        from go_runtime_analyzer.code_reconstruction.call_context.models import Signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        x=lower_signature(Signature((t({'kind':'float32'}),t({'kind':'complex128'}),t({'kind':'struct','fields':[{'type':{'kind':'uint8'}},{'type':{'kind':'float64'}}]})),()),budget=EngineBudget(CodeBudget()))
        self.assertEqual([c['register'] for c in x.arguments[1]['components']],['xmm1','xmm2'])
        self.assertEqual([(c['offset'],c['register']) for c in x.arguments[2]['components']],[(0,'rax'),(8,'xmm3')])
        x=lower_signature(Signature((t({'kind':'float64'}),)*14+(t({'kind':'complex128'}),t({'kind':'float32'})),()),budget=EngineBudget(CodeBudget()))
        self.assertEqual(x.arguments[14]['storage'],'stack');self.assertEqual(x.arguments[15]['components'][0]['register'],'xmm14')
        trailing=t({'kind':'struct','fields':[{'type':{'kind':'uint64'}},{'type':{'kind':'struct','fields':[]}}]})
        self.assertEqual((trailing.size,trailing.alignment),(16,8))
        for spec in ({'kind':'array','length':-1,'element':{'kind':'int'}},{'kind':'struct','fields':'bad'},{'kind':'bogus'},{'kind':'uint64','size':4}):
            with self.assertRaises(ValueError):t(spec)

    def test_exact_sdk_compiler_layout_comparison(self):
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature,type_from_hint as t
        from go_runtime_analyzer.code_reconstruction.call_context.models import Signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        from pathlib import Path
        import re
        u=t({'kind':'uint64'});s=t({'kind':'string'});b=t({'kind':'slice'});i=t({'kind':'interface'})
        # Production layout results are complete before the verifier reads compiler evidence.
        signatures={'Overflow10':Signature((u,)*10,(u,)*10),'MixedExhaust':Signature((u,)*8+(s,b,i),(u,)*8+(s,b,i)),'Aggregate':Signature((s,b,i),(s,b,i))}
        layouts={name:lower_signature(signature,budget=EngineBudget(CodeBudget())) for name,signature in signatures.items()}
        root=Path('tests/go_runtime/oracles/code_reconstruction/prepared-20261110T182210Z-31cbc295')
        for version in ('go1.26.10','go1.27.3'):
            compiler=(root/version/'compiler-S.stderr').read_text()
            for name,layout in layouts.items():
                start=compiler.index('main.'+name+' STEXT');end=compiler.find('\nmain.',start+1)
                section=compiler[start:end if end!=-1 else None]
                args=int(re.search(r'args=0x([0-9a-f]+)',section)[1],16)
                self.assertEqual(layout.stack_size,args,(version,name))
                self.assertIn('ABIInternal',section)
            x=layouts['Overflow10'];section=compiler[compiler.index('main.Overflow10 STEXT'):compiler.index('main.MixedExhaust STEXT')]
            self.assertIn('main.j+'+str(x.arguments[9]['callee_entry_offset'])+'(SP)',section)
            self.assertIn('main.~r9+'+str(x.results[9]['callee_entry_offset'])+'(SP)',section)
            x=layouts['MixedExhaust'];section=compiler[compiler.index('main.MixedExhaust STEXT'):compiler.index('main.main STEXT')]
            for row,name in zip(x.arguments[8:],('s','v','x')):
                # PUSH BP shifts SP by another8 after callee entry.
                self.assertIn('main.'+name+'+'+str(row['callee_entry_offset']+8)+'(SP)',section)
            for row,name in zip(x.results[8:],('~r8','~r9','~r10')):
                self.assertIn('main.'+name+'+'+str(row['callee_entry_offset']+8)+'(SP)',section)

    def test_shared_aggregate_serialization_and_expansion_are_bounded(self):
        from go_runtime_analyzer.code_reconstruction.call_context.models import ABIType,Signature
        from go_runtime_analyzer.code_reconstruction.abi import lower_signature
        from go_runtime_analyzer.code_reconstruction import CodeBudget,CodeLimits
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
        t=ABIType('uint64',8,8)
        for depth in range(6):t=ABIType('struct',2*t.size,8,fields=((0,'a',t),(t.size,'b',t)))
        result=t.to_dict()
        self.assertIn('type_nodes',result,'ABI type output must retain shared geometry DAG')
        self.assertEqual(len(result['type_nodes']),7)
        for depth in range(18):t=ABIType('struct',2*t.size,8,fields=((0,'a',t),(t.size,'b',t)))
        budget=CodeBudget(CodeLimits(max_ir_nodes=100))
        result=lower_signature(Signature((t,),()),budget=EngineBudget(budget))
        self.assertFalse(result.complete);self.assertLessEqual(budget.ir_nodes,100)
