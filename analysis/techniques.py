import angr
import utils
import ipdb
import time
import globals
import claripy
import re

class ExplosionDetector(angr.exploration_techniques.ExplorationTechnique):
    def __init__(self, stashes=('active', 'deferred', 'errored'), threshold=1000):
        super(ExplosionDetector, self).__init__()
        self._stashes = stashes
        self._threshold = threshold
        self.total_time = time.time()
        self.ioctl_history = []
        self.ioctl_timer = {}
        self.state_exploded_bool = False

    def detect_recursion(self, state):
        # Kill the state if recursion detected.
        callstack_func_addr = [c.func_addr for c in state.callstack]
        if len(callstack_func_addr) != len(set(callstack_func_addr)):
            utils.print_debug(f'recursion detected {state}\n')
            return True
        return False

    def detect_timeout(self, state, ioctl):
        # Kill the state matching the IoControlCode.
        if 'IoControlCode' in state.globals:
            if state.globals['IoControlCode'] == ioctl:
                return True
        return False

    def step(self, simgr, stash='active', **kwargs):
        # Drop the states with specified IoControlCode if timeout.
        simgr = simgr.step(stash=stash, **kwargs)
        #if simgr.active[0].addr == 0x14000123D:import ipdb ; ipdb.set_trace()
        
        for state in simgr.active:
            for block in globals.IntegerOverflowBlock:
                if state.addr == block.addr: # 현재 블록의 시작점이 현재 스테이트일때
                    cmp_parse = block.capstone.insns[-2].op_str.split(', ')[1]
                    globals.BlockParse[block.addr] = {}

                    if '0x' in cmp_parse:
                        globals.BlockParse[block.addr]['cmp_int'] = int(cmp_parse, 16)
                    elif cmp_parse in globals.reg_list:
                        globals.BlockParse[block.addr]['cmp_int'] = state.solver.eval(getattr(state.regs, cmp_parse))
                    else:
                        globals.BlockParse[block.addr]['cmp_int'] = int(cmp_parse)

                    addlea_parse = block.capstone.insns[-3].op_str.split(', ')[1]
                    
                    if block.capstone.insns[-3].mnemonic == 'add' or block.capstone.insns[-3].mnemonic == 'lea' :
                        if '0x' in addlea_parse:
                            if ']' in addlea_parse:
                                globals.BlockParse[block.addr]['addlea_int'] = int('0x' + addlea_parse.split('0x')[1][:-1], 16)
                            else:
                                globals.BlockParse[block.addr]['addlea_int'] = int(addlea_parse, 16)
                        elif addlea_parse in globals.reg_list:
                            globals.BlockParse[block.addr]['addlea_int'] = state.solver.eval(getattr(state.regs, addlea_parse))
                        else: 
                            if ']' in addlea_parse:
                                globals.BlockParse[block.addr]['addlea_int'] = int(addlea_parse.split('+ ')[1][:-1])
                            else:
                                globals.BlockParse[block.addr]['addlea_int'] = int(addlea_parse)
                    globals.IntegerOverflowConstraints[block.capstone.insns[-1].address] = state.solver.constraints
                    

                if state.history.addr == block.capstone.insns[-1].address:# 현재 블록의 마지막 주소가 호출한 스테이트의 주소가 일치 할때
                    if block.capstone.insns[-1].mnemonic == 'jbe' and globals.BlockParse[block.addr]['addlea_int'] + state.solver.min(globals.InputBufferLength) > globals.BlockParse[block.addr]['cmp_int']:
                        break
                    if block.capstone.insns[-1].mnemonic == 'jb' and globals.BlockParse[block.addr]['addlea_int'] + state.solver.min(globals.InputBufferLength) >= globals.BlockParse[block.addr]['cmp_int']:
                        break
                    del globals.IntegerOverflowBlock[0]
                    

                    # max(2*62)에서 이전 addlea_int를 뺀 값이 최소(0xfffffffffffffffb)가 add를 했을때 statisfiable을 만족하면 오버플로우
                    
                    #InputBufferLength를 포함하고 있는 조건들 exprs 리스트에 담음
                    exprs = [ssc for ssc in state.solver.constraints if 'InputBufferLength' in str(ssc)]
                    
                    #새 솔버 생성
                    solv = claripy.Solver()
                    #새 64비트 변수 생성
                    x64 = claripy.BVS('InputBufferLength_29_64', 64)
                    
                    
                    for expr in exprs:

                        repl = {}
                        # (1) 먼저 Concat(0x0 .. X) 패턴을 제거
                        changed = True
                        while changed:
                            changed = False
                            for sub in list(expr.recursive_children_asts):
                                if not isinstance(sub, claripy.ast.BV):
                                    continue
                                if sub.op == 'Concat':
                                    left, right = sub.args
                                    if isinstance(left, claripy.ast.BV) and left.op == 'BVV' and left.args[0] == 0:
                                        expr = expr.replace(sub, right)
                                        changed = True
                                        break

                        # (2) 모든 leaf AST를 순회하면서 64비트로 승격

                        cond = expr
                        import ipdb ; ipdb.set_trace()
                        #x32 = next(a for a in cond.recursive_leaf_asts if isinstance(a, claripy.ast.BV) and a.op == 'BVS' and 'InputBufferLength_29_32' in a.variables)
                        x32 = next(
                            a for a in cond.recursive_leaf_asts
                            if isinstance(a, claripy.ast.BV) 
                            and a.op == 'BVS'
                            and any("InputBufferLength" in v and v.endswith("_32") for v in a.variables)
                        )

                        # 3) 우선 변수 치환: x32 -> x64
                        cond64 = cond.replace(x32, x64)
                        
                        # 4) 상수(BVV)들이 32비트로 남아 있으면 64비트 BVV로 재생성해서 치환
                        repl = {}
                        for leaf in cond64.recursive_leaf_asts:
                            if isinstance(leaf, claripy.ast.BV) and leaf.op == 'BVV':
                                val = leaf.args[0]               # 파이썬 int
                                if leaf.size() != 64:
                                    repl[leaf] = claripy.BVV(val, 64)

                        for old, new in repl.items():
                            cond64 = cond64.replace(old, new)

                        solv.add(cond64)
                    arg = next(a for a in cond64.recursive_leaf_asts if isinstance(a, claripy.ast.BV) and a.op == 'BVS')
                    
                    if solv.satisfiable(extra_constraints=[arg==globals.MaxInt - globals.BlockParse[block.addr]['addlea_int']]):
                        utils.print_vuln('Integer Overflow', 'add/lea', state, {'size' : hex(globals.MaxInt - globals.BlockParse[block.addr]['addlea_int']) + ' <= InputBufferLength'}, {})

                    #import ipdb ; ipdb.set_trace()
                    
            
            if 'IoControlCode' not in state.globals and globals.IoControlCode != None:
                try:
                    # Evaluate an IoControlCode and store it in state.globals.
                    ioctl = state.solver.eval_one(globals.IoControlCode)
                    state.globals['IoControlCode'] = ioctl
                    #import ipdb ; ipdb.set_trace()

                    if ioctl not in self.ioctl_history:
                        utils.print_info(f'start testing IoControlCode2 {hex(ioctl)}')
                        globals.basic_info['IoControlCodes'].append(hex(ioctl))
                        self.ioctl_timer[ioctl] = time.time()
                except angr.errors.SimValueError:
                    pass
            elif 'IoControlCode' in state.globals:
                # Drop the states if timeout.
                if globals.args.timeout and time.time() - self.ioctl_timer[state.globals['IoControlCode']] > globals.args.timeout:
                    for stash in self._stashes:
                        simgr.move(from_stash=stash, to_stash='_Drop', filter_func=lambda s: self.detect_timeout(s, state.globals['IoControlCode']))
                    utils.print_info(f'IoControlCode {hex(state.globals["IoControlCode"])} timeout: {globals.args.timeout} seconds')

        # Drop the states if recursion detected.
        if not globals.args.recursion:
            for stash in self._stashes:
                simgr.move(from_stash=stash, to_stash='_Drop', filter_func=self.detect_recursion)

        if len(simgr.unconstrained) > 0:
            simgr.move(from_stash='unconstrained', to_stash='_Drop', filter_func=lambda _: True)

        # Drop all states if the number of states more than the threshold.
        total = 0
        for st in self._stashes:
            if hasattr(simgr, st):
                total += len(getattr(simgr, st))

        # Drop all states if the total states more than the threshold or reaching timeout.
        if total >= self._threshold or (globals.args.total_timeout and time.time() - self.total_time > globals.args.total_timeout):
            if total >= self._threshold:
                utils.print_info(f'State explosion detected, over {total} states: {simgr}')
                self.state_exploded_bool = True
            elif time.time() - self.total_time > globals.args.total_timeout:
                utils.print_info(f'reach total timeout: {globals.args.total_timeout} seconds')
            
            for st in self._stashes:
                if hasattr(simgr, st):
                    simgr.move(from_stash=st, to_stash='_Drop', filter_func=lambda _: True)

        return simgr