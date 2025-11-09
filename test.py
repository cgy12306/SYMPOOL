#!/usr/bin/env python3
"""
Focused angr script to analyze only 0x140001570 to 0x14000172B range
"""

import angr
import claripy

def main():
    print("[*] Analyzing 0x140001570 to 0x14000172B range only")
    
    # Load binary
    proj = angr.Project("Diary.sys", auto_load_libs=False, arch='AMD64')
    
    start_addr = 0x140001570
    end_addr = 0x14000172B
    
    print(f"[+] Target range: 0x{start_addr:x} - 0x{end_addr:x}")
    
    # Disassemble the specific range
    print("\n[+] Disassembling target range:")
    current_addr = start_addr
    
    while current_addr < end_addr:
        try:
            block = proj.factory.block(current_addr, max_size=min(32, end_addr - current_addr))
            
            for insn in block.capstone.insns:
                if insn.address >= end_addr:
                    break
                    
                print(f"0x{insn.address:x}: {insn.mnemonic:<8} {insn.op_str}")
                
                # Look for multiplication operations
                if insn.mnemonic in ['imul', 'mul']:
                    print(f"  -> MULTIPLICATION FOUND!")
                
                # Look for immediate values that could be multipliers
                if any('0x' in str(op) for op in insn.operands):
                    for op_str in insn.op_str.split(','):
                        op_str = op_str.strip()
                        if op_str.startswith('0x') or op_str.isdigit():
                            try:
                                val = int(op_str, 0) if op_str.startswith('0x') else int(op_str)
                                if 2 <= val <= 100:  # Reasonable multiplier range
                                    print(f"  -> Potential multiplier: {val}")
                            except:
                                pass
            
            current_addr = block.addr + block.size
            
        except Exception as e:
            current_addr += 1
    
    # Now do symbolic execution only within this range
    print(f"\n[*] Starting symbolic execution in range 0x{start_addr:x}-0x{end_addr:x}")
    
    state = proj.factory.blank_state(addr=start_addr)
    
    # Setup symbolic input
    input_size = state.solver.BVS("input_size", 64)
    
    # Constrain input size
    state.solver.add(input_size > 0)
    state.solver.add(input_size < 0x8000000000000000)
    
    # Set registers
    state.regs.rcx = state.solver.BVV(0x7ff000000000, 64)
    state.regs.rdx = input_size
    state.regs.r8 = state.solver.BVV(0x1000, 64)
    state.regs.r9 = state.solver.BVV(0x7ff000001000, 64)
    
    simgr = proj.factory.simulation_manager(state)
    
    overflow_found = []
    step_count = 0
    
    while simgr.active and step_count < 1000:
        step_count += 1
        
        # Check if we're still in target range
        active_in_range = []
        for s in simgr.active:
            if start_addr <= s.addr < end_addr:
                active_in_range.append(s)
            else:
                print(f"[*] State 0x{s.addr:x} outside target range, dropping")
        
        simgr.active = active_in_range
        
        if not simgr.active:
            print("[*] All states moved outside target range")
            break
        
        # Analyze current states
        for state in simgr.active:
            try:
                block = proj.factory.block(state.addr)
                if block.capstone.insns:
                    insn = block.capstone.insns[0]
                    
                    if insn.mnemonic in ['imul', 'mul']:
                        print(f"[+] Executing multiplication at 0x{state.addr:x}: {insn.op_str}")
                        
                        # Extract multiplier from instruction
                        multipliers = []
                        for part in insn.op_str.split(','):
                            part = part.strip()
                            if part.isdigit():
                                multipliers.append(int(part))
                            elif part.startswith('0x'):
                                try:
                                    multipliers.append(int(part, 16))
                                except:
                                    pass
                        
                        # If no explicit multiplier found, try common values
                        if not multipliers:
                            multipliers = [8, 16, 24, 32]
                        
                        for mult in multipliers:
                            if mult < 2 or mult > 1000:
                                continue
                                
                            # Check for overflow: large input * multiplier = small result
                            large_input = claripy.UGT(input_size, 0x100000000000000)  # > 2^56
                            small_result = claripy.ULT(input_size * mult, 0x100000)   # < 1MB
                            
                            overflow_condition = claripy.And(large_input, small_result)
                            
                            if state.solver.satisfiable(extra_constraints=[overflow_condition]):
                                print(f"[!] INTEGER OVERFLOW DETECTED!")
                                print(f"    Address: 0x{state.addr:x}")
                                print(f"    Multiplier: {mult}")
                                
                                # Get concrete values
                                test_state = state.copy()
                                test_state.solver.add(overflow_condition)
                                
                                if test_state.solver.satisfiable():
                                    trigger_val = test_state.solver.eval(input_size)
                                    result = (trigger_val * mult) & 0xFFFFFFFFFFFFFFFF
                                    
                                    print(f"    Trigger input: {trigger_val} (0x{trigger_val:x})")
                                    print(f"    Result: {result} (0x{result:x})")
                                    print(f"    Expected: {trigger_val * mult}")
                                    
                                    overflow_found.append({
                                        'addr': state.addr,
                                        'multiplier': mult,
                                        'trigger': trigger_val,
                                        'result': result
                                    })
            except:
                continue
        
        # Step execution
        simgr.step()
        
        # Print progress
        if step_count % 100 == 0:
            addrs = [hex(s.addr) for s in simgr.active]
            print(f"[*] Step {step_count}, Active states at: {addrs}")
    
    print(f"\n[*] Analysis complete after {step_count} steps")
    print(f"[*] Range: 0x{start_addr:x} - 0x{end_addr:x}")
    print(f"[*] Overflows found: {len(overflow_found)}")
    
    if overflow_found:
        print("\n[+] OVERFLOW RESULTS:")
        for i, result in enumerate(overflow_found):
            print(f"  {i+1}. Address: 0x{result['addr']:x}")
            print(f"     Multiplier: {result['multiplier']}")
            print(f"     Trigger: {result['trigger']} (0x{result['trigger']:x})")
            print(f"     Result: {result['result']} (0x{result['result']:x})")
    else:
        print("[-] No overflows detected in specified range")
    
    return overflow_found

if __name__ == "__main__":
    try:
        results = main()
    except Exception as e:
        print(f"[-] Error: {e}")
        import traceback
        traceback.print_exc()