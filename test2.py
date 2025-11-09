import angr
import claripy

# 바이너리 파일 로드
proj = angr.Project("Diary.sys", auto_load_libs=False)

# 진입 주소 (해당 함수의 시작 주소)
start_addr = 0x140001570
find_addr = 0x1400015F6  # 정상 분기: cmp eax, 10h 후 통과된 경로
avoid_addr = 0x1400015EF  # overflow 체크 실패로 빠지는 경로

# 초기 상태 생성
state = proj.factory.blank_state(addr=start_addr)

# 외부 입력으로 가정할 바이트 (rcx + rax → 결국 rcx의 첫 바이트)
input_byte = claripy.BVS("input_byte", 8)

# rsp+0x78 위치에 가리키는 주소를 메모리 상 가상 주소로 지정
rcx_memory = state.solver.BVV(0x500000, 64)  # 가상 주소
state.memory.store(0x500000, input_byte)  # input 바이트를 해당 주소에 저장
state.regs.rsp = state.regs.rsp - 0x100  # rsp 확보
state.mem[state.regs.rsp + 0x78].qword = rcx_memory

# 탐색 조건 설정
simgr = proj.factory.simgr(state)
simgr.explore(find=find_addr, avoid=avoid_addr)

if simgr.found:
    found_state = simgr.found[0]
    concrete_value = found_state.solver.eval(input_byte)
    print("[!] 잠재적 취약점 탐지됨!")
    print(f"[*] 취약 분기 유도 가능한 input byte: 0x{concrete_value:02x}")
else:
    print("[*] 취약한 분기 탐지 실패")