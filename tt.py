import claripy
import re

def parse_constraint(expr_str, variables):
    # 1. <Bool ...> 제거
    if expr_str.startswith("<Bool ") and expr_str.endswith(">"):
        expr_str = expr_str[len("<Bool "):-1]

    # 2. range-like concat 치환 (예: (0x0 .. x) → x)
    expr_str = re.sub(r"\(0x0 \.\. (\w+)\)", r"\1", expr_str)

    import ipdb;ipdb.set_trace()
    # 3. 논리 연산자 → claripy 함수
    expr_str = expr_str.replace("&&", ",")
    expr_str = expr_str.replace("||", ",")
    
    # NOT 은 함수형으로 바꿔줌
    expr_str = re.sub(r"!\(([^)]+)\)", r"claripy.Not(\1)", expr_str)
    expr_str = re.sub(r"!([a-zA-Z0-9_]+)", r"claripy.Not(\1)", expr_str)

    # 4. 상수를 claripy.BVV로 감싸기
    expr_str = re.sub(r"0x[0-9a-fA-F]+", lambda m: f"claripy.BVV({m.group(0)}, 64)", expr_str)

    # 5. And / Or 로 최종 변환
    expr_str = re.sub(r"([^,]+),([^,]+)", r"claripy.Or(\1, \2)", expr_str)

    # 6. eval 실행
    env = {"claripy": claripy}
    env.update(variables)
    return eval(expr_str, env)


# === 테스트 ===
x = claripy.BVS("InputBufferLength_29_32", 64)

constraint_str = "<Bool InputBufferLength_29_32 == 0x7fc || (!((0x0 .. InputBufferLength_29_32) <= 0xfffffffffffffffb) || !(0x7fc <= InputBufferLength_29_32))>"

expr = parse_constraint(constraint_str, {"InputBufferLength_29_32": x})

solver = claripy.Solver()
solver.add(expr)


