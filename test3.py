#!/usr/bin/env python3
"""
Sign Extension 취약점 탐지기
어셈블리 코드에서 movsx 명령어와 관련된 취약점을 탐지합니다.
"""

import re
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass

@dataclass
class Instruction:
    address: str
    opcode: str
    operands: str
    raw_line: str

@dataclass
class Vulnerability:
    vuln_type: str
    address: str
    description: str
    severity: str
    context: List[str]

class SignExtensionDetector:
    def __init__(self):
        self.instructions = []
        self.vulnerabilities = []
        
    def parse_assembly(self, asm_text: str) -> List[Instruction]:
        """어셈블리 텍스트를 파싱하여 명령어 리스트로 변환"""
        instructions = []
        
        for line in asm_text.strip().split('\n'):
            line = line.strip()
            if not line or line.startswith(';') or 'proc near' in line or 'endp' in line:
                continue
                
            # 어드레스와 명령어 추출
            match = re.match(r'\.text:([0-9A-Fa-f]+)\s+(.+)', line)
            if match:
                address = match.group(1)
                instruction_part = match.group(2).strip()
                
                # 레이블 처리
                if ':' in instruction_part and not any(op in instruction_part for op in ['mov', 'cmp', 'call', 'jmp', 'add', 'sub', 'imul', 'movsx']):
                    continue
                    
                # 명령어와 피연산자 분리
                parts = instruction_part.split(None, 1)
                if len(parts) >= 1:
                    opcode = parts[0]
                    operands = parts[1] if len(parts) > 1 else ""
                    
                    instructions.append(Instruction(
                        address=address,
                        opcode=opcode,
                        operands=operands,
                        raw_line=line
                    ))
        
        return instructions
    
    def find_movsx_patterns(self, instructions: List[Instruction]) -> List[Tuple[int, Instruction]]:
        """movsx 명령어를 찾습니다"""
        movsx_instructions = []
        
        for i, instr in enumerate(instructions):
            if instr.opcode.lower() == 'movsx':
                movsx_instructions.append((i, instr))
                
        return movsx_instructions
    
    def analyze_sign_extension_vulnerability(self, instructions: List[Instruction]) -> List[Vulnerability]:
        """Sign Extension 취약점을 분석합니다"""
        vulnerabilities = []
        movsx_patterns = self.find_movsx_patterns(instructions)
        
        for idx, movsx_instr in movsx_patterns:
            context = []
            vuln_found = False
            
            # movsx 명령어 앞뒤 5개 명령어 컨텍스트 수집
            start_idx = max(0, idx - 5)
            end_idx = min(len(instructions), idx + 6)
            
            for i in range(start_idx, end_idx):
                context.append(f"  {instructions[i].raw_line}")
                if i == idx:
                    context[-1] += " <-- MOVSX 명령어"
            
            # byte ptr에서 읽어서 sign extension하는지 확인
            if 'byte ptr' in movsx_instr.operands.lower():
                # 이후 명령어에서 비교 연산 확인
                for j in range(idx + 1, min(len(instructions), idx + 10)):
                    next_instr = instructions[j]
                    
                    # cmp 명령어 발견
                    if next_instr.opcode.lower() == 'cmp':
                        # 양수 값과 비교하는지 확인
                        if re.search(r'\b(1[0-9A-Fa-f]h|[2-9A-Fa-f][0-9A-Fa-f]*h|\d+)\b', next_instr.operands):
                            vuln_found = True
                            
                            vulnerabilities.append(Vulnerability(
                                vuln_type="Sign Extension Bypass",
                                address=movsx_instr.address,
                                description=f"movsx 명령어로 byte를 sign-extend한 후 양수와 비교. "
                                          f"0x80-0xFF 값이 음수로 해석되어 조건을 우회할 수 있음",
                                severity="HIGH",
                                context=context
                            ))
                            break
                
                # 추가: 배열 인덱스로 사용되는지 확인
                for j in range(idx + 1, min(len(instructions), idx + 15)):
                    next_instr = instructions[j]
                    
                    # 메모리 접근 패턴 확인 [reg+offset] 형태
                    if re.search(r'\[.*\+.*\]', next_instr.operands):
                        vulnerabilities.append(Vulnerability(
                            vuln_type="Potential Integer Underflow",
                            address=movsx_instr.address,
                            description=f"Sign-extended 값이 메모리 인덱스로 사용될 수 있음. "
                                      f"음수 인덱스로 인한 버퍼 언더플로우 가능성",
                            severity="MEDIUM",
                            context=context
                        ))
                        break
        
        return vulnerabilities
    
    def find_integer_overflow_patterns(self, instructions: List[Instruction]) -> List[Vulnerability]:
        """정수 오버플로우 패턴을 찾습니다"""
        vulnerabilities = []
        
        for i, instr in enumerate(instructions):
            context = []
            start_idx = max(0, i - 3)
            end_idx = min(len(instructions), i + 4)
            
            for j in range(start_idx, end_idx):
                context.append(f"  {instructions[j].raw_line}")
                if j == i:
                    context[-1] += " <-- 위험 명령어"
            
            # imul 명령어 체크
            if instr.opcode.lower() == 'imul':
                # 큰 값과의 곱셈 체크
                if re.search(r'\b[1-9A-Fa-f][0-9A-Fa-f]{6,}h\b', instr.operands):
                    vulnerabilities.append(Vulnerability(
                        vuln_type="Integer Overflow in Multiplication",
                        address=instr.address,
                        description=f"큰 값과의 곱셈으로 인한 정수 오버플로우 가능성",
                        severity="MEDIUM",
                        context=context
                    ))
            
            # add 명령어 체크
            elif instr.opcode.lower() == 'add':
                if re.search(r'\b[1-9A-Fa-f][0-9A-Fa-f]{6,}h\b', instr.operands):
                    vulnerabilities.append(Vulnerability(
                        vuln_type="Integer Overflow in Addition",
                        address=instr.address,
                        description=f"큰 값과의 덧셈으로 인한 정수 오버플로우 가능성",
                        severity="LOW",
                        context=context
                    ))
        
        return vulnerabilities
    
    def analyze(self, asm_text: str) -> List[Vulnerability]:
        """전체 취약점 분석을 수행합니다"""
        instructions = self.parse_assembly(asm_text)
        vulnerabilities = []
        
        # Sign Extension 취약점 탐지
        vulnerabilities.extend(self.analyze_sign_extension_vulnerability(instructions))
        
        # 정수 오버플로우 패턴 탐지
        vulnerabilities.extend(self.find_integer_overflow_patterns(instructions))
        
        return vulnerabilities
    
    def generate_report(self, vulnerabilities: List[Vulnerability]) -> str:
        """취약점 보고서를 생성합니다"""
        if not vulnerabilities:
            return "✅ 취약점이 발견되지 않았습니다."
        
        report = f"🚨 총 {len(vulnerabilities)}개의 잠재적 취약점이 발견되었습니다.\n\n"
        
        severity_order = {"HIGH": 1, "MEDIUM": 2, "LOW": 3}
        vulnerabilities.sort(key=lambda v: severity_order.get(v.severity, 4))
        
        for i, vuln in enumerate(vulnerabilities, 1):
            severity_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}
            emoji = severity_emoji.get(vuln.severity, "⚪")
            
            report += f"{emoji} 취약점 #{i}: {vuln.vuln_type}\n"
            report += f"   주소: 0x{vuln.address}\n"
            report += f"   심각도: {vuln.severity}\n"
            report += f"   설명: {vuln.description}\n"
            report += f"   컨텍스트:\n"
            
            for line in vuln.context:
                report += f"{line}\n"
            
            report += "\n" + "="*80 + "\n\n"
        
        return report

def main():
    # 테스트용 어셈블리 코드
    test_assembly = """
.text:0000000140001570 sub_140001570   proc near
.text:0000000140001570
.text:00000001400015A4                 mov     eax, 1
.text:00000001400015A9                 imul    rax, 0
.text:00000001400015AD                 mov     rcx, [rsp+78h]
.text:00000001400015B2                 movsx   rax, byte ptr [rcx+rax]
.text:00000001400015B7                 mov     [rsp+68h], rax
.text:00000001400015BC                 movsx   eax, byte ptr [rsp+68h]
.text:00000001400015C1                 cmp     eax, 10h
.text:00000001400015C4                 jg      short loc_1400015EF
.text:00000001400015C6                 mov     rax, qword ptr [rsp+0E8h+var_80]
.text:00000001400015CB                 and     rax, 0FFh
.text:00000001400015D6                 mov     r8, qword ptr [rsp+0E8h+var_80]
.text:00000001400015DB                 mov     rdx, [rsp+0E8h+var_70]
.text:00000001400015E0                 lea     rcx, [rsp+0E8h+Buffer]
.text:00000001400015E8                 call    sub_140001780
.text:00000001400015F6 loc_1400015F6:
.text:00000001400015F6                 lea     rdx, aDosdevicesCAnn
.text:0000000140001570 sub_140001570   endp
    """
    
    detector = SignExtensionDetector()
    vulnerabilities = detector.analyze(test_assembly)
    report = detector.generate_report(vulnerabilities)
    
    print("=" * 80)
    print("SIGN EXTENSION 취약점 탐지 결과")
    print("=" * 80)
    print(report)

if __name__ == "__main__":
    main()