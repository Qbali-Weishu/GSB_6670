#!/usr/bin/env python3
"""
自动化测试脚本 - 安全检查工具测试套件

这个脚本将：
1. 检查运行环境
2. 编译测试程序（使用不同的编译参数）
3. 使用安全检查工具检测每个编译好的二进制文件
4. 对比检测结果与预期结果
5. 生成详细的测试报告

使用方法：
    python run_all_tests.py
"""

import os
import sys
import subprocess
import json
import platform
import tempfile
import shutil
import struct
from datetime import datetime
from typing import Dict, List, Tuple, Optional


# 添加主工具的路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from security_checker import SecurityChecker, ELFParser, PEParser


class TestConfig:
    """测试配置"""
    
    # 测试程序源代码
    TEST_PROGRAM_CODE = '''
/*
 * 安全选项测试程序
 * 用于测试各种编译安全选项的检测
 */

#include <stdio.h>
#include <string.h>

void vulnerable_function(char *input) {
    char buffer[64];
    strcpy(buffer, input);  // 故意制造栈溢出漏洞
    printf("Input: %s\\n", buffer);
}

int main(int argc, char *argv[]) {
    if (argc > 1) {
        vulnerable_function(argv[1]);
    } else {
        printf("Usage: %s <input>\\n", argv[0]);
    }
    return 0;
}
'''
    
    # 测试用例定义
    # 每个测试用例包含：名称、编译参数、预期结果
    TEST_CASES = [
        {
            "name": "all_security",
            "description": "所有安全选项都启用",
            "cflags": "-fPIE -pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack",
            "expected": {
                "PIE": True,
                "Stack Canary": True,
                "NX": True,
                "RELRO": "Full"
            }
        },
        {
            "name": "no_security",
            "description": "所有安全选项都禁用",
            "cflags": "-no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack",
            "expected": {
                "PIE": False,
                "Stack Canary": False,
                "NX": False,
                "RELRO": "None"
            }
        },
        {
            "name": "pie_only",
            "description": "仅启用PIE",
            "cflags": "-fPIE -pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack",
            "expected": {
                "PIE": True,
                "Stack Canary": False,
                "NX": False,
                "RELRO": "None"
            }
        },
        {
            "name": "no_pie",
            "description": "禁用PIE",
            "cflags": "-no-pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack",
            "expected": {
                "PIE": False,
                "Stack Canary": True,
                "NX": True,
                "RELRO": "Full"
            }
        },
        {
            "name": "stack_canary_only",
            "description": "仅启用栈保护",
            "cflags": "-no-pie -fstack-protector-strong -Wl,-z,norelro -Wl,-z,execstack",
            "expected": {
                "PIE": False,
                "Stack Canary": True,
                "NX": False,
                "RELRO": "None"
            }
        },
        {
            "name": "no_stack_canary",
            "description": "禁用栈保护",
            "cflags": "-fPIE -pie -fno-stack-protector -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack",
            "expected": {
                "PIE": True,
                "Stack Canary": False,
                "NX": True,
                "RELRO": "Full"
            }
        },
        {
            "name": "nx_only",
            "description": "仅启用NX",
            "cflags": "-no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,noexecstack",
            "expected": {
                "PIE": False,
                "Stack Canary": False,
                "NX": True,
                "RELRO": "None"
            }
        },
        {
            "name": "no_nx",
            "description": "禁用NX",
            "cflags": "-fPIE -pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,execstack",
            "expected": {
                "PIE": True,
                "Stack Canary": True,
                "NX": False,
                "RELRO": "Full"
            }
        },
        {
            "name": "relro_full",
            "description": "Full RELRO",
            "cflags": "-no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,now -Wl,-z,execstack",
            "expected": {
                "PIE": False,
                "Stack Canary": False,
                "NX": False,
                "RELRO": "Full"
            }
        },
        {
            "name": "relro_partial",
            "description": "Partial RELRO",
            "cflags": "-no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,execstack",
            "expected": {
                "PIE": False,
                "Stack Canary": False,
                "NX": False,
                "RELRO": "Partial"
            }
        },
        {
            "name": "no_relro",
            "description": "禁用RELRO",
            "cflags": "-fPIE -pie -fstack-protector-strong -Wl,-z,norelro -Wl,-z,noexecstack",
            "expected": {
                "PIE": True,
                "Stack Canary": True,
                "NX": True,
                "RELRO": "None"
            }
        }
    ]


class TestRunner:
    """测试运行器"""
    
    def __init__(self):
        self.test_dir = None
        self.bin_dir = None
        self.src_dir = None
        self.results = []
        self.start_time = None
        self.end_time = None
        
    def check_environment(self) -> Dict:
        """检查运行环境"""
        print("=" * 60)
        print("环境检查")
        print("=" * 60)
        
        env_info = {
            "os": platform.system(),
            "os_version": platform.version(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "compiler_available": False,
            "compiler_version": None,
            "is_linux": False,
            "is_macos": False,
            "is_windows": False
        }
        
        # 检测操作系统
        if platform.system() == "Linux":
            env_info["is_linux"] = True
            print(f"操作系统: Linux")
        elif platform.system() == "Darwin":
            env_info["is_macos"] = True
            print(f"操作系统: macOS")
        elif platform.system() == "Windows":
            env_info["is_windows"] = True
            print(f"操作系统: Windows")
        else:
            print(f"操作系统: {platform.system()} (未知)")
        
        print(f"架构: {platform.machine()}")
        print(f"Python版本: {platform.python_version()}")
        
        # 检查编译器
        compilers = ["gcc", "clang", "cc"]
        for compiler in compilers:
            try:
                result = subprocess.run(
                    [compiler, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    env_info["compiler_available"] = True
                    env_info["compiler"] = compiler
                    # 获取编译器版本
                    first_line = result.stdout.split('\n')[0] if result.stdout else ""
                    env_info["compiler_version"] = first_line
                    print(f"编译器: {compiler} - {first_line}")
                    break
            except (subprocess.SubprocessError, FileNotFoundError):
                continue
        
        if not env_info["compiler_available"]:
            print("警告: 未找到可用的编译器 (gcc/clang/cc)")
            print("将无法编译测试程序，只能运行模拟测试")
        
        print()
        return env_info
    
    def setup_directories(self):
        """创建测试目录结构"""
        print("=" * 60)
        print("创建测试目录")
        print("=" * 60)
        
        # 创建临时测试目录
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.test_dir = os.path.join(base_dir, "test_run")
        self.bin_dir = os.path.join(self.test_dir, "binaries")
        self.src_dir = os.path.join(self.test_dir, "src")
        
        # 清理旧目录（如果存在）
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
            print(f"清理旧测试目录: {self.test_dir}")
        
        # 创建新目录
        os.makedirs(self.test_dir, exist_ok=True)
        os.makedirs(self.bin_dir, exist_ok=True)
        os.makedirs(self.src_dir, exist_ok=True)
        
        print(f"创建测试目录: {self.test_dir}")
        print(f"创建二进制目录: {self.bin_dir}")
        print(f"创建源代码目录: {self.src_dir}")
        print()
    
    def create_test_program(self) -> str:
        """创建测试程序源代码"""
        print("=" * 60)
        print("创建测试程序")
        print("=" * 60)
        
        src_path = os.path.join(self.src_dir, "test_program.c")
        
        with open(src_path, 'w') as f:
            f.write(TestConfig.TEST_PROGRAM_CODE)
        
        print(f"创建测试程序: {src_path}")
        print()
        return src_path
    
    def compile_test_cases(self, src_path: str, env_info: Dict) -> List[Dict]:
        """编译所有测试用例"""
        print("=" * 60)
        print("编译测试用例")
        print("=" * 60)
        
        if not env_info["compiler_available"]:
            print("跳过编译：编译器不可用")
            print()
            return []
        
        compiler = env_info.get("compiler", "gcc")
        base_cflags = "-Wall -Wextra -O0"
        
        compiled_cases = []
        
        for test_case in TestConfig.TEST_CASES:
            name = test_case["name"]
            description = test_case["description"]
            cflags = test_case["cflags"]
            output_path = os.path.join(self.bin_dir, f"test_{name}")
            
            # 构建编译命令
            compile_cmd = [
                compiler,
                base_cflags,
                *cflags.split(),
                src_path,
                "-o",
                output_path
            ]
            
            print(f"编译: {name}")
            print(f"  描述: {description}")
            print(f"  命令: {' '.join(compile_cmd)}")
            
            try:
                result = subprocess.run(
                    compile_cmd,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                if result.returncode == 0:
                    print(f"  状态: ✓ 编译成功")
                    if os.path.exists(output_path):
                        file_size = os.path.getsize(output_path)
                        print(f"  输出文件: {output_path} ({file_size} 字节)")
                        compiled_cases.append({
                            **test_case,
                            "binary_path": output_path,
                            "compile_success": True,
                            "compile_output": result.stdout,
                            "compile_error": result.stderr
                        })
                    else:
                        print(f"  警告: 编译成功但未找到输出文件")
                        compiled_cases.append({
                            **test_case,
                            "binary_path": None,
                            "compile_success": False,
                            "compile_output": result.stdout,
                            "compile_error": result.stderr
                        })
                else:
                    print(f"  状态: ✗ 编译失败")
                    print(f"  错误: {result.stderr}")
                    compiled_cases.append({
                        **test_case,
                        "binary_path": None,
                        "compile_success": False,
                        "compile_output": result.stdout,
                        "compile_error": result.stderr
                    })
            except subprocess.TimeoutExpired:
                print(f"  状态: ✗ 编译超时")
                compiled_cases.append({
                    **test_case,
                    "binary_path": None,
                    "compile_success": False,
                    "compile_output": "",
                    "compile_error": "编译超时"
                })
            except Exception as e:
                print(f"  状态: ✗ 编译异常: {e}")
                compiled_cases.append({
                    **test_case,
                    "binary_path": None,
                    "compile_success": False,
                    "compile_output": "",
                    "compile_error": str(e)
                })
            
            print()
        
        # 统计编译结果
        success_count = sum(1 for c in compiled_cases if c["compile_success"])
        total_count = len(compiled_cases)
        print(f"编译完成: {success_count}/{total_count} 成功")
        print()
        
        return compiled_cases
    
    def run_security_check(self, binary_path: str) -> Optional[Dict]:
        """运行安全检查"""
        try:
            checker = SecurityChecker(binary_path)
            results = checker.check()
            return results
        except Exception as e:
            print(f"    检测失败: {e}")
            return None
    
    def compare_results(self, actual: Dict, expected: Dict) -> Tuple[bool, List[str]]:
        """对比实际结果与预期结果"""
        matches = True
        differences = []
        
        security_options = actual.get("security_options", {})
        
        # 检查PIE
        expected_pie = expected.get("PIE")
        actual_pie = security_options.get("PIE", {}).get("enabled")
        if expected_pie is not None and actual_pie != expected_pie:
            matches = False
            differences.append(f"PIE: 预期 {expected_pie}, 实际 {actual_pie}")
        
        # 检查Stack Canary
        expected_canary = expected.get("Stack Canary")
        actual_canary = security_options.get("Stack Canary", {}).get("enabled")
        if expected_canary is not None and actual_canary != expected_canary:
            matches = False
            differences.append(f"Stack Canary: 预期 {expected_canary}, 实际 {actual_canary}")
        
        # 检查NX
        expected_nx = expected.get("NX")
        actual_nx = security_options.get("NX", {}).get("enabled")
        # 注意：NX检测可能有默认假设，需要特殊处理
        actual_nx_details = security_options.get("NX", {}).get("details", "")
        is_default_assumption = security_options.get("NX", {}).get("is_default_assumption", False)
        
        if expected_nx is not None:
            if is_default_assumption:
                # 如果是默认假设，我们不严格对比，只记录
                differences.append(f"NX: 检测结果为默认假设 (实际: {actual_nx})")
            elif actual_nx != expected_nx:
                matches = False
                differences.append(f"NX: 预期 {expected_nx}, 实际 {actual_nx}")
        
        # 检查RELRO
        expected_relro = expected.get("RELRO")
        actual_relro = security_options.get("RELRO", {}).get("relro_type")
        actual_relro_enabled = security_options.get("RELRO", {}).get("enabled")
        
        if expected_relro is not None:
            if expected_relro == "None":
                if actual_relro_enabled:
                    matches = False
                    differences.append(f"RELRO: 预期 None, 实际 {actual_relro}")
            elif expected_relro == "Partial":
                if actual_relro != "Partial":
                    matches = False
                    differences.append(f"RELRO: 预期 Partial, 实际 {actual_relro}")
            elif expected_relro == "Full":
                if actual_relro != "Full":
                    matches = False
                    differences.append(f"RELRO: 预期 Full, 实际 {actual_relro}")
        
        return matches, differences
    
    def run_all_tests(self, compiled_cases: List[Dict], env_info: Dict) -> List[Dict]:
        """运行所有测试"""
        print("=" * 60)
        print("运行安全检测")
        print("=" * 60)
        
        test_results = []
        
        # 如果没有编译成功的二进制文件，运行模拟测试
        if not compiled_cases or not env_info["is_linux"]:
            print("注意: 未编译二进制文件或非Linux环境")
            print("将运行模拟测试来验证工具的基本功能")
            print()
            
            # 创建模拟ELF文件进行测试
            mock_results = self.run_mock_tests()
            test_results.extend(mock_results)
        else:
            # 测试每个编译好的二进制文件
            for case in compiled_cases:
                if not case["compile_success"]:
                    print(f"跳过: {case['name']} (编译失败)")
                    test_results.append({
                        **case,
                        "test_success": False,
                        "test_skipped": True,
                        "skip_reason": "编译失败",
                        "security_results": None,
                        "differences": []
                    })
                    continue
                
                binary_path = case["binary_path"]
                if not binary_path or not os.path.exists(binary_path):
                    print(f"跳过: {case['name']} (二进制文件不存在)")
                    test_results.append({
                        **case,
                        "test_success": False,
                        "test_skipped": True,
                        "skip_reason": "二进制文件不存在",
                        "security_results": None,
                        "differences": []
                    })
                    continue
                
                print(f"检测: {case['name']}")
                print(f"  二进制文件: {binary_path}")
                
                # 运行安全检查
                security_results = self.run_security_check(binary_path)
                
                if security_results is None:
                    print(f"  状态: ✗ 检测失败")
                    test_results.append({
                        **case,
                        "test_success": False,
                        "test_skipped": False,
                        "security_results": None,
                        "differences": ["安全检测失败"]
                    })
                    continue
                
                # 对比结果
                expected = case["expected"]
                matches, differences = self.compare_results(security_results, expected)
                
                if matches and not differences:
                    print(f"  状态: ✓ 检测通过")
                    test_results.append({
                        **case,
                        "test_success": True,
                        "test_skipped": False,
                        "security_results": security_results,
                        "differences": []
                    })
                else:
                    print(f"  状态: ✗ 检测结果与预期不符")
                    for diff in differences:
                        print(f"    差异: {diff}")
                    test_results.append({
                        **case,
                        "test_success": False,
                        "test_skipped": False,
                        "security_results": security_results,
                        "differences": differences
                    })
                
                print()
        
        self.results = test_results
        return test_results
    
    def run_mock_tests(self) -> List[Dict]:
        """运行模拟测试"""
        print("=" * 60)
        print("模拟测试")
        print("=" * 60)
        
        mock_results = []
        
        # 测试1: 工具基本功能
        print("\n测试1: 工具基本功能")
        
        # 测试帮助信息
        tool_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "security_checker.py")
        
        result = subprocess.run(
            [sys.executable, tool_path, "--help"],
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0 and "usage" in result.stdout.lower():
            print("  ✓ 帮助信息正常")
            mock_results.append({
                "name": "mock_help",
                "description": "帮助信息测试",
                "test_success": True,
                "security_results": None,
                "differences": []
            })
        else:
            print("  ✗ 帮助信息测试失败")
            mock_results.append({
                "name": "mock_help",
                "description": "帮助信息测试",
                "test_success": False,
                "security_results": None,
                "differences": [result.stderr]
            })
        
        # 测试2: 无效文件
        print("\n测试2: 无效文件处理")
        
        result = subprocess.run(
            [sys.executable, tool_path, "/nonexistent/file"],
            capture_output=True,
            text=True
        )
        
        if result.returncode != 0:
            print("  ✓ 无效文件处理正常")
            mock_results.append({
                "name": "mock_invalid_file",
                "description": "无效文件处理测试",
                "test_success": True,
                "security_results": None,
                "differences": []
            })
        else:
            print("  ✗ 无效文件处理测试失败")
            mock_results.append({
                "name": "mock_invalid_file",
                "description": "无效文件处理测试",
                "test_success": False,
                "security_results": None,
                "differences": ["应该返回非零退出码"]
            })
        
        # 测试3: 创建模拟ELF文件
        print("\n测试3: 模拟ELF文件解析")
        
        try:
            # 创建最小化的ELF文件
            elf_data = bytearray()
            
            # ELF魔数
            elf_data.extend(b'\x7fELF')
            
            # EI_CLASS: 64位 (2)
            elf_data.append(2)
            
            # EI_DATA: 小端序 (1)
            elf_data.append(1)
            
            # EI_VERSION: 当前版本 (1)
            elf_data.append(1)
            
            # EI_OSABI: System V (0)
            elf_data.append(0)
            
            # EI_ABIVERSION: 0
            elf_data.append(0)
            
            # 填充EI_PAD
            elf_data.extend(b'\x00' * 7)
            
            # e_type: ET_EXEC (2) - 可执行文件
            elf_data.extend(struct.pack('<H', 2))
            
            # e_machine: x86_64 (62)
            elf_data.extend(struct.pack('<H', 62))
            
            # e_version: 1
            elf_data.extend(struct.pack('<I', 1))
            
            # e_entry: 程序入口点
            elf_data.extend(struct.pack('<Q', 0x400000))
            
            # e_phoff: 程序头偏移 (暂时设为64)
            elf_data.extend(struct.pack('<Q', 64))
            
            # e_shoff: section头偏移
            elf_data.extend(struct.pack('<Q', 0))
            
            # e_flags: 0
            elf_data.extend(struct.pack('<I', 0))
            
            # e_ehsize: ELF头部大小 (64)
            elf_data.extend(struct.pack('<H', 64))
            
            # e_phentsize: 程序头条目大小 (56)
            elf_data.extend(struct.pack('<H', 56))
            
            # e_phnum: 程序头数量 (暂时设为0)
            elf_data.extend(struct.pack('<H', 0))
            
            # e_shentsize: section头条目大小
            elf_data.extend(struct.pack('<H', 64))
            
            # e_shnum: section头数量
            elf_data.extend(struct.pack('<H', 0))
            
            # e_shstrndx: 字符串表索引
            elf_data.extend(struct.pack('<H', 0))
            
            # 写入临时文件
            with tempfile.NamedTemporaryFile(mode='wb', suffix='.elf', delete=False) as f:
                f.write(elf_data)
                temp_elf = f.name
            
            print(f"  创建模拟ELF文件: {temp_elf}")
            
            # 测试工具
            result = subprocess.run(
                [sys.executable, tool_path, temp_elf],
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0 and "ELF" in result.stdout:
                print("  ✓ 模拟ELF文件解析成功")
                mock_results.append({
                    "name": "mock_elf_parsing",
                    "description": "ELF文件解析测试",
                    "test_success": True,
                    "security_results": None,
                    "differences": []
                })
            else:
                print(f"  ✗ 模拟ELF文件解析失败")
                print(f"    退出码: {result.returncode}")
                print(f"    输出: {result.stdout}")
                print(f"    错误: {result.stderr}")
                mock_results.append({
                    "name": "mock_elf_parsing",
                    "description": "ELF文件解析测试",
                    "test_success": False,
                    "security_results": None,
                    "differences": [result.stderr]
                })
            
            # 清理临时文件
            os.unlink(temp_elf)
            
        except Exception as e:
            print(f"  ✗ 模拟测试异常: {e}")
            mock_results.append({
                "name": "mock_elf_parsing",
                "description": "ELF文件解析测试",
                "test_success": False,
                "security_results": None,
                "differences": [str(e)]
            })
        
        # 测试4: 输出格式测试
        print("\n测试4: 输出格式测试")
        
        # 创建临时测试文件
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("test")
            temp_file = f.name
        
        # 测试JSON格式
        result = subprocess.run(
            [sys.executable, tool_path, temp_file, "-f", "json"],
            capture_output=True,
            text=True
        )
        
        # 即使文件不是ELF/PE，参数应该被正确接受
        if "无效的输出格式" not in result.stderr:
            print("  ✓ JSON格式参数正确接受")
        else:
            print("  ✗ JSON格式参数处理失败")
        
        # 测试CSV格式
        result = subprocess.run(
            [sys.executable, tool_path, temp_file, "-f", "csv"],
            capture_output=True,
            text=True
        )
        
        if "无效的输出格式" not in result.stderr:
            print("  ✓ CSV格式参数正确接受")
        else:
            print("  ✗ CSV格式参数处理失败")
        
        # 测试无效格式
        result = subprocess.run(
            [sys.executable, tool_path, temp_file, "-f", "invalid"],
            capture_output=True,
            text=True
        )
        
        if result.returncode != 0:
            print("  ✓ 无效格式被正确拒绝")
            mock_results.append({
                "name": "mock_output_format",
                "description": "输出格式测试",
                "test_success": True,
                "security_results": None,
                "differences": []
            })
        else:
            print("  ✗ 无效格式处理失败")
            mock_results.append({
                "name": "mock_output_format",
                "description": "输出格式测试",
                "test_success": False,
                "security_results": None,
                "differences": ["应该拒绝无效格式"]
            })
        
        # 清理临时文件
        os.unlink(temp_file)
        
        print()
        return mock_results
    
    def generate_report(self, env_info: Dict):
        """生成测试报告"""
        print("=" * 60)
        print("生成测试报告")
        print("=" * 60)
        
        # 统计结果
        total_tests = len(self.results)
        passed_tests = sum(1 for r in self.results if r.get("test_success", False))
        skipped_tests = sum(1 for r in self.results if r.get("test_skipped", False))
        failed_tests = total_tests - passed_tests - skipped_tests
        
        # 生成报告内容
        report_lines = []
        report_lines.append("=" * 60)
        report_lines.append("安全检查工具测试报告")
        report_lines.append("=" * 60)
        report_lines.append("")
        report_lines.append(f"测试时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append("")
        report_lines.append("-" * 60)
        report_lines.append("环境信息")
        report_lines.append("-" * 60)
        report_lines.append(f"  操作系统: {env_info.get('os', 'Unknown')}")
        report_lines.append(f"  架构: {env_info.get('architecture', 'Unknown')}")
        report_lines.append(f"  Python版本: {env_info.get('python_version', 'Unknown')}")
        report_lines.append(f"  编译器: {env_info.get('compiler', 'None')}")
        report_lines.append("")
        report_lines.append("-" * 60)
        report_lines.append("测试结果统计")
        report_lines.append("-" * 60)
        report_lines.append(f"  总测试数: {total_tests}")
        report_lines.append(f"  通过: {passed_tests}")
        report_lines.append(f"  跳过: {skipped_tests}")
        report_lines.append(f"  失败: {failed_tests}")
        
        if total_tests > 0:
            pass_rate = (passed_tests / total_tests) * 100
            report_lines.append(f"  通过率: {pass_rate:.1f}%")
        
        report_lines.append("")
        
        # 详细测试结果
        if self.results:
            report_lines.append("-" * 60)
            report_lines.append("详细测试结果")
            report_lines.append("-" * 60)
            
            for result in self.results:
                name = result.get("name", "Unknown")
                description = result.get("description", "")
                success = result.get("test_success", False)
                skipped = result.get("test_skipped", False)
                differences = result.get("differences", [])
                
                status = "✓ 通过" if success else ("- 跳过" if skipped else "✗ 失败")
                report_lines.append(f"")
                report_lines.append(f"[{name}] {status}")
                if description:
                    report_lines.append(f"  描述: {description}")
                
                if skipped:
                    skip_reason = result.get("skip_reason", "未知原因")
                    report_lines.append(f"  跳过原因: {skip_reason}")
                
                if differences:
                    report_lines.append(f"  差异:")
                    for diff in differences:
                        report_lines.append(f"    - {diff}")
        
        report_lines.append("")
        report_lines.append("=" * 60)
        report_lines.append("测试结束")
        report_lines.append("=" * 60)
        
        # 打印报告
        report_content = "\n".join(report_lines)
        print(report_content)
        
        # 保存报告到文件
        report_path = os.path.join(self.test_dir, "test_report.txt") if self.test_dir else "test_report.txt"
        
        try:
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(report_content)
            print(f"\n测试报告已保存到: {report_path}")
        except Exception as e:
            print(f"\n无法保存测试报告: {e}")
        
        # 保存JSON格式的详细结果
        json_report_path = os.path.join(self.test_dir, "test_results.json") if self.test_dir else "test_results.json"
        
        try:
            with open(json_report_path, 'w', encoding='utf-8') as f:
                json.dump({
                    "test_time": datetime.now().isoformat(),
                    "environment": env_info,
                    "summary": {
                        "total": total_tests,
                        "passed": passed_tests,
                        "skipped": skipped_tests,
                        "failed": failed_tests
                    },
                    "results": self.results
                }, f, indent=2, ensure_ascii=False, default=str)
            print(f"详细测试结果已保存到: {json_report_path}")
        except Exception as e:
            print(f"无法保存详细测试结果: {e}")
        
        return passed_tests, total_tests
    
    def cleanup(self):
        """清理测试目录"""
        print("\n" + "=" * 60)
        print("清理")
        print("=" * 60)
        
        # 询问是否清理测试目录
        try:
            response = input("\n是否清理测试目录? [y/N]: ").strip().lower()
            if response == 'y' or response == 'yes':
                if self.test_dir and os.path.exists(self.test_dir):
                    shutil.rmtree(self.test_dir)
                    print(f"已清理测试目录: {self.test_dir}")
                else:
                    print("测试目录不存在，无需清理")
            else:
                print(f"保留测试目录: {self.test_dir}")
        except (EOFError, KeyboardInterrupt):
            print(f"\n保留测试目录: {self.test_dir}")
    
    def run(self):
        """运行完整测试流程"""
        print("\n" + "=" * 60)
        print("安全检查工具自动化测试")
        print("=" * 60)
        print()
        
        self.start_time = datetime.now()
        
        # 1. 检查环境
        env_info = self.check_environment()
        
        # 2. 设置目录
        self.setup_directories()
        
        # 3. 创建测试程序
        src_path = self.create_test_program()
        
        # 4. 编译测试用例
        compiled_cases = self.compile_test_cases(src_path, env_info)
        
        # 5. 运行所有测试
        test_results = self.run_all_tests(compiled_cases, env_info)
        
        # 6. 生成报告
        passed, total = self.generate_report(env_info)
        
        self.end_time = datetime.now()
        
        # 7. 清理
        self.cleanup()
        
        # 显示最终结果
        print("\n" + "=" * 60)
        print("最终结果")
        print("=" * 60)
        print(f"测试耗时: {self.end_time - self.start_time}")
        print(f"测试结果: {passed}/{total} 通过")
        
        if passed == total:
            print("状态: ✓ 所有测试通过")
            return 0
        else:
            print(f"状态: ✗ {total - passed} 个测试失败")
            return 1


def main():
    """主函数"""
    runner = TestRunner()
    return runner.run()


if __name__ == '__main__':
    sys.exit(main())