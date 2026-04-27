#!/usr/bin/env python3
"""
软件供应链安全检查工具 - 改进版本
检测ELF和PE文件的关键安全选项：PIE、Stack Canary、NX、RELRO等

改进内容：
1. 修正PIE检测逻辑，区分可执行文件与共享库
2. 改进栈保护检测，兼容符号剥离后的二进制
3. 优化NX检测，在缺少PT_GNU_STACK时给出默认结论
4. 改进PE的SafeSEH检测，正确解析LOAD_CONFIG目录
5. 优化错误提示信息
"""

import argparse
import json
import struct
import sys
import os
from enum import Enum
from typing import Dict, List, Optional, Tuple


class FileType(Enum):
    ELF = "ELF"
    PE = "PE"
    UNKNOWN = "Unknown"


class SecurityOption(Enum):
    PIE = "Position Independent Executable (PIE)"
    STACK_CANARY = "Stack Canary (栈保护)"
    NX = "No Execute (NX/DEP)"
    RELRO = "Relocation Read-Only (RELRO)"
    ASLR = "Address Space Layout Randomization (ASLR)"
    SAFESEH = "Safe Structured Exception Handling (SafeSEH)"
    CFG = "Control Flow Guard (CFG)"


class RELROType(Enum):
    NONE = "None"
    PARTIAL = "Partial"
    FULL = "Full"


class ErrorMessages:
    """优化后的错误提示信息"""
    
    @staticmethod
    def file_not_found(file_path: str) -> str:
        return f"错误: 找不到文件 '{file_path}'。请检查文件路径是否正确。"
    
    @staticmethod
    def permission_denied(file_path: str) -> str:
        return f"错误: 无法读取文件 '{file_path}'。请检查文件权限。"
    
    @staticmethod
    def invalid_elf_format(details: str = "") -> str:
        base = "错误: 不是有效的ELF文件格式。"
        if details:
            return f"{base} 详细信息: {details}"
        return base
    
    @staticmethod
    def invalid_pe_format(details: str = "") -> str:
        base = "错误: 不是有效的PE文件格式。"
        if details:
            return f"{base} 详细信息: {details}"
        return base
    
    @staticmethod
    def unsupported_file_type(file_type: str) -> str:
        return (
            f"错误: 不支持的文件类型 '{file_type}'。\n"
            f"当前支持的文件类型：\n"
            f"  - ELF (Linux/Unix可执行文件、共享库)\n"
            f"  - PE (Windows可执行文件、DLL)"
        )
    
    @staticmethod
    def file_too_small(file_path: str, min_size: int) -> str:
        return f"错误: 文件 '{file_path}' 太小，无法解析。最小需要 {min_size} 字节。"
    
    @staticmethod
    def invalid_output_format(format_name: str) -> str:
        return (
            f"错误: 无效的输出格式 '{format_name}'。\n"
            f"支持的输出格式：text, json, csv"
        )


class ELFParser:
    """ELF文件解析器 - 改进版本"""
    
    # ELF常量
    EI_CLASS = 4
    EI_DATA = 5
    
    # ELF类型
    ET_NONE = 0
    ET_REL = 1
    ET_EXEC = 2
    ET_DYN = 3
    ET_CORE = 4
    
    # 程序头类型
    PT_NULL = 0
    PT_LOAD = 1
    PT_DYNAMIC = 2
    PT_INTERP = 3
    PT_NOTE = 4
    PT_GNU_STACK = 0x6474e551
    PT_GNU_RELRO = 0x6474e552
    
    # 段标志
    PF_X = 0x1
    PF_W = 0x2
    PF_R = 0x4
    
    # 动态段标签
    DT_NULL = 0
    DT_NEEDED = 1
    DT_PLTRELSZ = 2
    DT_PLTGOT = 3
    DT_HASH = 4
    DT_STRTAB = 5
    DT_SYMTAB = 6
    DT_RELA = 7
    DT_RELASZ = 8
    DT_RELAENT = 9
    DT_STRSZ = 10
    DT_SYMENT = 11
    DT_INIT = 12
    DT_FINI = 13
    DT_SONAME = 14
    DT_BIND_NOW = 24
    DT_FLAGS = 30
    DT_FLAGS_1 = 0x6ffffffb
    
    # DT_FLAGS_1标志
    DF_1_NOW = 0x00000001
    DF_1_PIE = 0x08000000
    
    # 重定位类型
    R_X86_64_GLOB_DAT = 6
    R_X86_64_JUMP_SLOT = 7
    R_386_GLOB_DAT = 6
    R_386_JUMP_SLOT = 7
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._read_file()
        self.is_64bit = False
        self.little_endian = True
        self._parse_elf_header()
    
    def _read_file(self) -> bytes:
        """读取文件内容"""
        try:
            with open(self.file_path, 'rb') as f:
                return f.read()
        except FileNotFoundError:
            raise ValueError(ErrorMessages.file_not_found(self.file_path))
        except PermissionError:
            raise ValueError(ErrorMessages.permission_denied(self.file_path))
    
    def _parse_elf_header(self):
        """解析ELF头部"""
        # 检查最小文件大小
        if len(self.data) < 52:
            raise ValueError(ErrorMessages.file_too_small(self.file_path, 52))
        
        # 检查魔数
        if self.data[0:4] != b'\x7fELF':
            raise ValueError(ErrorMessages.invalid_elf_format("无效的ELF魔数"))
        
        # 解析EI_CLASS
        ei_class = self.data[self.EI_CLASS]
        if ei_class == 1:
            self.is_64bit = False
        elif ei_class == 2:
            self.is_64bit = True
        else:
            raise ValueError(ErrorMessages.invalid_elf_format(f"未知的ELF类: {ei_class}"))
        
        # 解析EI_DATA
        ei_data = self.data[self.EI_DATA]
        if ei_data == 1:
            self.little_endian = True
        elif ei_data == 2:
            self.little_endian = False
        else:
            raise ValueError(ErrorMessages.invalid_elf_format(f"未知的字节序: {ei_data}"))
    
    def _unpack(self, fmt: str, offset: int) -> Tuple:
        """根据字节序解包数据"""
        if self.little_endian:
            fmt = '<' + fmt
        else:
            fmt = '>' + fmt
        return struct.unpack_from(fmt, self.data, offset)
    
    def parse(self, nx_default_assume_enabled: bool = True) -> Dict:
        """
        解析ELF文件并返回安全选项检测结果
        
        参数:
            nx_default_assume_enabled: 当没有PT_GNU_STACK段时，
                                       是否默认假设NX已启用
                                       True: 假设启用（默认）
                                       False: 假设禁用
                                       None: 不假设，标记为不确定
        """
        results = {
            "file_type": "ELF",
            "architecture": "64-bit" if self.is_64bit else "32-bit",
            "security_options": {}
        }
        
        # 检测PIE
        results["security_options"]["PIE"] = self._check_pie()
        
        # 检测Stack Canary
        results["security_options"]["Stack Canary"] = self._check_stack_canary()
        
        # 检测NX（传递默认假设参数）
        results["security_options"]["NX"] = self._check_nx(nx_default_assume_enabled)
        
        # 检测RELRO
        relro_result = self._check_relro()
        results["security_options"]["RELRO"] = relro_result
        
        return results
    
    def _check_pie(self) -> Dict:
        """
        检测是否启用了PIE
        改进：区分可执行文件与共享库，识别静态链接的PIE
        
        PIE判断逻辑：
        1. 如果有DF_1_PIE标志 → 明确是PIE可执行文件
        2. 如果e_type是ET_DYN且有PT_INTERP段 → 是动态链接的PIE可执行文件
           (PT_INTERP表示需要动态链接器，是可执行文件的特征)
        3. 如果e_type是ET_DYN但没有PT_INTERP：
           - 检查是否有程序入口点(e_entry != 0)和PT_LOAD段
           - 如果有入口点且无DT_SONAME → 可能是静态链接的PIE
           - 如果有DT_SONAME或无入口点 → 是共享库(.so)
        4. 如果e_type是ET_EXEC → 固定位置可执行文件，不是PIE
        
        静态链接PIE(Static PIE)的特点：
        - e_type = ET_DYN（位置无关）
        - 无PT_INTERP段（静态链接，不需要动态链接器）
        - 可能无PT_DYNAMIC段或DT_SONAME
        - 有程序入口点(e_entry != 0)
        - 有PT_LOAD段
        """
        # 解析ELF头部
        e_type_offset = 16
        e_type = self._unpack('H', e_type_offset)[0]
        
        # 获取e_entry（程序入口点）
        e_entry_offset = 24 if self.is_64bit else 20
        if self.is_64bit:
            e_entry = self._unpack('Q', e_entry_offset)[0]
        else:
            e_entry = self._unpack('I', e_entry_offset)[0]
        
        # 检查程序头
        has_dynamic = False
        has_interp = False
        has_load = False  # 是否有PT_LOAD段
        has_pie_flag = False
        has_soname = False  # 共享库通常有SONAME
        
        # 解析程序头
        e_phoff_offset = 40 if self.is_64bit else 28
        e_phnum_offset = 56 if self.is_64bit else 44
        
        if self.is_64bit:
            e_phoff = self._unpack('Q', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        else:
            e_phoff = self._unpack('I', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        
        ph_entry_size = 56 if self.is_64bit else 32
        
        # 检查程序头
        for i in range(e_phnum):
            ph_offset = e_phoff + i * ph_entry_size
            if self.is_64bit:
                p_type = self._unpack('I', ph_offset)[0]
            else:
                p_type = self._unpack('I', ph_offset)[0]
            
            if p_type == self.PT_INTERP:
                has_interp = True
            elif p_type == self.PT_LOAD:
                has_load = True
            elif p_type == self.PT_DYNAMIC:
                has_dynamic = True
                # 检查动态段中的DT_FLAGS_1标志和DT_SONAME
                if self.is_64bit:
                    p_offset = self._unpack('Q', ph_offset + 8)[0]
                    p_filesz = self._unpack('Q', ph_offset + 32)[0]
                else:
                    p_offset = self._unpack('I', ph_offset + 4)[0]
                    p_filesz = self._unpack('I', ph_offset + 16)[0]
                
                # 遍历动态段
                dyn_entry_size = 16 if self.is_64bit else 8
                num_entries = p_filesz // dyn_entry_size
                
                for j in range(num_entries):
                    dyn_offset = p_offset + j * dyn_entry_size
                    if self.is_64bit:
                        d_tag = self._unpack('Q', dyn_offset)[0]
                        d_val = self._unpack('Q', dyn_offset + 8)[0]
                    else:
                        d_tag = self._unpack('I', dyn_offset)[0]
                        d_val = self._unpack('I', dyn_offset + 4)[0]
                    
                    if d_tag == self.DT_NULL:
                        break
                    
                    if d_tag == self.DT_FLAGS_1:
                        if d_val & self.DF_1_PIE:
                            has_pie_flag = True
                    elif d_tag == self.DT_SONAME:
                        has_soname = True
        
        # PIE判断逻辑 - 改进版（支持静态链接PIE）
        is_pie = False
        is_shared_library = False
        is_static_pie = False
        details = ""
        
        if e_type == self.ET_DYN:
            # ET_DYN类型：可能是PIE可执行文件，也可能是共享库
            
            if has_pie_flag:
                # 明确的PIE标志
                is_pie = True
                if has_interp:
                    details = "包含DF_1_PIE标志，明确为动态链接的PIE可执行文件"
                else:
                    is_static_pie = True
                    details = "包含DF_1_PIE标志，明确为静态链接的PIE可执行文件(Static PIE)"
            elif has_interp:
                # 有PT_INTERP段表示需要动态链接器，是可执行文件
                
                if has_soname:
                    # 有SONAME且有PT_INTERP？这很奇怪
                    # 通常共享库没有PT_INTERP，但某些特殊情况下可能有
                    is_shared_library = True
                    is_pie = False
                    details = "检测到SONAME，判断为共享库，不是PIE可执行文件"
                else:
                    # 没有SONAME但有PT_INTERP和PT_DYNAMIC → 动态链接的PIE可执行文件
                    is_pie = True
                    details = "ET_DYN类型，包含PT_INTERP段，判断为动态链接的PIE可执行文件"
            else:
                # 没有PT_INTERP段
                # 可能是静态链接的PIE，也可能是共享库
                
                # 静态链接PIE的特征：
                # 1. 有程序入口点(e_entry != 0)
                # 2. 没有DT_SONAME
                # 3. 有PT_LOAD段
                
                if e_entry != 0 and not has_soname and has_load:
                    # 可能是静态链接的PIE
                    is_pie = True
                    is_static_pie = True
                    details = (
                        "ET_DYN类型，无PT_INTERP段，但有程序入口点(0x{:x})且无SONAME，"
                        "判断为静态链接的PIE可执行文件(Static PIE)。"
                        "注意：Static PIE在某些系统上可能不被完整支持。"
                    ).format(e_entry)
                else:
                    # 共享库
                    is_shared_library = True
                    is_pie = False
                    if has_soname:
                        details = "ET_DYN类型，无PT_INTERP段，包含SONAME，判断为共享库"
                    elif e_entry == 0:
                        details = "ET_DYN类型，无PT_INTERP段，无程序入口点，判断为共享库"
                    else:
                        details = "ET_DYN类型，无PT_INTERP段，判断为共享库"
                    
        elif e_type == self.ET_EXEC:
            # 固定位置可执行文件
            is_pie = False
            details = "ET_EXEC类型（固定位置可执行文件），不是PIE"
        else:
            # 其他类型
            is_pie = False
            details = f"文件类型为{hex(e_type)}，无法判断PIE状态"
        
        return {
            "enabled": is_pie,
            "is_shared_library": is_shared_library,
            "is_static_pie": is_static_pie,
            "details": details,
            "description": SecurityOption.PIE.value
        }
    
    def _check_stack_canary(self) -> Dict:
        """
        检测是否启用了Stack Canary
        改进：兼容符号剥离后的二进制，找不到符号时明确提示
        
        检测方法：
        1. 检查符号表（.symtab）中的__stack_chk_guard和__stack_chk_fail
        2. 检查动态符号表（.dynsym）中的相关符号
        3. 检查重定位表中的相关重定位项（适用于符号剥离的情况）
        4. 搜索动态字符串表中的相关字符串
        
        提示改进：
        - 如果没有找到.symtab，明确提示可能被strip了
        - 如果找到.dynsym但没有找到栈保护符号，可能真的没有启用
        """
        has_stack_chk_guard = False
        has_stack_chk_fail = False
        detection_methods = []
        
        # 记录符号表的情况
        has_symtab = False  # 是否有.symtab符号表
        has_dynsym = False  # 是否有.dynsym动态符号表
        symtab_stripped = False  # 符号表是否被strip
        
        try:
            # 方法1: 解析符号表和动态符号表
            # 解析section头
            e_shoff_offset = 40 if self.is_64bit else 32
            e_shnum_offset = 60 if self.is_64bit else 48
            e_shstrndx_offset = 62 if self.is_64bit else 50
            
            if self.is_64bit:
                e_shoff = self._unpack('Q', e_shoff_offset)[0]
                e_shnum = self._unpack('H', e_shnum_offset)[0]
                e_shstrndx = self._unpack('H', e_shstrndx_offset)[0]
            else:
                e_shoff = self._unpack('I', e_shoff_offset)[0]
                e_shnum = self._unpack('H', e_shnum_offset)[0]
                e_shstrndx = self._unpack('H', e_shstrndx_offset)[0]
            
            sh_entry_size = 64 if self.is_64bit else 40
            
            # 存储找到的section信息
            sections = []
            strtab_section = None
            
            # 首先收集所有section信息
            for i in range(e_shnum):
                sh_offset = e_shoff + i * sh_entry_size
                if self.is_64bit:
                    sh_name_idx = self._unpack('I', sh_offset)[0]
                    sh_type = self._unpack('I', sh_offset + 4)[0]
                    sh_addr = self._unpack('Q', sh_offset + 16)[0]
                    sh_offset_val = self._unpack('Q', sh_offset + 24)[0]
                    sh_size = self._unpack('Q', sh_offset + 32)[0]
                    sh_link = self._unpack('I', sh_offset + 20)[0]
                    sh_entsize = self._unpack('Q', sh_offset + 56)[0]
                else:
                    sh_name_idx = self._unpack('I', sh_offset)[0]
                    sh_type = self._unpack('I', sh_offset + 4)[0]
                    sh_addr = self._unpack('I', sh_offset + 12)[0]
                    sh_offset_val = self._unpack('I', sh_offset + 16)[0]
                    sh_size = self._unpack('I', sh_offset + 20)[0]
                    sh_link = self._unpack('I', sh_offset + 28)[0]
                    sh_entsize = self._unpack('I', sh_offset + 36)[0]
                
                sections.append({
                    'index': i,
                    'name_idx': sh_name_idx,
                    'type': sh_type,
                    'addr': sh_addr,
                    'offset': sh_offset_val,
                    'size': sh_size,
                    'link': sh_link,
                    'entsize': sh_entsize
                })
            
            # 获取字符串表
            if e_shstrndx < len(sections):
                strtab_section = sections[e_shstrndx]
            
            # 解析section名称并查找相关section
            symtab_sections = []  # .symtab类型的section
            dynsym_sections = []  # .dynsym类型的section
            rel_sections = []     # 重定位section
            rela_sections = []    # 带加加数的重定位section
            
            for sec in sections:
                # 按类型分类
                if sec['type'] == 2:  # SHT_SYMTAB
                    symtab_sections.append(sec)
                    if sec['size'] > 0 and sec['entsize'] > 0:
                        has_symtab = True
                elif sec['type'] == 11:  # SHT_DYNSYM
                    dynsym_sections.append(sec)
                    if sec['size'] > 0 and sec['entsize'] > 0:
                        has_dynsym = True
                elif sec['type'] == 9:  # SHT_REL
                    rel_sections.append(sec)
                elif sec['type'] == 4:  # SHT_RELA
                    rela_sections.append(sec)
            
            # 判断符号表是否被strip
            # 如果有.dynsym但没有.symtab，说明.symtab被strip了
            # 如果连.dynsym都没有，可能是静态链接或完全strip
            if has_dynsym and not has_symtab:
                symtab_stripped = True
            
            # 方法2a: 检查符号表（.symtab）
            for sec in symtab_sections:
                if sec['entsize'] == 0 or sec['size'] == 0:
                    continue
                
                num_symbols = sec['size'] // sec['entsize']
                strtab_idx = sec['link']
                
                if strtab_idx < len(sections):
                    strtab_sec = sections[strtab_idx]
                    
                    for j in range(num_symbols):
                        sym_offset = sec['offset'] + j * sec['entsize']
                        
                        if self.is_64bit:
                            st_name = self._unpack('I', sym_offset)[0]
                        else:
                            st_name = self._unpack('I', sym_offset)[0]
                        
                        if st_name == 0:
                            continue
                        
                        # 读取符号名称
                        name_start = strtab_sec['offset'] + st_name
                        name_end = name_start
                        while name_end < len(self.data) and self.data[name_end] != 0:
                            name_end += 1
                        
                        if name_end > name_start:
                            symbol_name = self.data[name_start:name_end].decode('utf-8', errors='ignore')
                            if '__stack_chk_guard' in symbol_name:
                                has_stack_chk_guard = True
                                if '符号表' not in detection_methods:
                                    detection_methods.append('符号表(.symtab)')
                            if '__stack_chk_fail' in symbol_name:
                                has_stack_chk_fail = True
                                if '符号表' not in detection_methods:
                                    detection_methods.append('符号表(.symtab)')
            
            # 方法2b: 检查动态符号表（.dynsym）
            # 这个表在符号剥离后通常仍然保留
            for sec in dynsym_sections:
                if sec['entsize'] == 0 or sec['size'] == 0:
                    continue
                
                num_symbols = sec['size'] // sec['entsize']
                strtab_idx = sec['link']
                
                if strtab_idx < len(sections):
                    strtab_sec = sections[strtab_idx]
                    
                    for j in range(num_symbols):
                        sym_offset = sec['offset'] + j * sec['entsize']
                        
                        if self.is_64bit:
                            st_name = self._unpack('I', sym_offset)[0]
                        else:
                            st_name = self._unpack('I', sym_offset)[0]
                        
                        if st_name == 0:
                            continue
                        
                        # 读取符号名称
                        name_start = strtab_sec['offset'] + st_name
                        name_end = name_start
                        while name_end < len(self.data) and self.data[name_end] != 0:
                            name_end += 1
                        
                        if name_end > name_start:
                            symbol_name = self.data[name_start:name_end].decode('utf-8', errors='ignore')
                            if '__stack_chk_guard' in symbol_name:
                                has_stack_chk_guard = True
                                if '动态符号表' not in detection_methods:
                                    detection_methods.append('动态符号表(.dynsym)')
                            if '__stack_chk_fail' in symbol_name:
                                has_stack_chk_fail = True
                                if '动态符号表' not in detection_methods:
                                    detection_methods.append('动态符号表(.dynsym)')
            
            # 方法3: 检查重定位表（适用于符号剥离的情况）
            # 即使符号被剥离，重定位表中可能仍然有相关信息
            all_rel_sections = rel_sections + rela_sections
            
            for sec in all_rel_sections:
                if sec['entsize'] == 0 or sec['size'] == 0:
                    continue
                
                # 重定位表的link字段指向符号表
                symtab_idx = sec['link']
                
                if symtab_idx < len(sections):
                    symtab_sec = sections[symtab_idx]
                    strtab_idx = symtab_sec['link']
                    
                    if strtab_idx < len(sections):
                        strtab_sec = sections[strtab_idx]
                        
                        num_relocs = sec['size'] // sec['entsize']
                        
                        for j in range(num_relocs):
                            rel_offset = sec['offset'] + j * sec['entsize']
                            
                            if self.is_64bit:
                                if sec['type'] == 4:  # SHT_RELA
                                    r_info = self._unpack('Q', rel_offset + 8)[0]
                                else:  # SHT_REL
                                    r_info = self._unpack('Q', rel_offset + 8)[0]
                                
                                # 提取符号索引和重定位类型
                                r_sym = r_info >> 32
                                r_type = r_info & 0xFFFFFFFF
                            else:
                                if sec['type'] == 4:  # SHT_RELA
                                    r_info = self._unpack('I', rel_offset + 4)[0]
                                else:  # SHT_REL
                                    r_info = self._unpack('I', rel_offset + 4)[0]
                                
                                # 提取符号索引和重定位类型
                                r_sym = r_info >> 8
                                r_type = r_info & 0xFF
                            
                            # 检查是否是GLOB_DAT或JUMP_SLOT类型的重定位
                            # 这些类型通常用于函数调用和全局变量
                            is_relevant_type = False
                            
                            if self.is_64bit:
                                if r_type in (self.R_X86_64_GLOB_DAT, self.R_X86_64_JUMP_SLOT):
                                    is_relevant_type = True
                            else:
                                if r_type in (self.R_386_GLOB_DAT, self.R_386_JUMP_SLOT):
                                    is_relevant_type = True
                            
                            if is_relevant_type and r_sym > 0:
                                # 读取符号名称
                                if symtab_sec['entsize'] > 0:
                                    sym_offset = symtab_sec['offset'] + r_sym * symtab_sec['entsize']
                                    
                                    if sym_offset + 4 < len(self.data):
                                        if self.is_64bit:
                                            st_name = self._unpack('I', sym_offset)[0]
                                        else:
                                            st_name = self._unpack('I', sym_offset)[0]
                                        
                                        if st_name > 0:
                                            name_start = strtab_sec['offset'] + st_name
                                            name_end = name_start
                                            while name_end < len(self.data) and self.data[name_end] != 0:
                                                name_end += 1
                                            
                                            if name_end > name_start:
                                                symbol_name = self.data[name_start:name_end].decode('utf-8', errors='ignore')
                                                if '__stack_chk_guard' in symbol_name:
                                                    has_stack_chk_guard = True
                                                    if '重定位表' not in detection_methods:
                                                        detection_methods.append('重定位表')
                                                if '__stack_chk_fail' in symbol_name:
                                                    has_stack_chk_fail = True
                                                    if '重定位表' not in detection_methods:
                                                        detection_methods.append('重定位表')
            
            # 方法4: 搜索动态字符串表
            # 检查程序头中的动态段，查找相关的字符串
            e_phoff_offset = 40 if self.is_64bit else 28
            e_phnum_offset = 56 if self.is_64bit else 44
            
            if self.is_64bit:
                e_phoff = self._unpack('Q', e_phoff_offset)[0]
                e_phnum = self._unpack('H', e_phnum_offset)[0]
            else:
                e_phoff = self._unpack('I', e_phoff_offset)[0]
                e_phnum = self._unpack('H', e_phnum_offset)[0]
            
            ph_entry_size = 56 if self.is_64bit else 32
            
            for i in range(e_phnum):
                ph_offset = e_phoff + i * ph_entry_size
                if self.is_64bit:
                    p_type = self._unpack('I', ph_offset)[0]
                else:
                    p_type = self._unpack('I', ph_offset)[0]
                
                if p_type == self.PT_DYNAMIC:
                    if self.is_64bit:
                        p_offset = self._unpack('Q', ph_offset + 8)[0]
                        p_filesz = self._unpack('Q', ph_offset + 32)[0]
                    else:
                        p_offset = self._unpack('I', ph_offset + 4)[0]
                        p_filesz = self._unpack('I', ph_offset + 16)[0]
                    
                    # 查找DT_STRTAB和DT_STRSZ
                    dyn_entry_size = 16 if self.is_64bit else 8
                    num_entries = p_filesz // dyn_entry_size
                    
                    strtab_addr = 0
                    strtab_size = 0
                    
                    for j in range(num_entries):
                        dyn_offset = p_offset + j * dyn_entry_size
                        if self.is_64bit:
                            d_tag = self._unpack('Q', dyn_offset)[0]
                            d_val = self._unpack('Q', dyn_offset + 8)[0]
                        else:
                            d_tag = self._unpack('I', dyn_offset)[0]
                            d_val = self._unpack('I', dyn_offset + 4)[0]
                        
                        if d_tag == self.DT_NULL:
                            break
                        
                        if d_tag == self.DT_STRTAB:
                            strtab_addr = d_val
                        elif d_tag == self.DT_STRSZ:
                            strtab_size = d_val
                    
                    # 如果找到了字符串表，搜索其中的栈保护符号
                    if strtab_addr > 0 and strtab_size > 0:
                        # 查找包含该地址的LOAD段
                        strtab_offset = -1
                        
                        # 重新遍历程序头查找LOAD段
                        for k in range(e_phnum):
                            ph_offset_k = e_phoff + k * ph_entry_size
                            if self.is_64bit:
                                p_type_k = self._unpack('I', ph_offset_k)[0]
                                p_vaddr_k = self._unpack('Q', ph_offset_k + 16)[0]
                                p_offset_k = self._unpack('Q', ph_offset_k + 8)[0]
                                p_memsz_k = self._unpack('Q', ph_offset_k + 40)[0]
                            else:
                                p_type_k = self._unpack('I', ph_offset_k)[0]
                                p_vaddr_k = self._unpack('I', ph_offset_k + 8)[0]
                                p_offset_k = self._unpack('I', ph_offset_k + 4)[0]
                                p_memsz_k = self._unpack('I', ph_offset_k + 20)[0]
                            
                            if p_type_k == self.PT_LOAD:
                                if p_vaddr_k <= strtab_addr < p_vaddr_k + p_memsz_k:
                                    strtab_offset = p_offset_k + (strtab_addr - p_vaddr_k)
                                    break
                        
                        if strtab_offset >= 0 and strtab_offset + strtab_size <= len(self.data):
                            strtab_data = self.data[strtab_offset:strtab_offset + strtab_size]
                            
                            if b'__stack_chk_guard' in strtab_data:
                                has_stack_chk_guard = True
                                if '动态字符串表' not in detection_methods:
                                    detection_methods.append('动态字符串表(.dynstr)')
                            if b'__stack_chk_fail' in strtab_data:
                                has_stack_chk_fail = True
                                if '动态字符串表' not in detection_methods:
                                    detection_methods.append('动态字符串表(.dynstr)')
        
        except Exception:
            # 解析失败时，记录错误但不影响其他检测
            pass
        
        # 汇总检测结果
        is_enabled = has_stack_chk_guard or has_stack_chk_fail
        details = []
        warning_messages = []
        
        if has_stack_chk_guard:
            details.append("找到__stack_chk_guard符号")
        if has_stack_chk_fail:
            details.append("找到__stack_chk_fail符号")
        
        if detection_methods:
            details.append(f"检测方法: {', '.join(detection_methods)}")
        
        # 如果没有找到栈保护符号，给出详细提示
        if not details:
            # 分析符号表情况，给出更精确的提示
            if has_dynsym:
                # 有动态符号表，但没有找到栈保护符号
                # 这通常意味着真的没有启用栈保护
                if symtab_stripped:
                    # .symtab被strip了，但.dynsym还在
                    warning_messages.append(
                        "⚠️ 检测到.symtab符号表已被strip，但.dynsym动态符号表仍然存在。"
                    )
                    warning_messages.append(
                        "在.dynsym中未找到__stack_chk_guard或__stack_chk_fail符号，"
                        "大概率未启用栈保护。"
                    )
                else:
                    # 两个符号表都在，但都没有找到
                    warning_messages.append(
                        "在符号表(.symtab)和动态符号表(.dynsym)中都未找到"
                        "__stack_chk_guard或__stack_chk_fail符号，"
                        "判断为未启用栈保护。"
                    )
            elif has_symtab:
                # 只有.symtab，但没有.dynsym
                # 可能是静态链接的程序
                warning_messages.append(
                    "检测到.symtab符号表，但未找到.dynsym动态符号表"
                    "（可能是静态链接程序）。"
                )
                warning_messages.append(
                    "在.symtab中未找到__stack_chk_guard或__stack_chk_fail符号，"
                    "判断为未启用栈保护。"
                )
            else:
                # 连.symtab和.dynsym都没有
                # 可能是完全strip的程序，或者静态链接
                warning_messages.append(
                    "⚠️ 检测到文件可能被完全strip："
                    "未找到.symtab符号表和.dynsym动态符号表。"
                )
                warning_messages.append(
                    "无法通过符号表检测栈保护状态。"
                    "建议：检查重定位表或动态字符串表，"
                    "或者使用未strip的二进制文件进行检测。"
                )
                warning_messages.append(
                    "⚠️ 注意：由于符号表缺失，检测结果可能不准确。"
                )
            
            details = warning_messages if warning_messages else ["未找到栈保护相关符号"]
        
        return {
            "enabled": is_enabled,
            "detection_methods": detection_methods,
            "has_symtab": has_symtab,
            "has_dynsym": has_dynsym,
            "symtab_stripped": symtab_stripped,
            "details": " ".join(details),
            "description": SecurityOption.STACK_CANARY.value
        }
    
    def _check_nx(self, nx_default_assume_enabled: bool = True) -> Dict:
        """
        检测是否启用了NX（不可执行栈）
        改进：在缺少PT_GNU_STACK时给出默认结论，支持用户配置默认假设
        
        NX判断逻辑：
        1. 如果有PT_GNU_STACK段：
           - 如果没有PF_X标志 → NX已启用
           - 如果有PF_X标志 → NX未启用
        2. 如果没有PT_GNU_STACK段：
           - 现代Linux系统（内核2.6.8+）默认启用NX
           - 但需要明确说明这是默认假设
           - 用户可以通过参数配置默认假设的行为
        
        参数:
            nx_default_assume_enabled: 当没有PT_GNU_STACK段时，
                                       是否默认假设NX已启用
                                       True: 假设启用（默认）
                                       False: 假设禁用
                                       None: 不假设，标记为不确定
        """
        # 检查PT_GNU_STACK段的权限
        has_gnu_stack = False
        is_executable = False
        
        # 解析程序头
        e_phoff_offset = 40 if self.is_64bit else 28
        e_phnum_offset = 56 if self.is_64bit else 44
        
        if self.is_64bit:
            e_phoff = self._unpack('Q', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        else:
            e_phoff = self._unpack('I', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        
        ph_entry_size = 56 if self.is_64bit else 32
        
        for i in range(e_phnum):
            ph_offset = e_phoff + i * ph_entry_size
            if self.is_64bit:
                p_type = self._unpack('I', ph_offset)[0]
                p_flags = self._unpack('I', ph_offset + 4)[0]
            else:
                p_type = self._unpack('I', ph_offset)[0]
                p_flags = self._unpack('I', ph_offset + 24)[0]
            
            if p_type == self.PT_GNU_STACK:
                has_gnu_stack = True
                # 检查是否有执行权限
                if p_flags & self.PF_X:
                    is_executable = True
                break
        
        # NX判断逻辑 - 改进版
        is_nx_enabled = False
        details = ""
        is_default_assumption = False
        is_uncertain = False
        
        if has_gnu_stack:
            if is_executable:
                details = "栈段具有执行权限（PF_X），NX未启用"
            else:
                is_nx_enabled = True
                details = "栈段无执行权限，NX已启用（通过PT_GNU_STACK段确认）"
        else:
            # 没有PT_GNU_STACK段
            # 根据用户配置处理
            
            if nx_default_assume_enabled is None:
                # 用户选择不假设，标记为不确定
                is_nx_enabled = False
                is_uncertain = True
                is_default_assumption = False
                details = (
                    "未找到PT_GNU_STACK段，无法确定NX状态。"
                    "现代Linux系统（内核2.6.8+）通常默认启用NX保护，"
                    "但老系统或特殊配置可能未启用。"
                    "建议：使用--nx-default-enabled或--nx-default-disabled选项指定默认假设。"
                )
            elif nx_default_assume_enabled:
                # 默认假设启用
                is_nx_enabled = True
                is_default_assumption = True
                details = (
                    "未找到PT_GNU_STACK段。"
                    "根据常见行为，现代Linux系统（内核2.6.8+）默认启用NX保护。"
                    "⚠️ 注意：这是基于常见行为的默认假设，不是确切检测结果。"
                    "如需确切判断，需要在编译时明确指定-Wl,-z,noexecstack或-Wl,-z,execstack。"
                    "如需修改默认假设行为，请使用--nx-default-enabled或--nx-default-disabled选项。"
                )
            else:
                # 默认假设禁用
                is_nx_enabled = False
                is_default_assumption = True
                details = (
                    "未找到PT_GNU_STACK段。"
                    "根据指定的默认假设，NX保护未启用。"
                    "⚠️ 注意：这是基于指定的默认假设，不是确切检测结果。"
                    "现代Linux系统通常默认启用NX保护。"
                )
        
        return {
            "enabled": is_nx_enabled,
            "is_default_assumption": is_default_assumption,
            "is_uncertain": is_uncertain,
            "details": details,
            "description": SecurityOption.NX.value
        }
    
    def _check_relro(self) -> Dict:
        """检测RELRO类型"""
        has_gnu_relro = False
        has_bind_now = False
        has_df_1_now = False
        
        # 解析程序头
        e_phoff_offset = 40 if self.is_64bit else 28
        e_phnum_offset = 56 if self.is_64bit else 44
        
        if self.is_64bit:
            e_phoff = self._unpack('Q', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        else:
            e_phoff = self._unpack('I', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        
        ph_entry_size = 56 if self.is_64bit else 32
        
        # 检查PT_GNU_RELRO段
        for i in range(e_phnum):
            ph_offset = e_phoff + i * ph_entry_size
            if self.is_64bit:
                p_type = self._unpack('I', ph_offset)[0]
            else:
                p_type = self._unpack('I', ph_offset)[0]
            
            if p_type == self.PT_GNU_RELRO:
                has_gnu_relro = True
                break
        
        # 检查动态段中的DT_BIND_NOW和DT_FLAGS_1中的DF_1_NOW
        for i in range(e_phnum):
            ph_offset = e_phoff + i * ph_entry_size
            if self.is_64bit:
                p_type = self._unpack('I', ph_offset)[0]
            else:
                p_type = self._unpack('I', ph_offset)[0]
            
            if p_type == self.PT_DYNAMIC:
                if self.is_64bit:
                    p_offset = self._unpack('Q', ph_offset + 8)[0]
                    p_filesz = self._unpack('Q', ph_offset + 32)[0]
                else:
                    p_offset = self._unpack('I', ph_offset + 4)[0]
                    p_filesz = self._unpack('I', ph_offset + 16)[0]
                
                # 遍历动态段
                dyn_entry_size = 16 if self.is_64bit else 8
                num_entries = p_filesz // dyn_entry_size
                
                for j in range(num_entries):
                    dyn_offset = p_offset + j * dyn_entry_size
                    if self.is_64bit:
                        d_tag = self._unpack('Q', dyn_offset)[0]
                        d_val = self._unpack('Q', dyn_offset + 8)[0]
                    else:
                        d_tag = self._unpack('I', dyn_offset)[0]
                        d_val = self._unpack('I', dyn_offset + 4)[0]
                    
                    if d_tag == self.DT_NULL:
                        break
                    
                    if d_tag == self.DT_BIND_NOW:
                        has_bind_now = True
                    elif d_tag == self.DT_FLAGS_1:
                        if d_val & self.DF_1_NOW:
                            has_df_1_now = True
        
        # RELRO类型判断
        relro_type = RELROType.NONE
        details = ""
        
        if has_gnu_relro:
            if has_bind_now or has_df_1_now:
                relro_type = RELROType.FULL
                details = "启用了Full RELRO（包含PT_GNU_RELRO段和BIND_NOW标志）"
            else:
                relro_type = RELROType.PARTIAL
                details = "启用了Partial RELRO（包含PT_GNU_RELRO段但无BIND_NOW标志）"
        else:
            details = "未启用RELRO（无PT_GNU_RELRO段）"
        
        return {
            "enabled": relro_type != RELROType.NONE,
            "relro_type": relro_type.value,
            "details": details,
            "description": SecurityOption.RELRO.value
        }


class PEParser:
    """PE文件解析器 - 改进版本"""
    
    # PE常量
    IMAGE_DOS_SIGNATURE = 0x5A4D  # 'MZ'
    IMAGE_NT_SIGNATURE = 0x00004550  # 'PE\0\0'
    
    # DllCharacteristics标志
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
    IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
    IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
    
    # 数据目录索引
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10
    IMAGE_DIRECTORY_ENTRY_IMPORT = 1
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._read_file()
        self.is_64bit = False
        self._parse_pe_header()
    
    def _read_file(self) -> bytes:
        """读取文件内容"""
        try:
            with open(self.file_path, 'rb') as f:
                return f.read()
        except FileNotFoundError:
            raise ValueError(ErrorMessages.file_not_found(self.file_path))
        except PermissionError:
            raise ValueError(ErrorMessages.permission_denied(self.file_path))
    
    def _parse_pe_header(self):
        """解析PE头部"""
        # 检查最小文件大小
        if len(self.data) < 64:
            raise ValueError(ErrorMessages.file_too_small(self.file_path, 64))
        
        # 检查DOS签名
        dos_signature = struct.unpack('<H', self.data[0:2])[0]
        if dos_signature != self.IMAGE_DOS_SIGNATURE:
            raise ValueError(ErrorMessages.invalid_pe_format("无效的DOS签名"))
        
        # 获取PE签名偏移
        e_lfanew = struct.unpack('<I', self.data[60:64])[0]
        
        # 检查PE签名
        if e_lfanew + 4 > len(self.data):
            raise ValueError(ErrorMessages.invalid_pe_format("无效的PE偏移"))
        
        pe_signature = struct.unpack('<I', self.data[e_lfanew:e_lfanew+4])[0]
        if pe_signature != self.IMAGE_NT_SIGNATURE:
            raise ValueError(ErrorMessages.invalid_pe_format("无效的PE签名"))
        
        # 解析PE文件头
        file_header_offset = e_lfanew + 4
        machine = struct.unpack('<H', self.data[file_header_offset:file_header_offset+2])[0]
        
        # 检查是否为64位
        if machine == 0x8664:  # IMAGE_FILE_MACHINE_AMD64
            self.is_64bit = True
        elif machine == 0x14c:  # IMAGE_FILE_MACHINE_I386
            self.is_64bit = False
        else:
            # 其他架构，默认按32位处理
            self.is_64bit = False
    
    def _rva_to_offset(self, rva: int) -> int:
        """
        将RVA（相对虚拟地址）转换为文件偏移
        改进：正确解析节表
        """
        # 获取NT头偏移
        e_lfanew = struct.unpack('<I', self.data[60:64])[0]
        
        # 获取文件头大小
        file_header_offset = e_lfanew + 4
        size_of_optional_header = struct.unpack('<H', self.data[file_header_offset + 16:file_header_offset + 18])[0]
        
        # 计算节表偏移
        sections_offset = e_lfanew + 24 + size_of_optional_header
        
        # 获取节数量
        number_of_sections = struct.unpack('<H', self.data[file_header_offset + 2:file_header_offset + 4])[0]
        
        # 遍历节表
        for i in range(number_of_sections):
            section_offset = sections_offset + i * 40  # 每个节表项40字节
            
            if section_offset + 40 > len(self.data):
                break
            
            # 解析节表项
            virtual_size = struct.unpack('<I', self.data[section_offset + 8:section_offset + 12])[0]
            virtual_address = struct.unpack('<I', self.data[section_offset + 12:section_offset + 16])[0]
            size_of_raw_data = struct.unpack('<I', self.data[section_offset + 16:section_offset + 20])[0]
            pointer_to_raw_data = struct.unpack('<I', self.data[section_offset + 20:section_offset + 24])[0]
            
            # 检查RVA是否在这个节的范围内
            if virtual_address <= rva < virtual_address + max(virtual_size, size_of_raw_data):
                # 计算文件偏移
                file_offset = pointer_to_raw_data + (rva - virtual_address)
                return file_offset
        
        # 如果没有找到匹配的节，返回原始RVA
        return rva
    
    def parse(self) -> Dict:
        """解析PE文件并返回安全选项检测结果"""
        results = {
            "file_type": "PE",
            "architecture": "64-bit" if self.is_64bit else "32-bit",
            "security_options": {}
        }
        
        # 检测ASLR/Dynamic Base
        results["security_options"]["ASLR"] = self._check_aslr()
        
        # 检测DEP/NX
        results["security_options"]["DEP/NX"] = self._check_dep_nx()
        
        # 检测SafeSEH
        results["security_options"]["SafeSEH"] = self._check_safeseh()
        
        # 检测CFG
        results["security_options"]["CFG"] = self._check_cfg()
        
        # 检测Stack Canary (通过导入表)
        results["security_options"]["Stack Canary"] = self._check_stack_canary()
        
        return results
    
    def _get_optional_header_offset(self) -> int:
        """获取可选头部偏移"""
        e_lfanew = struct.unpack('<I', self.data[60:64])[0]
        return e_lfanew + 24  # PE签名(4) + 文件头(20)
    
    def _check_aslr(self) -> Dict:
        """检测是否启用了ASLR（Dynamic Base）"""
        optional_header_offset = self._get_optional_header_offset()
        
        # 检查可选头部的Magic
        magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
        
        # PE32: 0x10b, PE32+: 0x20b
        if magic == 0x20b:
            self.is_64bit = True
            dll_characteristics_offset = optional_header_offset + 70
        else:
            self.is_64bit = False
            dll_characteristics_offset = optional_header_offset + 66
        
        # 读取DllCharacteristics
        dll_characteristics = struct.unpack('<H', self.data[dll_characteristics_offset:dll_characteristics_offset+2])[0]
        
        has_dynamic_base = bool(dll_characteristics & self.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
        
        details = "包含IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE标志" if has_dynamic_base else "未包含IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE标志"
        
        return {
            "enabled": has_dynamic_base,
            "details": details,
            "description": SecurityOption.ASLR.value
        }
    
    def _check_dep_nx(self) -> Dict:
        """检测是否启用了DEP/NX"""
        optional_header_offset = self._get_optional_header_offset()
        
        # 检查可选头部的Magic
        magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
        
        if magic == 0x20b:
            dll_characteristics_offset = optional_header_offset + 70
        else:
            dll_characteristics_offset = optional_header_offset + 66
        
        # 读取DllCharacteristics
        dll_characteristics = struct.unpack('<H', self.data[dll_characteristics_offset:dll_characteristics_offset+2])[0]
        
        has_nx_compat = bool(dll_characteristics & self.IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
        
        details = "包含IMAGE_DLLCHARACTERISTICS_NX_COMPAT标志" if has_nx_compat else "未包含IMAGE_DLLCHARACTERISTICS_NX_COMPAT标志"
        
        return {
            "enabled": has_nx_compat,
            "details": details,
            "description": SecurityOption.NX.value
        }
    
    def _check_safeseh(self) -> Dict:
        """
        检测是否启用了SafeSEH
        改进：正确解析LOAD_CONFIG目录，增加更多偏移试探，动态解析结构
        
        SafeSEH检测逻辑：
        1. SafeSEH仅适用于32位PE文件
        2. 检查是否有NO_SEH标志（如果有，表示禁用了SEH）
        3. 检查LOAD_CONFIG目录中的SEHandlerTable和SEHandlerCount
           - 如果SEHandlerTable不为0且SEHandlerCount > 0 → SafeSEH已启用
        
        LOAD_CONFIG结构版本历史：
        - Size = 40 (0x28): Windows 9x/NT 旧版本，可能无SafeSEH
        - Size = 64 (0x40): Windows 2000/XP，SEHandlerTable在偏移40
        - Size = 72 (0x48): Windows Vista，添加更多字段
        - Size = 96 (0x60): Windows 7/8，添加更多字段
        - Size = 104 (0x68): Windows 8.1，添加更多字段
        - Size = 128 (0x80): Windows 10，添加CFG相关字段
        """
        # SafeSEH仅适用于32位PE文件
        if self.is_64bit:
            return {
                "enabled": False,
                "details": "64位PE文件不使用SafeSEH（使用其他异常处理机制，如SEHOP）",
                "description": SecurityOption.SAFESEH.value
            }
        
        optional_header_offset = self._get_optional_header_offset()
        
        # 检查可选头部的Magic
        magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
        
        if magic == 0x20b:
            dll_characteristics_offset = optional_header_offset + 70
            data_directory_offset = optional_header_offset + 112
        else:
            dll_characteristics_offset = optional_header_offset + 66
            data_directory_offset = optional_header_offset + 96
        
        # 读取DllCharacteristics
        dll_characteristics = struct.unpack('<H', self.data[dll_characteristics_offset:dll_characteristics_offset+2])[0]
        
        # 检查是否有NO_SEH标志（如果有，表示禁用了SEH）
        has_no_seh = bool(dll_characteristics & self.IMAGE_DLLCHARACTERISTICS_NO_SEH)
        
        # 检查LOAD_CONFIG目录
        # LOAD_CONFIG是第11个条目（索引10）
        load_config_offset = data_directory_offset + 10 * 8
        load_config_rva = struct.unpack('<I', self.data[load_config_offset:load_config_offset+4])[0]
        load_config_size = struct.unpack('<I', self.data[load_config_offset+4:load_config_offset+8])[0]
        
        has_safeseh = False
        se_handler_table = 0
        se_handler_count = 0
        config_size_actual = 0
        detection_method = ""
        details = ""
        
        if load_config_rva != 0:
            # 将RVA转换为文件偏移
            load_config_file_offset = self._rva_to_offset(load_config_rva)
            
            # 检查LOAD_CONFIG结构
            try:
                # 首先读取Size字段
                if load_config_file_offset + 4 <= len(self.data):
                    config_size_actual = struct.unpack('<I', self.data[load_config_file_offset:load_config_file_offset+4])[0]
                    
                    # 根据Size字段推断可能的结构版本和SEHandlerTable偏移
                    # 标准偏移：
                    # - Windows 2000/XP: SEHandlerTable在偏移40，SEHandlerCount在偏移44
                    # - 更高版本的Windows保持这个偏移，但Size字段更大
                    
                    # 生成所有可能的偏移组合
                    # 按照优先级排序
                    possible_offsets = []
                    
                    # 根据Size字段推断最可能的偏移
                    if config_size_actual >= 64:  # 0x40 - Windows 2000/XP及以上
                        # 标准偏移
                        possible_offsets.append((40, 44, "标准偏移 (Windows 2000/XP+)"))
                    
                    # 添加更多可能的偏移，覆盖各种情况
                    # 某些编译器或工具可能使用不同的布局
                    possible_offsets.extend([
                        (36, 40, "偏移36/40 (某些旧版本)"),
                        (44, 48, "偏移44/48 (某些新版本)"),
                        (32, 36, "偏移32/36 (特殊情况)"),
                        (48, 52, "偏移48/52 (特殊情况)"),
                        (28, 32, "偏移28/32 (特殊情况)"),
                        (52, 56, "偏移52/56 (特殊情况)"),
                    ])
                    
                    # 尝试所有偏移组合
                    found = False
                    for table_offset, count_offset, method_name in possible_offsets:
                        if load_config_file_offset + count_offset + 4 <= len(self.data):
                            # 读取SEHandlerTable和SEHandlerCount
                            potential_table = struct.unpack('<I', self.data[load_config_file_offset + table_offset:load_config_file_offset + table_offset + 4])[0]
                            potential_count = struct.unpack('<I', self.data[load_config_file_offset + count_offset:load_config_file_offset + count_offset + 4])[0]
                            
                            # 验证合理性：
                            # 1. SEHandlerTable不为0
                            # 2. SEHandlerCount > 0
                            # 3. SEHandlerCount是合理值（小于1000000）
                            # 4. 可选：SEHandlerTable应该是一个有效的RVA（在某个节的范围内）
                            if potential_table != 0 and potential_count > 0 and potential_count < 1000000:
                                # 额外验证：SEHandlerTable是否是有效的RVA
                                # 尝试转换为文件偏移，如果失败则可能无效
                                try:
                                    table_file_offset = self._rva_to_offset(potential_table)
                                    # 检查偏移是否在文件范围内
                                    if table_file_offset < len(self.data):
                                        # 可能有效
                                        se_handler_table = potential_table
                                        se_handler_count = potential_count
                                        has_safeseh = True
                                        detection_method = method_name
                                        found = True
                                        break
                                except Exception:
                                    # 转换失败，跳过这个偏移
                                    continue
                    
                    # 如果标准偏移没有找到，尝试搜索特征模式
                    if not found and load_config_size > 0:
                        # 读取整个LOAD_CONFIG结构
                        end_offset = min(load_config_file_offset + load_config_size, len(self.data))
                        config_data = self.data[load_config_file_offset:end_offset]
                        
                        # 搜索非零的SEHandlerTable指针
                        # 使用更智能的搜索：
                        # 1. 搜索非零的4字节值（可能是指针）
                        # 2. 后面跟着一个合理的计数（>0且<1000000）
                        # 3. 指针值应该是一个合理的RVA
                        
                        # 从可能的偏移范围开始搜索
                        # SEHandlerTable通常在偏移32-64之间
                        start_search = max(0, 32 - 8)  # 从24开始
                        end_search = min(len(config_data) - 8, 64 + 8)  # 到72结束
                        
                        for i in range(start_search, end_search, 4):
                            if i + 8 <= len(config_data):
                                potential_table = struct.unpack('<I', config_data[i:i+4])[0]
                                potential_count = struct.unpack('<I', config_data[i+4:i+8])[0]
                                
                                # 验证合理性
                                if potential_table != 0 and potential_count > 0 and potential_count < 1000000:
                                    # 额外验证
                                    try:
                                        table_file_offset = self._rva_to_offset(potential_table)
                                        if table_file_offset < len(self.data):
                                            se_handler_table = potential_table
                                            se_handler_count = potential_count
                                            has_safeseh = True
                                            detection_method = f"搜索发现 (偏移{i})"
                                            found = True
                                            break
                                    except Exception:
                                        continue
                    
                    # 如果在LOAD_CONFIG范围内没有找到，尝试更广泛的搜索
                    if not found:
                        # 搜索整个LOAD_CONFIG数据块
                        for i in range(0, len(config_data) - 8, 4):
                            if i + 8 <= len(config_data):
                                potential_table = struct.unpack('<I', config_data[i:i+4])[0]
                                potential_count = struct.unpack('<I', config_data[i+4:i+8])[0]
                                
                                if potential_table != 0 and potential_count > 0 and potential_count < 1000000:
                                    try:
                                        table_file_offset = self._rva_to_offset(potential_table)
                                        if table_file_offset < len(self.data):
                                            se_handler_table = potential_table
                                            se_handler_count = potential_count
                                            has_safeseh = True
                                            detection_method = f"广泛搜索发现 (偏移{i})"
                                            break
                                    except Exception:
                                        continue
                                    
            except Exception:
                # 解析失败时忽略
                pass
        
        # 生成详细信息
        detail_parts = []
        
        if has_no_seh:
            detail_parts.append("包含IMAGE_DLLCHARACTERISTICS_NO_SEH标志，SEH已禁用")
        elif has_safeseh:
            detail_parts.append(f"SafeSEH已启用。")
            detail_parts.append(f"检测方法: {detection_method}")
            detail_parts.append(f"SEHandlerTable: 0x{se_handler_table:08X}")
            detail_parts.append(f"SEHandlerCount: {se_handler_count}")
            if config_size_actual > 0:
                detail_parts.append(f"LOAD_CONFIG Size: {config_size_actual} (0x{config_size_actual:X})")
        elif load_config_rva == 0:
            detail_parts.append("未找到LOAD_CONFIG目录，无法检测SafeSEH")
            detail_parts.append("⚠️ 注意：没有LOAD_CONFIG目录可能意味着：")
            detail_parts.append("   1. 该二进制文件未使用SafeSEH")
            detail_parts.append("   2. 该二进制文件是用不支持SafeSEH的编译器编译的")
            detail_parts.append("   3. 该二进制文件使用了其他异常处理保护机制（如SEHOP）")
        else:
            detail_parts.append("LOAD_CONFIG目录存在但未找到有效的SEHandlerTable和SEHandlerCount。")
            if config_size_actual > 0:
                detail_parts.append(f"LOAD_CONFIG Size: {config_size_actual} (0x{config_size_actual:X})")
            detail_parts.append("可能的原因：")
            detail_parts.append("   1. SafeSEH未启用")
            detail_parts.append("   2. SEHandlerTable为空（没有注册的SEH处理程序）")
            detail_parts.append("   3. 使用了其他保护机制（如/SAFESEH:NO）")
            detail_parts.append("   4. 结构布局与预期不同")
        
        details = " ".join(detail_parts)
        
        return {
            "enabled": has_safeseh and not has_no_seh,
            "se_handler_table": se_handler_table,
            "se_handler_count": se_handler_count,
            "config_size": config_size_actual,
            "detection_method": detection_method,
            "details": details,
            "description": SecurityOption.SAFESEH.value
        }
    
    def _check_cfg(self) -> Dict:
        """检测是否启用了CFG（Control Flow Guard）"""
        optional_header_offset = self._get_optional_header_offset()
        
        # 检查可选头部的Magic
        magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
        
        if magic == 0x20b:
            dll_characteristics_offset = optional_header_offset + 70
        else:
            dll_characteristics_offset = optional_header_offset + 66
        
        # 读取DllCharacteristics
        dll_characteristics = struct.unpack('<H', self.data[dll_characteristics_offset:dll_characteristics_offset+2])[0]
        
        has_guard_cf = bool(dll_characteristics & self.IMAGE_DLLCHARACTERISTICS_GUARD_CF)
        
        details = "包含IMAGE_DLLCHARACTERISTICS_GUARD_CF标志" if has_guard_cf else "未包含IMAGE_DLLCHARACTERISTICS_GUARD_CF标志"
        
        return {
            "enabled": has_guard_cf,
            "details": details,
            "description": SecurityOption.CFG.value
        }
    
    def _check_stack_canary(self) -> Dict:
        """检测是否启用了Stack Canary（通过导入表）"""
        # 检查是否有__security_cookie或__security_check_cookie导入
        has_security_cookie = False
        has_security_check_cookie = False
        detection_methods = []
        
        try:
            # 方法1: 解析导入表
            optional_header_offset = self._get_optional_header_offset()
            
            # 检查可选头部的Magic
            magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
            
            # 获取数据目录
            if magic == 0x20b:
                data_directory_offset = optional_header_offset + 112
            else:
                data_directory_offset = optional_header_offset + 96
            
            # IMPORT目录是第2个条目（索引1）
            import_offset = data_directory_offset + 1 * 8
            import_rva = struct.unpack('<I', self.data[import_offset:import_offset+4])[0]
            import_size = struct.unpack('<I', self.data[import_offset+4:import_offset+8])[0]
            
            if import_rva != 0:
                # 将RVA转换为文件偏移
                import_file_offset = self._rva_to_offset(import_rva)
                
                # 遍历导入描述符表
                # 每个导入描述符20字节
                i = 0
                while True:
                    desc_offset = import_file_offset + i * 20
                    
                    if desc_offset + 20 > len(self.data):
                        break
                    
                    # 读取导入描述符
                    original_first_thunk = struct.unpack('<I', self.data[desc_offset:desc_offset+4])[0]
                    time_date_stamp = struct.unpack('<I', self.data[desc_offset+4:desc_offset+8])[0]
                    forwarder_chain = struct.unpack('<I', self.data[desc_offset+8:desc_offset+12])[0]
                    name_rva = struct.unpack('<I', self.data[desc_offset+12:desc_offset+16])[0]
                    first_thunk = struct.unpack('<I', self.data[desc_offset+16:desc_offset+20])[0]
                    
                    # 检查是否是最后一个条目（全零）
                    if (original_first_thunk == 0 and time_date_stamp == 0 and 
                        forwarder_chain == 0 and name_rva == 0 and first_thunk == 0):
                        break
                    
                    # 读取DLL名称
                    if name_rva != 0:
                        name_offset = self._rva_to_offset(name_rva)
                        name_end = name_offset
                        while name_end < len(self.data) and self.data[name_end] != 0:
                            name_end += 1
                        
                        if name_end > name_offset:
                            dll_name = self.data[name_offset:name_end].decode('utf-8', errors='ignore').lower()
                            
                            # 栈保护通常来自MSVCR*.dll
                            if 'msvcr' in dll_name or 'vcruntime' in dll_name or 'ucrtbase' in dll_name:
                                # 检查导入的函数
                                # 使用FirstThunk或OriginalFirstThunk
                                thunk_rva = first_thunk if first_thunk != 0 else original_first_thunk
                                
                                if thunk_rva != 0:
                                    thunk_offset = self._rva_to_offset(thunk_rva)
                                    
                                    # 遍历导入地址表
                                    j = 0
                                    while True:
                                        # 对于32位PE，每个IAT条目4字节
                                        # 对于64位PE，每个IAT条目8字节
                                        if self.is_64bit:
                                            if thunk_offset + j * 8 + 8 > len(self.data):
                                                break
                                            thunk_value = struct.unpack('<Q', self.data[thunk_offset + j * 8:thunk_offset + j * 8 + 8])[0]
                                        else:
                                            if thunk_offset + j * 4 + 4 > len(self.data):
                                                break
                                            thunk_value = struct.unpack('<I', self.data[thunk_offset + j * 4:thunk_offset + j * 4 + 4])[0]
                                        
                                        # 检查是否是最后一个条目（全零）
                                        if thunk_value == 0:
                                            break
                                        
                                        # 检查是否是按序号导入（最高位为1）
                                        if self.is_64bit:
                                            is_ordinal = (thunk_value & 0x8000000000000000) != 0
                                        else:
                                            is_ordinal = (thunk_value & 0x80000000) != 0
                                        
                                        if not is_ordinal:
                                            # 按名称导入，获取函数名称RVA
                                            if self.is_64bit:
                                                name_rva_func = thunk_value & 0x7FFFFFFFFFFFFFFF
                                            else:
                                                name_rva_func = thunk_value & 0x7FFFFFFF
                                            
                                            # 转换为文件偏移
                                            name_offset_func = self._rva_to_offset(name_rva_func)
                                            
                                            # 跳过Hint（2字节），读取函数名称
                                            if name_offset_func + 2 < len(self.data):
                                                func_name_start = name_offset_func + 2
                                                func_name_end = func_name_start
                                                while func_name_end < len(self.data) and self.data[func_name_end] != 0:
                                                    func_name_end += 1
                                                
                                                if func_name_end > func_name_start:
                                                    func_name = self.data[func_name_start:func_name_end].decode('utf-8', errors='ignore')
                                                    
                                                    if '__security_cookie' in func_name:
                                                        has_security_cookie = True
                                                        if '导入表' not in detection_methods:
                                                            detection_methods.append('导入表')
                                                    if '__security_check_cookie' in func_name:
                                                        has_security_check_cookie = True
                                                        if '导入表' not in detection_methods:
                                                            detection_methods.append('导入表')
                                        
                                        j += 1
                    
                    i += 1
            
            # 方法2: 简单字符串搜索作为补充
            if not detection_methods:
                if b'__security_cookie' in self.data:
                    has_security_cookie = True
                    if '字符串搜索' not in detection_methods:
                        detection_methods.append('字符串搜索')
                if b'__security_check_cookie' in self.data:
                    has_security_check_cookie = True
                    if '字符串搜索' not in detection_methods:
                        detection_methods.append('字符串搜索')
        
        except Exception:
            # 解析失败时，尝试简单的字符串搜索
            if b'__security_cookie' in self.data:
                has_security_cookie = True
            if b'__security_check_cookie' in self.data:
                has_security_check_cookie = True
        
        # 汇总检测结果
        is_enabled = has_security_cookie or has_security_check_cookie
        details = []
        
        if has_security_cookie:
            details.append("找到__security_cookie符号")
        if has_security_check_cookie:
            details.append("找到__security_check_cookie符号")
        
        if detection_methods:
            details.append(f"检测方法: {', '.join(detection_methods)}")
        
        if not details:
            details = ["未找到栈保护相关符号"]
        
        return {
            "enabled": is_enabled,
            "detection_methods": detection_methods,
            "details": ", ".join(details),
            "description": SecurityOption.STACK_CANARY.value
        }


class SecurityChecker:
    """安全检查器主类"""
    
    def __init__(self, file_path: str, nx_default_assume_enabled: bool = True):
        """
        初始化安全检查器
        
        参数:
            file_path: 目标文件路径
            nx_default_assume_enabled: 当没有PT_GNU_STACK段时，
                                       是否默认假设NX已启用
                                       True: 假设启用（默认）
                                       False: 假设禁用
                                       None: 不假设，标记为不确定
        """
        self.file_path = file_path
        self.nx_default_assume_enabled = nx_default_assume_enabled
        self.file_type = self._detect_file_type()
    
    def _detect_file_type(self) -> FileType:
        """检测文件类型"""
        try:
            with open(self.file_path, 'rb') as f:
                magic = f.read(4)
        except FileNotFoundError:
            raise ValueError(ErrorMessages.file_not_found(self.file_path))
        except PermissionError:
            raise ValueError(ErrorMessages.permission_denied(self.file_path))
        
        if magic == b'\x7fELF':
            return FileType.ELF
        elif magic[0:2] == b'MZ':
            return FileType.PE
        else:
            return FileType.UNKNOWN
    
    def check(self) -> Dict:
        """执行安全检查"""
        if self.file_type == FileType.ELF:
            parser = ELFParser(self.file_path)
            return parser.parse(self.nx_default_assume_enabled)
        elif self.file_type == FileType.PE:
            parser = PEParser(self.file_path)
            return parser.parse()
        else:
            raise ValueError(ErrorMessages.unsupported_file_type(self.file_type.value))
    
    def format_output(self, results: Dict, output_format: str) -> str:
        """格式化输出结果"""
        if output_format == 'json':
            return json.dumps(results, indent=2, ensure_ascii=False)
        elif output_format == 'text':
            return self._format_text(results)
        elif output_format == 'csv':
            return self._format_csv(results)
        else:
            raise ValueError(ErrorMessages.invalid_output_format(output_format))
    
    def _format_text(self, results: Dict) -> str:
        """格式化为文本输出"""
        lines = []
        lines.append("=" * 60)
        lines.append(f"文件: {self.file_path}")
        lines.append(f"类型: {results['file_type']}")
        lines.append(f"架构: {results['architecture']}")
        lines.append("=" * 60)
        lines.append("")
        lines.append("安全选项检测结果:")
        lines.append("-" * 60)
        
        for option_name, option_data in results['security_options'].items():
            status = "✓ 已启用" if option_data['enabled'] else "✗ 未启用"
            lines.append(f"")
            lines.append(f"[{option_name}]")
            lines.append(f"  状态: {status}")
            lines.append(f"  描述: {option_data['description']}")
            lines.append(f"  详情: {option_data['details']}")
            
            # 如果有RELRO类型，额外显示
            if 'relro_type' in option_data:
                lines.append(f"  RELRO类型: {option_data['relro_type']}")
            
            # 如果是共享库，额外显示
            if 'is_shared_library' in option_data and option_data['is_shared_library']:
                lines.append(f"  注意: 检测到共享库，不是PIE可执行文件")
            
            # 如果是默认假设，额外显示
            if 'is_default_assumption' in option_data and option_data['is_default_assumption']:
                lines.append(f"  注意: 这是基于常见行为的默认假设")
        
        lines.append("")
        lines.append("=" * 60)
        
        return "\n".join(lines)
    
    def _format_csv(self, results: Dict) -> str:
        """格式化为CSV输出"""
        lines = []
        lines.append("选项名称,状态,描述,详情,额外信息")
        
        for option_name, option_data in results['security_options'].items():
            status = "已启用" if option_data['enabled'] else "未启用"
            extra = option_data.get('relro_type', '')
            if 'is_shared_library' in option_data and option_data['is_shared_library']:
                extra += ";共享库"
            if 'is_default_assumption' in option_data and option_data['is_default_assumption']:
                extra += ";默认假设"
            lines.append(f'"{option_name}","{status}","{option_data["description"]}","{option_data["details"]}","{extra}"')
        
        return "\n".join(lines)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='软件供应链安全检查工具 - 检测ELF/PE文件的关键安全选项',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例:
  python security_checker.py /path/to/binary
  python security_checker.py /path/to/binary -f json
  python security_checker.py /path/to/binary -f csv
  
NX默认假设选项（当二进制文件缺少PT_GNU_STACK段时）:
  python security_checker.py /path/to/binary                    # 默认假设NX已启用
  python security_checker.py /path/to/binary --nx-default-enabled   # 明确假设NX已启用
  python security_checker.py /path/to/binary --nx-default-disabled  # 假设NX未启用
  python security_checker.py /path/to/binary --nx-default-uncertain # 标记为不确定
        '''
    )
    
    parser.add_argument('file', help='目标可执行文件路径')
    parser.add_argument('-f', '--format', choices=['text', 'json', 'csv'], 
                        default='text', help='输出格式 (默认: text)')
    parser.add_argument('-v', '--verbose', action='store_true', 
                        help='显示详细信息')
    
    # NX默认假设选项组
    nx_group = parser.add_mutually_exclusive_group()
    nx_group.add_argument('--nx-default-enabled', action='store_true', 
                          help='当缺少PT_GNU_STACK段时，默认假设NX已启用（默认行为）')
    nx_group.add_argument('--nx-default-disabled', action='store_true', 
                          help='当缺少PT_GNU_STACK段时，默认假设NX未启用')
    nx_group.add_argument('--nx-default-uncertain', action='store_true', 
                          help='当缺少PT_GNU_STACK段时，不做假设，标记为不确定')
    
    args = parser.parse_args()
    
    # 确定NX默认假设
    nx_default_assume_enabled = True  # 默认行为
    
    if args.nx_default_disabled:
        nx_default_assume_enabled = False
    elif args.nx_default_uncertain:
        nx_default_assume_enabled = None
    
    try:
        # 创建检查器并执行检查
        checker = SecurityChecker(args.file, nx_default_assume_enabled)
        results = checker.check()
        
        # 格式化输出
        output = checker.format_output(results, args.format)
        print(output)
        
        return 0
        
    except ValueError as e:
        print(f"{e}")
        return 1
    except Exception as e:
        print(f"错误: 检查过程中发生意外错误 - {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main())