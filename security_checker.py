#!/usr/bin/env python3
"""
软件供应链安全检查工具
检测ELF和PE文件的关键安全选项：PIE、Stack Canary、NX、RELRO等
"""

import argparse
import json
import struct
import sys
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


class ELFParser:
    """ELF文件解析器"""
    
    # ELF常量
    EI_CLASS = 4
    EI_DATA = 5
    EI_VERSION = 6
    EI_OSABI = 7
    EI_ABIVERSION = 8
    EI_PAD = 9
    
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
    PT_SHLIB = 5
    PT_PHDR = 6
    PT_TLS = 7
    PT_GNU_EH_FRAME = 0x6474e550
    PT_GNU_STACK = 0x6474e551
    PT_GNU_RELRO = 0x6474e552
    PT_GNU_PROPERTY = 0x6474e553
    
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
    DT_RPATH = 15
    DT_SYMBOLIC = 16
    DT_REL = 17
    DT_RELSZ = 18
    DT_RELENT = 19
    DT_PLTREL = 20
    DT_DEBUG = 21
    DT_TEXTREL = 22
    DT_JMPREL = 23
    DT_BIND_NOW = 24
    DT_INIT_ARRAY = 25
    DT_FINI_ARRAY = 26
    DT_INIT_ARRAYSZ = 27
    DT_FINI_ARRAYSZ = 28
    DT_RUNPATH = 29
    DT_FLAGS = 30
    DT_ENCODING = 32
    DT_PREINIT_ARRAY = 32
    DT_PREINIT_ARRAYSZ = 33
    DT_SYMTAB_SHNDX = 34
    DT_FLAGS_1 = 0x6ffffffb
    
    # DT_FLAGS_1标志
    DF_1_NOW = 0x00000001
    DF_1_GLOBAL = 0x00000002
    DF_1_GROUP = 0x00000004
    DF_1_NODELETE = 0x00000008
    DF_1_LOADFLTR = 0x00000010
    DF_1_INITFIRST = 0x00000020
    DF_1_NOOPEN = 0x00000040
    DF_1_ORIGIN = 0x00000080
    DF_1_DIRECT = 0x00000100
    DF_1_TRANS = 0x00000200
    DF_1_INTERPOSE = 0x00000400
    DF_1_NODEFLIB = 0x00000800
    DF_1_NODUMP = 0x00001000
    DF_1_CONFALT = 0x00002000
    DF_1_ENDFILTEE = 0x00004000
    DF_1_DISPRELDNE = 0x00008000
    DF_1_DISPRELPND = 0x00010000
    DF_1_NODIRECT = 0x00020000
    DF_1_IGNMULDEF = 0x00040000
    DF_1_NOKSYMS = 0x00080000
    DF_1_NOHDR = 0x00100000
    DF_1_EDITED = 0x00200000
    DF_1_NORELOC = 0x00400000
    DF_1_SYMINTPOSE = 0x00800000
    DF_1_GLOBAUDIT = 0x01000000
    DF_1_SINGLETON = 0x02000000
    DF_1_STUB = 0x04000000
    DF_1_PIE = 0x08000000
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.data = self._read_file()
        self.is_64bit = False
        self.little_endian = True
        self._parse_elf_header()
    
    def _read_file(self) -> bytes:
        """读取文件内容"""
        with open(self.file_path, 'rb') as f:
            return f.read()
    
    def _parse_elf_header(self):
        """解析ELF头部"""
        # 检查魔数
        if self.data[0:4] != b'\x7fELF':
            raise ValueError("不是有效的ELF文件")
        
        # 解析EI_CLASS
        ei_class = self.data[self.EI_CLASS]
        if ei_class == 1:
            self.is_64bit = False
        elif ei_class == 2:
            self.is_64bit = True
        else:
            raise ValueError(f"未知的ELF类: {ei_class}")
        
        # 解析EI_DATA
        ei_data = self.data[self.EI_DATA]
        if ei_data == 1:
            self.little_endian = True
        elif ei_data == 2:
            self.little_endian = False
        else:
            raise ValueError(f"未知的字节序: {ei_data}")
    
    def _unpack(self, fmt: str, offset: int) -> Tuple:
        """根据字节序解包数据"""
        if self.little_endian:
            fmt = '<' + fmt
        else:
            fmt = '>' + fmt
        return struct.unpack_from(fmt, self.data, offset)
    
    def _get_elf_header_size(self) -> int:
        """获取ELF头部大小"""
        return 64 if self.is_64bit else 52
    
    def _get_program_header_entry_size(self) -> int:
        """获取程序头条目大小"""
        return 56 if self.is_64bit else 32
    
    def parse(self) -> Dict:
        """解析ELF文件并返回安全选项检测结果"""
        results = {
            "file_type": "ELF",
            "architecture": "64-bit" if self.is_64bit else "32-bit",
            "security_options": {}
        }
        
        # 检测PIE
        results["security_options"]["PIE"] = self._check_pie()
        
        # 检测Stack Canary
        results["security_options"]["Stack Canary"] = self._check_stack_canary()
        
        # 检测NX
        results["security_options"]["NX"] = self._check_nx()
        
        # 检测RELRO
        relro_result = self._check_relro()
        results["security_options"]["RELRO"] = relro_result
        
        return results
    
    def _check_pie(self) -> Dict:
        """检测是否启用了PIE"""
        # 解析ELF头部获取e_type
        elf_header_size = self._get_elf_header_size()
        e_type_offset = 16
        
        if self.is_64bit:
            e_type = self._unpack('H', e_type_offset)[0]
        else:
            e_type = self._unpack('H', e_type_offset)[0]
        
        # 检查程序头中的PT_DYNAMIC和DF_1_PIE标志
        has_dynamic = False
        has_pie_flag = False
        
        # 解析程序头
        e_phoff_offset = 40 if self.is_64bit else 28
        e_phnum_offset = 56 if self.is_64bit else 44
        
        if self.is_64bit:
            e_phoff = self._unpack('Q', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        else:
            e_phoff = self._unpack('I', e_phoff_offset)[0]
            e_phnum = self._unpack('H', e_phnum_offset)[0]
        
        ph_entry_size = self._get_program_header_entry_size()
        
        # 检查是否有PT_DYNAMIC段
        for i in range(e_phnum):
            ph_offset = e_phoff + i * ph_entry_size
            if self.is_64bit:
                p_type = self._unpack('I', ph_offset)[0]
            else:
                p_type = self._unpack('I', ph_offset)[0]
            
            if p_type == self.PT_DYNAMIC:
                has_dynamic = True
                # 检查动态段中的DT_FLAGS_1标志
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
        
        # PIE判断逻辑
        # 1. 如果e_type是ET_DYN（动态库类型）且有PT_DYNAMIC段，则可能是PIE
        # 2. 如果有DF_1_PIE标志，则明确是PIE
        is_pie = False
        details = ""
        
        if e_type == self.ET_DYN:
            if has_pie_flag:
                is_pie = True
                details = "文件类型为ET_DYN且包含DF_1_PIE标志"
            elif has_dynamic:
                # 大多数情况下，ET_DYN且有动态段的可执行文件是PIE
                is_pie = True
                details = "文件类型为ET_DYN（位置无关可执行文件）"
            else:
                details = "文件类型为ET_DYN但无动态段"
        elif e_type == self.ET_EXEC:
            details = "文件类型为ET_EXEC（固定位置可执行文件）"
        else:
            details = f"文件类型为{hex(e_type)}"
        
        return {
            "enabled": is_pie,
            "details": details,
            "description": SecurityOption.PIE.value
        }
    
    def _check_stack_canary(self) -> Dict:
        """检测是否启用了Stack Canary"""
        # 检查符号表中是否有__stack_chk_guard或__stack_chk_fail符号
        has_stack_chk_guard = False
        has_stack_chk_fail = False
        
        try:
            # 尝试使用简单的方法：搜索字符串
            if b'__stack_chk_guard' in self.data:
                has_stack_chk_guard = True
            if b'__stack_chk_fail' in self.data:
                has_stack_chk_fail = True
            
            # 更精确的方法：解析符号表
            # 解析section头
            elf_header_size = self._get_elf_header_size()
            e_shoff_offset = 40 if self.is_64bit else 32  # 注意：32位ELF的e_shoff偏移是32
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
            
            # 找到字符串表
            strtab_sh_offset = e_shoff + e_shstrndx * sh_entry_size
            if self.is_64bit:
                strtab_offset = self._unpack('Q', strtab_sh_offset + 24)[0]
            else:
                strtab_offset = self._unpack('I', strtab_sh_offset + 16)[0]
            
            # 遍历所有section，查找符号表
            for i in range(e_shnum):
                sh_offset = e_shoff + i * sh_entry_size
                if self.is_64bit:
                    sh_type = self._unpack('I', sh_offset + 4)[0]
                    sh_link = self._unpack('I', sh_offset + 20)[0]
                    sh_addr = self._unpack('Q', sh_offset + 16)[0]
                    sh_size = self._unpack('Q', sh_offset + 32)[0]
                    sh_entsize = self._unpack('Q', sh_offset + 56)[0]
                else:
                    sh_type = self._unpack('I', sh_offset + 4)[0]
                    sh_link = self._unpack('I', sh_offset + 20)[0]
                    sh_addr = self._unpack('I', sh_offset + 12)[0]
                    sh_size = self._unpack('I', sh_offset + 20)[0]
                    sh_entsize = self._unpack('I', sh_offset + 36)[0]
                
                # SHT_SYMTAB = 2, SHT_DYNSYM = 11
                if sh_type in (2, 11):
                    # 这是一个符号表
                    symtab_offset = sh_addr if sh_addr != 0 else (
                        self._unpack('Q', sh_offset + 24)[0] if self.is_64bit else 
                        self._unpack('I', sh_offset + 16)[0]
                    )
                    
                    if sh_entsize == 0:
                        continue
                    
                    num_symbols = sh_size // sh_entsize
                    
                    # 获取关联的字符串表
                    strtab_sh_idx = sh_link
                    strtab_sh_offset = e_shoff + strtab_sh_idx * sh_entry_size
                    if self.is_64bit:
                        strtab_data_offset = self._unpack('Q', strtab_sh_offset + 24)[0]
                    else:
                        strtab_data_offset = self._unpack('I', strtab_sh_offset + 16)[0]
                    
                    for j in range(num_symbols):
                        sym_offset = symtab_offset + j * sh_entsize
                        if self.is_64bit:
                            st_name = self._unpack('I', sym_offset)[0]
                        else:
                            st_name = self._unpack('I', sym_offset)[0]
                        
                        if st_name == 0:
                            continue
                        
                        # 读取符号名称
                        name_start = strtab_data_offset + st_name
                        name_end = name_start
                        while name_end < len(self.data) and self.data[name_end] != 0:
                            name_end += 1
                        
                        if name_end > name_start:
                            symbol_name = self.data[name_start:name_end].decode('utf-8', errors='ignore')
                            if '__stack_chk_guard' in symbol_name:
                                has_stack_chk_guard = True
                            if '__stack_chk_fail' in symbol_name:
                                has_stack_chk_fail = True
        except Exception as e:
            # 解析失败时，使用简单的字符串搜索结果
            pass
        
        is_enabled = has_stack_chk_guard or has_stack_chk_fail
        details = []
        if has_stack_chk_guard:
            details.append("找到__stack_chk_guard符号")
        if has_stack_chk_fail:
            details.append("找到__stack_chk_fail符号")
        
        if not details:
            details = ["未找到栈保护相关符号"]
        
        return {
            "enabled": is_enabled,
            "details": ", ".join(details),
            "description": SecurityOption.STACK_CANARY.value
        }
    
    def _check_nx(self) -> Dict:
        """检测是否启用了NX（不可执行栈）"""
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
        
        ph_entry_size = self._get_program_header_entry_size()
        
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
        
        # NX判断逻辑
        # 如果有PT_GNU_STACK段且没有执行权限，则NX已启用
        # 如果没有PT_GNU_STACK段，通常表示不支持NX
        is_nx_enabled = False
        details = ""
        
        if has_gnu_stack:
            if is_executable:
                details = "栈段具有执行权限（PF_X），NX未启用"
            else:
                is_nx_enabled = True
                details = "栈段无执行权限，NX已启用"
        else:
            # 没有PT_GNU_STACK段，可能是旧系统或不支持NX
            # 某些情况下，即使没有PT_GNU_STACK，NX也可能通过其他方式启用
            # 这里保守地认为未启用
            details = "未找到PT_GNU_STACK段，无法确定NX状态"
        
        return {
            "enabled": is_nx_enabled,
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
        
        ph_entry_size = self._get_program_header_entry_size()
        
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
    """PE文件解析器"""
    
    # PE常量
    IMAGE_DOS_SIGNATURE = 0x5A4D  # 'MZ'
    IMAGE_NT_SIGNATURE = 0x00004550  # 'PE\0\0'
    
    # PE文件头中的特性标志
    IMAGE_FILE_RELOCS_STRIPPED = 0x0001
    IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
    IMAGE_FILE_LINE_NUMS_STRIPPED = 0x0004
    IMAGE_FILE_LOCAL_SYMS_STRIPPED = 0x0008
    IMAGE_FILE_AGGRESSIVE_WS_TRIM = 0x0010
    IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
    IMAGE_FILE_BYTES_REVERSED_LO = 0x0080
    IMAGE_FILE_32BIT_MACHINE = 0x0100
    IMAGE_FILE_DEBUG_STRIPPED = 0x0200
    IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP = 0x0400
    IMAGE_FILE_NET_RUN_FROM_SWAP = 0x0800
    IMAGE_FILE_SYSTEM = 0x1000
    IMAGE_FILE_DLL = 0x2000
    IMAGE_FILE_UP_SYSTEM_ONLY = 0x4000
    IMAGE_FILE_BYTES_REVERSED_HI = 0x8000
    
    # DllCharacteristics标志
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
    IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
    IMAGE_DLLCHARACTERISTICS_NO_ISOLATION = 0x0200
    IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
    IMAGE_DLLCHARACTERISTICS_NO_BIND = 0x0800
    IMAGE_DLLCHARACTERISTICS_APPCONTAINER = 0x1000
    IMAGE_DLLCHARACTERISTICS_WDM_DRIVER = 0x2000
    IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
    IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000
    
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
        with open(self.file_path, 'rb') as f:
            return f.read()
    
    def _parse_pe_header(self):
        """解析PE头部"""
        # 检查DOS签名
        if len(self.data) < 64:
            raise ValueError("不是有效的PE文件")
        
        dos_signature = struct.unpack('<H', self.data[0:2])[0]
        if dos_signature != self.IMAGE_DOS_SIGNATURE:
            raise ValueError("不是有效的PE文件（无效的DOS签名）")
        
        # 获取PE签名偏移
        e_lfanew = struct.unpack('<I', self.data[60:64])[0]
        
        # 检查PE签名
        if e_lfanew + 4 > len(self.data):
            raise ValueError("不是有效的PE文件（无效的PE偏移）")
        
        pe_signature = struct.unpack('<I', self.data[e_lfanew:e_lfanew+4])[0]
        if pe_signature != self.IMAGE_NT_SIGNATURE:
            raise ValueError("不是有效的PE文件（无效的PE签名）")
        
        # 解析PE文件头
        file_header_offset = e_lfanew + 4
        machine = struct.unpack('<H', self.data[file_header_offset:file_header_offset+2])[0]
        
        # 检查是否为64位
        # IMAGE_FILE_MACHINE_AMD64 = 0x8664
        # IMAGE_FILE_MACHINE_I386 = 0x14c
        if machine == 0x8664:
            self.is_64bit = True
        elif machine == 0x14c:
            self.is_64bit = False
        else:
            # 其他架构，默认按32位处理
            self.is_64bit = False
    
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
        """检测是否启用了SafeSEH"""
        # SafeSEH仅适用于32位PE文件
        if self.is_64bit:
            return {
                "enabled": False,
                "details": "64位PE文件不使用SafeSEH（使用其他异常处理机制）",
                "description": SecurityOption.SAFESEH.value
            }
        
        optional_header_offset = self._get_optional_header_offset()
        
        # 检查可选头部的Magic
        magic = struct.unpack('<H', self.data[optional_header_offset:optional_header_offset+2])[0]
        
        if magic == 0x20b:
            dll_characteristics_offset = optional_header_offset + 70
        else:
            dll_characteristics_offset = optional_header_offset + 66
        
        # 读取DllCharacteristics
        dll_characteristics = struct.unpack('<H', self.data[dll_characteristics_offset:dll_characteristics_offset+2])[0]
        
        # 检查是否有NO_SEH标志（如果有，表示禁用了SEH）
        has_no_seh = bool(dll_characteristics & self.IMAGE_DLLCHARACTERISTICS_NO_SEH)
        
        # SafeSEH需要检查LOAD_CONFIG目录
        # 获取数据目录
        if magic == 0x20b:
            data_directory_offset = optional_header_offset + 112
        else:
            data_directory_offset = optional_header_offset + 96
        
        # LOAD_CONFIG是第11个条目（索引10）
        load_config_offset = data_directory_offset + 10 * 8
        load_config_rva = struct.unpack('<I', self.data[load_config_offset:load_config_offset+4])[0]
        load_config_size = struct.unpack('<I', self.data[load_config_offset+4:load_config_offset+8])[0]
        
        has_safeseh = False
        details = ""
        
        if load_config_rva != 0 and load_config_size >= 64:
            # 需要将RVA转换为文件偏移
            # 简化处理：搜索SEHandlerTable
            # 实际实现中应该解析节表来转换RVA
            # 这里使用简化方法
            if b'SEHandlerTable' in self.data or b'SEHandlerCount' in self.data:
                has_safeseh = True
        
        if has_no_seh:
            details = "包含IMAGE_DLLCHARACTERISTICS_NO_SEH标志，SEH已禁用"
        elif has_safeseh:
            details = "包含SafeSEH表"
        else:
            details = "未找到SafeSEH相关信息"
        
        return {
            "enabled": has_safeseh and not has_no_seh,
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
        
        # 简化方法：搜索字符串
        if b'__security_cookie' in self.data:
            has_security_cookie = True
        if b'__security_check_cookie' in self.data:
            has_security_check_cookie = True
        
        # 更精确的方法：解析导入表
        try:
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
            
            # 简化处理：如果导入表存在且包含相关字符串
            if import_rva != 0:
                # 搜索相关函数名
                if b'_security_cookie' in self.data:
                    has_security_cookie = True
                if b'_security_check_cookie' in self.data:
                    has_security_check_cookie = True
        except Exception:
            # 解析失败时，使用简单的字符串搜索结果
            pass
        
        is_enabled = has_security_cookie or has_security_check_cookie
        details = []
        if has_security_cookie:
            details.append("找到__security_cookie符号")
        if has_security_check_cookie:
            details.append("找到__security_check_cookie符号")
        
        if not details:
            details = ["未找到栈保护相关符号"]
        
        return {
            "enabled": is_enabled,
            "details": ", ".join(details),
            "description": SecurityOption.STACK_CANARY.value
        }


class SecurityChecker:
    """安全检查器主类"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.file_type = self._detect_file_type()
    
    def _detect_file_type(self) -> FileType:
        """检测文件类型"""
        with open(self.file_path, 'rb') as f:
            magic = f.read(4)
        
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
            return parser.parse()
        elif self.file_type == FileType.PE:
            parser = PEParser(self.file_path)
            return parser.parse()
        else:
            raise ValueError(f"不支持的文件类型: {self.file_type.value}")
    
    def format_output(self, results: Dict, output_format: str) -> str:
        """格式化输出结果"""
        if output_format == 'json':
            return json.dumps(results, indent=2, ensure_ascii=False)
        elif output_format == 'text':
            return self._format_text(results)
        elif output_format == 'csv':
            return self._format_csv(results)
        else:
            raise ValueError(f"不支持的输出格式: {output_format}")
    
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
        '''
    )
    
    parser.add_argument('file', help='目标可执行文件路径')
    parser.add_argument('-f', '--format', choices=['text', 'json', 'csv'], 
                        default='text', help='输出格式 (默认: text)')
    parser.add_argument('-v', '--verbose', action='store_true', 
                        help='显示详细信息')
    
    args = parser.parse_args()
    
    try:
        # 创建检查器并执行检查
        checker = SecurityChecker(args.file)
        results = checker.check()
        
        # 格式化输出
        output = checker.format_output(results, args.format)
        print(output)
        
        return 0
        
    except FileNotFoundError:
        print(f"错误: 找不到文件 '{args.file}'")
        return 1
    except ValueError as e:
        print(f"错误: {e}")
        return 1
    except Exception as e:
        print(f"错误: 检查过程中发生意外错误 - {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 2


if __name__ == '__main__':
    sys.exit(main())