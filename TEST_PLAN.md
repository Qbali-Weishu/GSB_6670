
## 测试环境要求

### Linux环境 (ELF文件测试)
- 操作系统: Ubuntu 18.04+, CentOS 7+, 或其他Linux发行版
- 编译器: GCC 7+ 或 Clang 6+
- 工具: make, readelf, objdump

### Windows环境 (PE文件测试)
- 操作系统: Windows 10+, Windows Server 2016+
- 编译器: Visual Studio 2017+ (MSVC) 或 MinGW
- 工具: dumpbin, 或其他PE分析工具

## 测试用例

### 测试用例1: 所有安全选项启用
**编译参数 (GCC):**
```bash
gcc -fPIE -pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -o test_all_security test_program.c
```

**预期检测结果:**
- PIE: ✓ 已启用
- Stack Canary: ✓ 已启用
- NX: ✓ 已启用
- RELRO: Full RELRO

### 测试用例2: 所有安全选项禁用
**编译参数 (GCC):**
```bash
gcc -no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack -o test_no_security test_program.c
```

**预期检测结果:**
- PIE: ✗ 未启用
- Stack Canary: ✗ 未启用
- NX: ✗ 未启用
- RELRO: None

### 测试用例3: 仅启用PIE
**编译参数 (GCC):**
```bash
gcc -fPIE -pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack -o test_pie_only test_program.c
```

**预期检测结果:**
- PIE: ✓ 已启用
- Stack Canary: ✗ 未启用
- NX: ✗ 未启用
- RELRO: None

### 测试用例4: 仅启用Stack Canary
**编译参数 (GCC):**
```bash
gcc -no-pie -fstack-protector-strong -Wl,-z,norelro -Wl,-z,execstack -o test_stack_canary_only test_program.c
```

**预期检测结果:**
- PIE: ✗ 未启用
- Stack Canary: ✓ 已启用
- NX: ✗ 未启用
- RELRO: None

### 测试用例5: 仅启用NX
**编译参数 (GCC):**
```bash
gcc -no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,noexecstack -o test_nx_only test_program.c
```

**预期检测结果:**
- PIE: ✗ 未启用
- Stack Canary: ✗ 未启用
- NX: ✓ 已启用
- RELRO: None

### 测试用例6: Full RELRO
**编译参数 (GCC):**
```bash
gcc -no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,now -Wl,-z,execstack -o test_relro_full test_program.c
```

**预期检测结果:**
- PIE: ✗ 未启用
- Stack Canary: ✗ 未启用
- NX: ✗ 未启用
- RELRO: Full RELRO

### 测试用例7: Partial RELRO
**编译参数 (GCC):**
```bash
gcc -no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,execstack -o test_relro_partial test_program.c
```

**预期检测结果:**
- PIE: ✗ 未启用
- Stack Canary: ✗ 未启用
- NX: ✗ 未启用
- RELRO: Partial RELRO

## PE文件测试用例 (Windows)

### 测试用例8: 启用ASLR
**编译参数 (MSVC):**
```bash
cl /DYNAMICBASE test_program.c
```

**预期检测结果:**
- ASLR: ✓ 已启用

### 测试用例9: 启用DEP/NX
**编译参数 (MSVC):**
```bash
cl /NXCOMPAT test_program.c
```

**预期检测结果:**
- DEP/NX: ✓ 已启用

### 测试用例10: 启用SafeSEH (32位)
**编译参数 (MSVC):**
```bash
cl /SAFESEH test_program.c
```

**预期检测结果:**
- SafeSEH: ✓ 已启用 (仅32位)

### 测试用例11: 启用CFG
**编译参数 (MSVC):**
```bash
cl /GUARD:CF test_program.c
```

**预期检测结果:**
- CFG: ✓ 已启用

## 验证方法

1. **使用readelf验证ELF文件:**
   ```bash
   # 检查PIE
   readelf -h test_program | grep Type
   
   # 检查程序头
   readelf -l test_program
   
   # 检查动态段
   readelf -d test_program
   
   # 检查符号表
   readelf -s test_program | grep stack_chk
   ```

2. **使用objdump验证:**
   ```bash
   # 检查程序头
   objdump -p test_program
   
   # 检查符号
   objdump -T test_program | grep stack_chk
   ```

3. **使用dumpbin验证PE文件 (Windows):**
   ```bash
   # 检查PE头
   dumpbin /headers test_program.exe
   
   # 检查导入表
   dumpbin /imports test_program.exe
   ```

## 测试执行步骤

1. **准备测试环境**
   - 安装所需的编译器和工具
   - 复制测试程序和Makefile到目标环境

2. **编译测试程序**
   ```bash
   cd test_programs
   make all
   ```

3. **运行安全检查工具**
   ```bash
   # 测试所有安全选项启用
   python security_checker.py binaries/test_all_security
   
   # 测试所有安全选项禁用
   python security_checker.py binaries/test_no_security
   
   # 测试其他用例...
   ```

4. **对比检测结果**
   - 将工具的检测结果与预期结果对比
   - 使用readelf/objdump/dumpbin验证

5. **生成测试报告**
   - 记录每个测试用例的结果
   - 分析任何不一致的情况
   - 提出改进建议

## 预期测试覆盖率

- ELF文件格式: 100%
- PE文件格式: 100%
- PIE检测: 100%
- Stack Canary检测: 100%
- NX检测: 100%
- RELRO检测: 100% (包括Partial和Full)
- ASLR检测 (PE): 100%
- DEP/NX检测 (PE): 100%
- SafeSEH检测 (PE): 100%
- CFG检测 (PE): 100%
