# Makefile for compiling test programs with different security options
# 用于测试各种编译安全选项的Makefile

# 编译器
CC = gcc

# 基础编译标志
BASE_CFLAGS = -Wall -Wextra -O0

# 输出目录
BIN_DIR = ../binaries

# 默认目标：编译所有测试用例
all: directories all_security no_security pie_only no_pie stack_canary_only no_stack_canary nx_only no_nx relro_full relro_partial no_relro

# 创建输出目录
directories:
	mkdir -p $(BIN_DIR)

# 1. 所有安全选项都启用（现代编译器默认）
# -fPIE: 生成位置无关代码（用于PIE）
# -pie: 生成位置无关可执行文件
# -fstack-protector-strong: 启用栈保护
# -Wl,-z,relro: 启用RELRO
# -Wl,-z,now: 启用Full RELRO
# -Wl,-z,noexecstack: 启用NX（不可执行栈）
all_security: test_program.c
	$(CC) $(BASE_CFLAGS) -fPIE -pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -o $(BIN_DIR)/test_all_security test_program.c

# 2. 所有安全选项都禁用
# -no-pie: 禁用PIE
# -fno-stack-protector: 禁用栈保护
# -Wl,-z,norelro: 禁用RELRO
# -Wl,-z,execstack: 禁用NX（可执行栈）
no_security: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack -o $(BIN_DIR)/test_no_security test_program.c

# 3. 仅启用PIE
pie_only: test_program.c
	$(CC) $(BASE_CFLAGS) -fPIE -pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,execstack -o $(BIN_DIR)/test_pie_only test_program.c

# 4. 禁用PIE
no_pie: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -o $(BIN_DIR)/test_no_pie test_program.c

# 5. 仅启用栈保护
stack_canary_only: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fstack-protector-strong -Wl,-z,norelro -Wl,-z,execstack -o $(BIN_DIR)/test_stack_canary_only test_program.c

# 6. 禁用栈保护
no_stack_canary: test_program.c
	$(CC) $(BASE_CFLAGS) -fPIE -pie -fno-stack-protector -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -o $(BIN_DIR)/test_no_stack_canary test_program.c

# 7. 仅启用NX
nx_only: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fno-stack-protector -Wl,-z,norelro -Wl,-z,noexecstack -o $(BIN_DIR)/test_nx_only test_program.c

# 8. 禁用NX
no_nx: test_program.c
	$(CC) $(BASE_CFLAGS) -fPIE -pie -fstack-protector-strong -Wl,-z,relro -Wl,-z,now -Wl,-z,execstack -o $(BIN_DIR)/test_no_nx test_program.c

# 9. Full RELRO
relro_full: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,now -Wl,-z,execstack -o $(BIN_DIR)/test_relro_full test_program.c

# 10. Partial RELRO
relro_partial: test_program.c
	$(CC) $(BASE_CFLAGS) -no-pie -fno-stack-protector -Wl,-z,relro -Wl,-z,execstack -o $(BIN_DIR)/test_relro_partial test_program.c

# 11. 禁用RELRO
no_relro: test_program.c
	$(CC) $(BASE_CFLAGS) -fPIE -pie -fstack-protector-strong -Wl,-z,norelro -Wl,-z,noexecstack -o $(BIN_DIR)/test_no_relro test_program.c

# 清理目标
clean:
	rm -f $(BIN_DIR)/test_*
	rmdir -p $(BIN_DIR) 2>/dev/null || true

# 帮助信息
help:
	@echo "可用的编译目标："
	@echo "  all              - 编译所有测试用例"
	@echo "  all_security     - 所有安全选项都启用"
	@echo "  no_security      - 所有安全选项都禁用"
	@echo "  pie_only         - 仅启用PIE"
	@echo "  no_pie           - 禁用PIE"
	@echo "  stack_canary_only - 仅启用栈保护"
	@echo "  no_stack_canary  - 禁用栈保护"
	@echo "  nx_only          - 仅启用NX"
	@echo "  no_nx            - 禁用NX"
	@echo "  relro_full       - Full RELRO"
	@echo "  relro_partial    - Partial RELRO"
	@echo "  no_relro         - 禁用RELRO"
	@echo "  clean            - 清理所有编译产物"
	@echo ""
	@echo "编译标志说明："
	@echo "  -fPIE, -pie      : 启用位置无关可执行文件"
	@echo "  -no-pie          : 禁用位置无关可执行文件"
	@echo "  -fstack-protector-strong : 启用栈保护"
	@echo "  -fno-stack-protector     : 禁用栈保护"
	@echo "  -Wl,-z,relro     : 启用RELRO"
	@echo "  -Wl,-z,now       : 启用Full RELRO"
	@echo "  -Wl,-z,norelro   : 禁用RELRO"
	@echo "  -Wl,-z,noexecstack : 启用NX（不可执行栈）"
	@echo "  -Wl,-z,execstack   : 禁用NX（可执行栈）"

.PHONY: all directories clean help all_security no_security pie_only no_pie stack_canary_only no_stack_canary nx_only no_nx relro_full relro_partial no_relro