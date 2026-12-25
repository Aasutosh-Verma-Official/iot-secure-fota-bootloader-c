CC       := gcc
CFLAGS   := -O3 -Wall -Wextra -Werror -std=c99 -fPIC
INC      := -I c_core/include
SRCS     := c_core/iot_crc32.c c_core/iot_sha256.c c_core/iot_sha512.c c_core/iot_ed25519.c c_core/iot_flash_ab.c c_core/iot_boot.c c_core/iot_ota_rx.c
OBJS     := $(SRCS:.c=.o)
SO_OUT   := c_core/libiot_fota_boot.so
TEST_BIN := c_core/test_c_core
PYTHON   ?= python3

.PHONY: all test audit bench visuals clean

all: $(SO_OUT) $(TEST_BIN)

c_core/%.o: c_core/%.c c_core/include/*.h
	$(CC) $(CFLAGS) $(INC) -c $< -o $@

$(SO_OUT): $(OBJS)
	$(CC) -shared $(OBJS) -o $@

$(TEST_BIN): $(OBJS) c_core/tests/test_c_core.c
	$(CC) $(CFLAGS) $(INC) $(OBJS) c_core/tests/test_c_core.c -o $@

test: $(TEST_BIN)
	./$(TEST_BIN)

audit: $(OBJS) $(SO_OUT)
	@echo "=== Object Code Size (.text / .data / .bss) ==="
	size $(OBJS)
	@echo "=== Zero-Heap Symbol Audit (malloc/calloc/realloc/free) ==="
	@if nm -u $(SO_OUT) $(OBJS) | grep -E '\b(malloc|calloc|realloc|free)\b'; then \
	  echo "FAIL: heap allocation symbol detected!"; exit 1; \
	else \
	  echo "PASS: 0 heap allocation symbols"; \
	fi

bench: all
	$(PYTHON) python/run_benchmark.py
	$(PYTHON) python/generate_visuals.py

visuals:
	$(PYTHON) python/generate_visuals.py

clean:
	rm -f $(OBJS) $(SO_OUT) $(TEST_BIN)
