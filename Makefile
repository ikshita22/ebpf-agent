ifneq ($(shell uname -m),x86_64)
$(error The initial sensor supports native x86_64 Linux only)
endif

BUILD := .local-vm/build
CC := gcc
CLANG := clang
ARCH_INCLUDE := /usr/include/$(shell $(CC) -dumpmachine)
CFLAGS := -O2 -g -Wall -Wextra -Werror
LIBBPF := $(shell pkg-config --cflags --libs libbpf)
DETECTOR_PYTHON ?= .local-vm/detector-env/bin/python

.PHONY: all clean test test-engine test-service test-detector
all: $(BUILD)/collector

$(BUILD):
	mkdir -p $@

$(BUILD)/vmlinux.h: | $(BUILD)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

$(BUILD)/sensor.bpf.o: src/sensor.bpf.c include/event.h $(BUILD)/vmlinux.h
	$(CLANG) -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
		-I$(BUILD) -Iinclude -I$(ARCH_INCLUDE) -c $< -o $@

$(BUILD)/sensor.skel.h: $(BUILD)/sensor.bpf.o
	bpftool gen skeleton $< > $@.tmp
	mv $@.tmp $@

$(BUILD)/collector: src/collector.c include/event.h $(BUILD)/sensor.skel.h
	$(CC) $(CFLAGS) -Iinclude -I$(BUILD) $< -o $@ $(LIBBPF)

test: all
	python3 tests/test_sensor.py
	$(MAKE) test-engine test-service

test-engine:
	python3 -m unittest discover -s tests -p test_engine.py -v

test-service: all
	python3 -m unittest discover -s tests -p test_service.py -v

test-detector: all
	$(DETECTOR_PYTHON) -m unittest discover -s tests -p test_detector.py -v
	$(DETECTOR_PYTHON) -m unittest discover -s tests -p test_comparison.py -v
	$(DETECTOR_PYTHON) -m unittest discover -s tests -p test_detector_live.py -v

clean:
	rm -f $(BUILD)/collector $(BUILD)/sensor.bpf.o $(BUILD)/sensor.skel.h \
		$(BUILD)/vmlinux.h $(BUILD)/sensor.skel.h.tmp $(BUILD)/vmlinux.h.tmp
