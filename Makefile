ifeq ($(origin CXX),default)
CXX = c++
endif
CXXFLAGS ?= -O2
FLAGS = -std=c++17 -w -Idecompiler -MMD -MP $(CXXFLAGS)
PREFIX ?= $(if $(TERMUX_VERSION),/data/data/com.termux/files/usr,/usr/local)

ALL := $(basename $(notdir $(wildcard decompiler/*.cc)))
COMPILER := slgh_compile slghparse slghscan
ENGINE := $(filter-out $(COMPILER),$(ALL))
SLABASE := xml marshal space float address pcoderaw translate opcodes metatype globalcontext \
  sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern \
  semantics context slaformat compression filemanage
SPECS := processors/AARCH64/AARCH64.sla processors/ARM/ARM8_le.sla \
  processors/x86/x86.sla processors/x86/x86-64.sla

# SIMPLE=1 (build.sh --simplified) hides commands and prints one marker per step
Q := $(if $(SIMPLE),@)
STEP = $(if $(SIMPLE),@printf '@@STEP %s\n' '$(notdir $@)')

all: ghidroid $(SPECS)

obj:
	$(Q)mkdir -p obj
obj/%.o: decompiler/%.cc | obj
	$(STEP)
	$(Q)$(CXX) $(FLAGS) -c $< -o $@
obj/ghidroid.o: src/ghidroid.cc $(wildcard src/*.hh) | obj
	$(STEP)
	$(Q)$(CXX) $(FLAGS) -c $< -o $@

sleighc: $(addprefix obj/,$(addsuffix .o,$(sort $(SLABASE) $(COMPILER))))
	$(STEP)
	$(Q)$(CXX) $^ -o $@ -lz
ghidroid: obj/ghidroid.o $(addprefix obj/,$(addsuffix .o,$(ENGINE)))
	$(STEP)
	$(Q)$(CXX) $^ -o $@ -lz
%.sla: %.slaspec sleighc
	$(STEP)
	$(Q)./sleighc $< $@ > $@.log 2>&1 || { cat $@.log; exit 1; }
	@rm -f $@.log

install: all
	$(Q)mkdir -p $(PREFIX)/share/ghidroid $(PREFIX)/bin
	$(Q)cp -r ghidroid processors $(PREFIX)/share/ghidroid/
	$(Q)ln -sf $(PREFIX)/share/ghidroid/ghidroid $(PREFIX)/bin/ghidroid
clean:
	rm -rf obj ghidroid sleighc processors/*/*.sla
.PHONY: all install clean
# header dependencies, so plain `make` rebuilds exactly what changed
-include $(wildcard obj/*.d)
