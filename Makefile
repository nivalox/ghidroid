ifeq ($(origin CXX),default)
CXX = c++
endif
CXXFLAGS ?= -O2
FLAGS = -std=c++17 -w -Idecompiler $(CXXFLAGS)
PREFIX ?= $(if $(TERMUX_VERSION),/data/data/com.termux/files/usr,/usr/local)

ALL := $(basename $(notdir $(wildcard decompiler/*.cc)))
COMPILER := slgh_compile slghparse slghscan
ENGINE := $(filter-out $(COMPILER),$(ALL))
SLABASE := xml marshal space float address pcoderaw translate opcodes metatype globalcontext \
  sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern \
  semantics context slaformat compression filemanage
SPECS := processors/AARCH64/AARCH64.sla processors/ARM/ARM8_le.sla \
  processors/x86/x86.sla processors/x86/x86-64.sla

all: ghidroid $(SPECS)

obj:
	mkdir -p obj
obj/%.o: decompiler/%.cc | obj
	$(CXX) $(FLAGS) -c $< -o $@
obj/ghidroid.o: src/ghidroid.cc src/elfimage.hh src/lineedit.hh | obj
	$(CXX) $(FLAGS) -c $< -o $@

sleighc: $(addprefix obj/,$(addsuffix .o,$(sort $(SLABASE) $(COMPILER))))
	$(CXX) $^ -o $@ -lz
ghidroid: obj/ghidroid.o $(addprefix obj/,$(addsuffix .o,$(ENGINE)))
	$(CXX) $^ -o $@ -lz
%.sla: %.slaspec sleighc
	./sleighc $< $@

install: all
	mkdir -p $(PREFIX)/share/ghidroid $(PREFIX)/bin
	cp -r ghidroid processors $(PREFIX)/share/ghidroid/
	ln -sf $(PREFIX)/share/ghidroid/ghidroid $(PREFIX)/bin/ghidroid
clean:
	rm -rf obj ghidroid sleighc processors/*/*.sla
.PHONY: all install clean
