# Run from the project root with `make -C src/make`, or from this folder with `make`.

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -MMD -MP

ROOT   := ../..
SRCDIR := $(ROOT)/src
DEPDIR := $(SRCDIR)/dependencies
TARGET := $(ROOT)/main

SRCS := $(wildcard $(SRCDIR)/*.cpp)
OBJS := $(SRCS:$(SRCDIR)/%.cpp=$(DEPDIR)/%.o)
DEPS := $(OBJS:.o=.d)

# Link step: build the executable from all object files.
$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $^ -o $@

# Compile step: each .cpp -> .o (only rebuilt when it or a header it uses changes).
# The .d file is written next to the .o.
$(DEPDIR)/%.o: $(SRCDIR)/%.cpp | $(DEPDIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Create the generated-files folder if it doesn't exist yet.
$(DEPDIR):
	mkdir -p $@

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET)

# Pull in auto-generated header dependencies (the .d files).
-include $(DEPS)

.PHONY: clean
