CXX      := g++
CXXFLAGS := -std=c++17 -Wall -MMD -MP
TARGET   := main

SRCS := $(wildcard *.cpp)
OBJS := $(SRCS:.cpp=.o)
DEPS := $(OBJS:.o=.d)

# Link step: build the executable from all object files.
$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) $^ -o $@

# Compile step: each .cpp -> .o (only rebuilt when it or a header it uses changes).
%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET)

# Pull in auto-generated header dependencies (the .d files).
-include $(DEPS)

.PHONY: clean
