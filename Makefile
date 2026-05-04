CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread -Iinclude
LDFLAGS ?=
LDLIBS ?=
UNAME_S := $(shell uname -s)

SRC := $(wildcard src/*.cpp)
OBJ := $(SRC:.cpp=.o)
TARGET := dpi

# Works in MSYS2/MinGW and Linux/macOS.
ifneq (,$(filter Windows_NT,$(OS)))
	IS_WINDOWS := 1
endif
ifneq (,$(findstring MINGW,$(UNAME_S)))
	IS_WINDOWS := 1
endif
ifneq (,$(findstring MSYS,$(UNAME_S)))
	IS_WINDOWS := 1
endif
ifneq (,$(findstring UCRT,$(UNAME_S)))
	IS_WINDOWS := 1
endif

ifdef IS_WINDOWS
	# MSYS2 UCRT defaults (safe even if also using Npcap SDK).
	CXXFLAGS += -I/ucrt64/include
	LDFLAGS += -L/ucrt64/lib

	# Prefer Npcap SDK if present.
	ifneq ("$(wildcard /c/npcap-sdk/Include)","")
		CXXFLAGS += -I/c/npcap-sdk/Include -I/c/npcap-sdk/Include/pcap
	endif
	ifneq ("$(wildcard /c/npcap-sdk/Lib/x64)","")
		LDFLAGS += -L/c/npcap-sdk/Lib/x64
	endif
	# Fallback common install path:
	ifneq ("$(wildcard /c/Program Files/Npcap/Include)","")
		CXXFLAGS += -I"/c/Program Files/Npcap/Include" -I"/c/Program Files/Npcap/Include/pcap"
	endif
	ifneq ("$(wildcard /c/Program Files/Npcap/Lib/x64)","")
		LDFLAGS += -L"/c/Program Files/Npcap/Lib/x64"
	endif
	# MSYS2 libpcap fallback location (if installed via pacman).
	ifneq ("$(wildcard /ucrt64/lib/libpcap.dll.a)","")
		LDLIBS += -lpcap
		LDLIBS += -lws2_32
	else
		LDLIBS += -lwpcap -lws2_32
	endif
else
	LDLIBS += -lpcap
endif

SMOKE := smoke_test

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

$(SMOKE): src/dpi_engine.o tests/smoke_test.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

test: $(SMOKE)
	./$(SMOKE)

src/%.o: src/%.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f src/*.o $(TARGET) $(SMOKE)