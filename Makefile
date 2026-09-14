CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
TARGET  := fire_storm

.PHONY: all clean

all: $(TARGET)

$(TARGET): fire_storm.c
	$(CC) $(CFLAGS) -o $(TARGET) fire_storm.c

clean:
	rm -f $(TARGET) output.pdf
