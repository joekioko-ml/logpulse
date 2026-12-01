CC = gcc
CFLAGS = -Wall -Wextra -Werror -std=c11 -Iinclude
TARGET = logpulse
SOURCES = src/main.c src/log_parser.c src/analyzer.c src/platform.c

.PHONY: all clean valgrind

all: $(TARGET)

$(TARGET): $(SOURCES) include/log_parser.h include/analyzer.h include/platform.h
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET)

clean:
	rm -f $(TARGET) *.o src/*.o reports/*.csv reports/*.png

valgrind: $(TARGET)
	valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes ./$(TARGET) -f samples/access.log
