NVFLAGS := -std=c++11 -O3 -rdc=true
TARGET := hw4

.PHONY: all
all: $(TARGET)

$(TARGET): sha256.o hw4.o
	nvcc $(NVFLAGS) -o $(TARGET) hw4.o sha256.o

hw4.o: hw4.cu sha256.h
	nvcc $(NVFLAGS) -dc -o hw4.o hw4.cu

sha256.o: sha256.cu sha256.h
	nvcc $(NVFLAGS) -dc -o sha256.o sha256.cu

clean:
	rm -rf hw4 *.o




