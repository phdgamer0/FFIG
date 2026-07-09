with open('include/fuzzer.hpp', 'r') as f:
    lines = f.readlines()

for i in range(250, 310):
    print(f"{i+1:3d}: {lines[i].rstrip()}")

