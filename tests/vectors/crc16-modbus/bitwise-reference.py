# CRC-16/MODBUS from the RevEng parameters, written for this project:
# width=16 poly=0x8005 init=0xffff refin=true refout=true xorout=0x0000.
# Generic MSB-first register with explicit reflection of every input byte and of the result,
# deliberately not the reflected-shift form the library uses.
import sys
def reflect(v, bits):
    return int(format(v, f'0{bits}b')[::-1], 2)
def crc(data):
    reg = 0xffff
    for b in data:
        reg ^= reflect(b, 8) << 8
        for _ in range(8):
            reg = ((reg << 1) ^ 0x8005) & 0xffff if reg & 0x8000 else (reg << 1) & 0xffff
    return reflect(reg, 16) ^ 0x0000
assert crc(b"123456789") == 0x4b37
if __name__ == "__main__":
    pat = bytes(i % 251 for i in range(4160))
    for n in range(4161):
        print(f"{n}\t{crc(pat[:n]):04x}")
